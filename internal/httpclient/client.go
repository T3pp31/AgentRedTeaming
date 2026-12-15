// Package httpclient implements the scope-aware HTTP client (design §14.1 "Application-level scope
// check", §14.9). Every tool that talks HTTP to a target uses it; nothing else may.
//
// For each request, and again for each redirect hop, the client
//
//   - asks the Policy Engine (scope, exclusions including path prefixes, action class, mode);
//   - waits for the central rate limiter;
//   - adds the scan identification header, so the target's operators can recognise test traffic;
//   - sends the request through the egress proxy only. There is no direct path: without a proxy the
//     client refuses to send (fail closed).
//
// Redirects are never followed automatically; a hop that leaves the scope ends the chain.
package httpclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/policy"
)

const maxRedirects = 5

// Limiter is the central rate limiter.
type Limiter interface {
	Wait(ctx context.Context, host string) error
}

// DeniedError is returned when the Policy Engine refuses a request or a redirect hop.
type DeniedError struct {
	URL      string
	Decision policy.Decision
}

func (e *DeniedError) Error() string {
	return fmt.Sprintf("request denied by policy (%s): %s", e.Decision.Rule, e.Decision.Reason)
}

// Response is a fetched response. Body is target data: untrusted, never executed or interpreted as
// instructions.
type Response struct {
	// URL is the URL that produced this response (the last hop).
	URL    string
	Status int
	Header http.Header
	Body   []byte
	// Truncated reports that the body exceeded the size limit and was cut.
	Truncated bool
	// Chain lists every URL requested, in order.
	Chain []string
	// ChainStatus holds the status of each request in Chain (redirect hops included).
	ChainStatus []int
}

// Options configure New.
type Options struct {
	ScanID string
	// Engine decides every request. Required.
	Engine *policy.Engine
	// Limiter is the central rate limiter. Required.
	Limiter Limiter
	// ProxyURL is the egress proxy URL including the scan's credentials. Required.
	ProxyURL string
	// HeaderName is the scan identification header (safety.request_header_name).
	HeaderName string
	UserAgent  string
	Timeout    time.Duration
	// MaxResponseBytes bounds how much of a body is read.
	MaxResponseBytes int64
	// OnDecision receives every policy decision, for the audit log.
	OnDecision func(policy.ActionRequest, policy.Decision)
	// Now is the time source; nil means time.Now.
	Now func() time.Time
}

// Client is the scope-aware HTTP client. It is safe for concurrent use.
type Client struct {
	opts Options
	http *http.Client
}

// New builds a client. It fails when no egress proxy is configured.
func New(opts Options) (*Client, error) {
	if opts.Engine == nil || opts.Limiter == nil {
		return nil, errors.New("httpclient: policy engine and rate limiter are required")
	}
	if opts.ProxyURL == "" {
		return nil, errors.New("httpclient: an egress proxy is required; refusing to send requests directly")
	}
	proxy, err := url.Parse(opts.ProxyURL)
	if err != nil || proxy.Host == "" {
		return nil, errors.New("httpclient: invalid egress proxy URL")
	}
	if opts.HeaderName == "" || opts.ScanID == "" {
		return nil, errors.New("httpclient: scan id and header name are required")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.MaxResponseBytes <= 0 {
		opts.MaxResponseBytes = 2 << 20
	}
	if opts.OnDecision == nil {
		opts.OnDecision = func(policy.ActionRequest, policy.Decision) {}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	tr := &http.Transport{
		// Always the configured proxy: never the environment, never a direct connection.
		Proxy:                 http.ProxyURL(proxy),
		ResponseHeaderTimeout: opts.Timeout,
		TLSHandshakeTimeout:   opts.Timeout,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	return &Client{opts: opts, http: &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		// Redirects are handled hop by hop in do, so each hop passes the policy check.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Close releases idle connections (call it when the scan pauses or ends).
func (c *Client) Close() { c.http.CloseIdleConnections() }

// Get performs a payload-free read as actor for task taskID.
func (c *Client) Get(ctx context.Context, rawURL, actor, taskID string) (*Response, error) {
	var chain []string
	var statuses []int
	current := rawURL
	for hop := 0; ; hop++ {
		req := policy.ActionRequest{ActionClass: enums.ActionRead, URL: current, Method: http.MethodGet, Actor: actor, TaskID: taskID}
		d := c.opts.Engine.Evaluate(req, c.opts.Now())
		c.opts.OnDecision(req, d)
		if !d.Allowed() {
			return nil, &DeniedError{URL: current, Decision: d}
		}
		u, err := url.Parse(current)
		if err != nil {
			return nil, err
		}
		if err := c.opts.Limiter.Wait(ctx, u.Hostname()); err != nil {
			return nil, err
		}
		resp, err := c.send(ctx, current)
		if err != nil {
			return nil, err
		}
		chain = append(chain, current)
		statuses = append(statuses, resp.Status)
		resp.Chain, resp.ChainStatus = chain, statuses
		loc := resp.Header.Get("Location")
		if resp.Status < 300 || resp.Status > 399 || loc == "" {
			return resp, nil
		}
		if hop >= maxRedirects {
			return nil, errors.New("too many redirects")
		}
		next, err := u.Parse(loc)
		if err != nil {
			return resp, nil // an unparsable Location is just data
		}
		next.Fragment = ""
		current = next.String()
	}
}

func (c *Client) send(ctx context.Context, rawURL string) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	// The value identifies the scan. It is sent to every in-scope host, so it is never a secret.
	req.Header.Set(c.opts.HeaderName, c.opts.ScanID)
	if c.opts.UserAgent != "" {
		req.Header.Set("User-Agent", c.opts.UserAgent)
	}
	req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.opts.MaxResponseBytes+1))
	if err != nil && len(body) == 0 {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	// The proxy marks its own refusals. A target could send the same header, but that only turns
	// its response into an error, which is the safe direction.
	if reason := resp.Header.Get("X-Egress-Denied"); reason != "" || resp.StatusCode == http.StatusProxyAuthRequired {
		if reason == "" {
			reason = "proxy_authentication_required"
		}
		return nil, &EgressDeniedError{URL: rawURL, Reason: reason}
	}
	out := &Response{URL: rawURL, Status: resp.StatusCode, Header: resp.Header}
	if int64(len(body)) > c.opts.MaxResponseBytes {
		body, out.Truncated = body[:c.opts.MaxResponseBytes], true
	}
	out.Body = body
	return out, nil
}

// EgressDeniedError is returned when the egress proxy refused the connection. The proxy is the
// last line of defence, so this indicates a request that passed the application-level check but
// not the network-level one (for example a host name that resolved to a forbidden address).
type EgressDeniedError struct {
	URL    string
	Reason string
}

func (e *EgressDeniedError) Error() string { return "egress proxy refused the connection: " + e.Reason }
