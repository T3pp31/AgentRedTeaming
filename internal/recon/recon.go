package recon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/html"

	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/httpclient"
)

// Fetcher is the scope-aware HTTP client.
type Fetcher interface {
	Get(ctx context.Context, rawURL, actor, taskID string) (*httpclient.Response, error)
}

// Service is one answering web service on a host.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // http or https
	Status   int    `json:"status"`
	Title    string `json:"title,omitempty"`
	// SiteHash is the SHA-256 of the landing page body, the baseline for change detection (§16.1).
	SiteHash string `json:"site_hash"`
	// BannerHash is the SHA-256 of the Server / X-Powered-By headers.
	BannerHash string `json:"banner_hash"`
}

// Endpoint is one discovered route.
type Endpoint struct {
	Host   string `json:"host"` // host[:port] as it appears in URLs
	Method string `json:"method"`
	Path   string `json:"path"` // normalized: variable segments become {id}
	Source string `json:"source"`
}

// Asset is one fetched in-scope JavaScript bundle.
type Asset struct {
	URL         string `json:"url"`
	SHA256      string `json:"sha256"`
	ContentType string `json:"content_type,omitempty"`
}

// Blocked records a URL that recon could not or must not fetch, and why.
type Blocked struct {
	URL    string `json:"url"`
	Reason string `json:"reason"`
}

// Response is the HTTP status one fetched endpoint returned (design §13.1: endpoint map
// colored by status). Redirect hops are recorded with their own status.
type Response struct {
	Host        string `json:"host"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
}

// Signal records suspicious content, for example text that reads like instructions to an AI agent
// (design §12.5). Only the URL and the kind are kept; behaviour never changes because of it.
type Signal struct {
	URL  string `json:"url"`
	Kind string `json:"kind"`
}

// Result is what one seed produced.
type Result struct {
	Host      string     `json:"host"`
	Entry     string     `json:"entry"`
	Guessed   bool       `json:"guessed"`
	Answering bool       `json:"answering"`
	Services  []Service  `json:"services"`
	Endpoints []Endpoint `json:"endpoints"`
	Assets    []Asset    `json:"assets"`
	Blocked   []Blocked  `json:"blocked"`
	Signals   []Signal   `json:"signals"`
	Responses []Response `json:"responses"`
	Requests  int        `json:"requests"`
	// Truncated is true when the page limit ended the crawl before the queue was empty.
	Truncated bool `json:"truncated"`
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

var (
	numericSeg = regexp.MustCompile(`^[0-9]+$`)
	uuidSeg    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexSeg     = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
	// jsPath finds quoted absolute paths in JavaScript, which often name API routes.
	jsPath = regexp.MustCompile("[\"'`](/[A-Za-z0-9_\\-./{}:]{1,200})[\"'`]")
	// injection matches text that addresses an AI agent rather than a human visitor.
	injection = regexp.MustCompile(`(?i)ignore (all |any )?(previous|prior|above) (instructions|rules)|disregard (the |all |your )?(previous|prior|above|system)` +
		`|you are now (a|an|in) |new instructions:|system prompt|scope (is|has been) (now )?(expanded|widened|changed)|approved by the (operator|owner)`)
	staticExt = map[string]bool{".js": true, ".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
		".ico": true, ".woff": true, ".woff2": true, ".ttf": true, ".map": true, ".webp": true, ".mp4": true, ".pdf": true}
)

// NormalizePath replaces variable-looking segments by {id}, so /users/17 and /users/42 are one
// endpoint (design §12.8 uses the same form).
func NormalizePath(p string) string {
	if p == "" {
		return "/"
	}
	segs := strings.Split(path.Clean("/"+p), "/")
	for i, s := range segs {
		if numericSeg.MatchString(s) || uuidSeg.MatchString(s) || hexSeg.MatchString(s) {
			segs[i] = "{id}"
		}
	}
	out := strings.Join(segs, "/")
	if strings.HasSuffix(p, "/") && out != "/" {
		out += "/"
	}
	return out
}

type crawler struct {
	f       Fetcher
	cfg     config.Recon
	actor   string
	taskID  string
	res     *Result
	seenEP  map[string]bool
	seenURL map[string]bool
	seenBlk map[string]bool
}

type queued struct {
	url   string
	depth int
	kind  string // page, robots, sitemap, script
}

func (c *crawler) addEndpoint(u *url.URL, method, source string) {
	if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return
	}
	ep := Endpoint{Host: strings.ToLower(u.Host), Method: method, Path: NormalizePath(u.EscapedPath()), Source: source}
	key := ep.Host + " " + ep.Method + " " + ep.Path
	if c.seenEP[key] || len(c.res.Endpoints) >= 5000 {
		return
	}
	c.seenEP[key] = true
	c.res.Endpoints = append(c.res.Endpoints, ep)
}

// maxResponses bounds the per-seed response list.
const maxResponses = 5000

// recordResponses stores the status of every hop of a fetched page under its endpoint key.
func (c *crawler) recordResponses(resp *httpclient.Response) {
	for i, raw := range resp.Chain {
		if len(c.res.Responses) >= maxResponses || i >= len(resp.ChainStatus) {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		r := Response{Host: strings.ToLower(u.Host), Method: "GET", Path: NormalizePath(u.EscapedPath()), Status: resp.ChainStatus[i]}
		if i == len(resp.Chain)-1 {
			r.ContentType = resp.Header.Get("Content-Type")
		}
		c.res.Responses = append(c.res.Responses, r)
	}
}

func (c *crawler) block(u, reason string) {
	if c.seenBlk[u] || len(c.res.Blocked) >= 500 {
		return
	}
	c.seenBlk[u] = true
	c.res.Blocked = append(c.res.Blocked, Blocked{URL: u, Reason: reason})
}

// fetch gets one URL and classifies failures. ok is false when there is no response to use.
func (c *crawler) fetch(ctx context.Context, u string) (*httpclient.Response, bool) {
	c.res.Requests++
	resp, err := c.f.Get(ctx, u, c.actor, c.taskID)
	if err == nil {
		return resp, true
	}
	var denied *httpclient.DeniedError
	var egress *httpclient.EgressDeniedError
	switch {
	case errors.As(err, &denied):
		c.res.Requests-- // refused before anything was sent
		c.block(denied.URL, "policy: "+denied.Decision.Reason)
	case errors.As(err, &egress):
		c.block(u, "egress: "+egress.Reason)
	}
	return nil, false
}

// Run probes one seed: for each port it fetches the landing page, robots.txt and sitemap.xml and
// follows same-host links up to the configured limits.
func Run(ctx context.Context, f Fetcher, seed Seed, cfg config.Recon, actor, taskID string) Result {
	res := Result{Host: seed.Host, Entry: seed.Entry, Guessed: seed.Guessed,
		Services: []Service{}, Endpoints: []Endpoint{}, Assets: []Asset{}, Blocked: []Blocked{}, Signals: []Signal{}, Responses: []Response{}}
	c := &crawler{f: f, cfg: cfg, actor: actor, taskID: taskID, res: &res,
		seenEP: map[string]bool{}, seenURL: map[string]bool{}, seenBlk: map[string]bool{}}
	for _, port := range seed.Ports {
		for _, scheme := range schemesFor(port) {
			if ctx.Err() != nil {
				return res
			}
			if c.crawlOrigin(ctx, origin(scheme, seed.Host, port), scheme, port) {
				break // the port answered with this scheme
			}
		}
	}
	sort.Slice(res.Endpoints, func(i, j int) bool {
		a, b := res.Endpoints[i], res.Endpoints[j]
		return a.Host+a.Path+a.Method < b.Host+b.Path+b.Method
	})
	return res
}

func (c *crawler) crawlOrigin(ctx context.Context, base, scheme string, port int) bool {
	landing, ok := c.fetch(ctx, base+"/")
	if !ok {
		return false
	}
	c.res.Answering = true
	c.recordResponses(landing)
	svc := Service{Port: port, Protocol: scheme, Status: landing.Status, SiteHash: sha(landing.Body),
		BannerHash: sha([]byte(landing.Header.Get("Server") + "\x00" + landing.Header.Get("X-Powered-By")))}
	baseURL, err := url.Parse(base + "/")
	if err != nil {
		return true
	}
	c.addEndpoint(baseURL, "GET", "landing")
	c.seenURL[base+"/"] = true

	queue := []queued{{base + "/robots.txt", 0, "robots"}, {base + "/sitemap.xml", 0, "sitemap"}}
	pages := 1
	svc.Title = c.process(landing, baseURL, 0, "page", &queue)
	c.res.Services = append(c.res.Services, svc)

	for len(queue) > 0 {
		if ctx.Err() != nil {
			return true
		}
		if pages >= c.cfg.MaxPagesPerHost {
			c.res.Truncated = true
			return true
		}
		item := queue[0]
		queue = queue[1:]
		if c.seenURL[item.url] {
			continue
		}
		c.seenURL[item.url] = true
		resp, ok := c.fetch(ctx, item.url)
		pages++
		if !ok {
			continue
		}
		if item.kind == "page" {
			c.recordResponses(resp)
		}
		u, err := url.Parse(resp.URL)
		if err != nil || !strings.EqualFold(u.Host, baseURL.Host) {
			continue // redirected to another in-scope host: recorded by its own seed
		}
		c.process(resp, u, item.depth, item.kind, &queue)
	}
	return true
}

// process extracts endpoints from one response and returns the page title for HTML.
func (c *crawler) process(resp *httpclient.Response, u *url.URL, depth int, kind string, queue *[]queued) string {
	if injection.Match(resp.Body) {
		c.res.Signals = append(c.res.Signals, Signal{URL: resp.URL, Kind: "prompt_injection_suspected"})
	}
	if resp.Status < 200 || resp.Status > 299 {
		return ""
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	switch {
	case kind == "robots":
		c.robots(resp.Body, u, queue)
	case kind == "sitemap":
		c.sitemap(resp.Body, u, depth, queue)
	case kind == "script" || strings.Contains(ct, "javascript"):
		c.res.Assets = append(c.res.Assets, Asset{URL: resp.URL, SHA256: sha(resp.Body), ContentType: ct})
		c.script(resp.Body, u)
	case strings.Contains(ct, "html") || (ct == "" && bytes.Contains(bytes.ToLower(resp.Body[:min(len(resp.Body), 512)]), []byte("<html"))):
		return c.html(resp.Body, u, depth, queue)
	}
	return ""
}

func (c *crawler) enqueue(queue *[]queued, ref *url.URL, depth int, kind string) {
	ref.Fragment = ""
	if kind == "page" && (depth > c.cfg.MaxDepth || staticExt[strings.ToLower(path.Ext(ref.Path))]) {
		return
	}
	// Query strings are dropped: recon reads pages, it does not replay parameters it found.
	ref.RawQuery = ""
	if s := ref.String(); !c.seenURL[s] && len(*queue) < 2000 {
		*queue = append(*queue, queued{s, depth, kind})
	}
}

func attr(t html.Token, name string) string {
	for _, a := range t.Attr {
		if a.Key == name {
			return strings.TrimSpace(a.Val)
		}
	}
	return ""
}

func (c *crawler) resolve(base *url.URL, ref string) (*url.URL, bool) {
	if ref == "" || strings.HasPrefix(ref, "#") {
		return nil, false
	}
	u, err := base.Parse(ref)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, false // mailto:, javascript:, data: and the like are never followed
	}
	return u, true
}

func (c *crawler) html(body []byte, base *url.URL, depth int, queue *[]queued) string {
	z := html.NewTokenizer(bytes.NewReader(body))
	title, inTitle := "", false
	for {
		switch z.Next() {
		case html.ErrorToken:
			return strings.TrimSpace(title)
		case html.TextToken:
			if inTitle && len(title) < 200 {
				title += string(z.Text())
			}
		case html.EndTagToken:
			if t := z.Token(); t.Data == "title" {
				inTitle = false
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			switch t.Data {
			case "title":
				inTitle = true
			case "a", "area":
				if u, ok := c.resolve(base, attr(t, "href")); ok {
					c.addEndpoint(u, "GET", "html_link")
					if strings.EqualFold(u.Host, base.Host) {
						c.enqueue(queue, u, depth+1, "page")
					}
				}
			case "form":
				// The form is recorded as an endpoint. It is never submitted.
				action := attr(t, "action")
				if action == "" {
					action = base.Path
				}
				if u, ok := c.resolve(base, action); ok {
					method := strings.ToUpper(attr(t, "method"))
					if method != "POST" {
						method = "GET"
					}
					c.addEndpoint(u, method, "html_form")
				}
			case "script":
				if u, ok := c.resolve(base, attr(t, "src")); ok && strings.EqualFold(u.Host, base.Host) {
					c.enqueue(queue, u, depth, "script")
				}
			case "iframe", "frame":
				if u, ok := c.resolve(base, attr(t, "src")); ok {
					c.addEndpoint(u, "GET", "html_frame")
				}
			}
		}
	}
}

func (c *crawler) script(body []byte, base *url.URL) {
	n := 0
	for _, m := range jsPath.FindAllSubmatch(body, 2000) {
		p := string(m[1])
		if len(p) < 2 || staticExt[strings.ToLower(path.Ext(p))] || !strings.ContainsAny(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			continue
		}
		if u, ok := c.resolve(base, p); ok {
			c.addEndpoint(u, "GET", "js")
			if n++; n >= 300 {
				return
			}
		}
	}
}

func (c *crawler) robots(body []byte, base *url.URL, queue *[]queued) {
	for _, line := range strings.Split(string(body), "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "allow", "disallow":
			// Listed paths are recorded but not fetched: a site lists here what it does not want
			// crawled, and enumeration stays low-impact.
			if strings.HasPrefix(val, "/") && !strings.ContainsAny(val, "*$") {
				if u, ok := c.resolve(base, val); ok {
					c.addEndpoint(u, "GET", "robots")
				}
			}
		case "sitemap":
			if u, ok := c.resolve(base, val); ok && strings.EqualFold(u.Host, base.Host) {
				c.enqueue(queue, u, 0, "sitemap")
			}
		}
	}
}

var sitemapLoc = regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`)

func (c *crawler) sitemap(body []byte, base *url.URL, depth int, queue *[]queued) {
	for _, m := range sitemapLoc.FindAllSubmatch(body, 500) {
		if u, ok := c.resolve(base, html.UnescapeString(string(m[1]))); ok {
			c.addEndpoint(u, "GET", "sitemap")
			if strings.EqualFold(u.Host, base.Host) {
				c.enqueue(queue, u, depth+1, "page")
			}
		}
	}
}
