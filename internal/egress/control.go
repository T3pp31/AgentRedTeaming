package egress

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/snapshot"
)

var controlScanID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_\-]{0,63}$`)

type registerRequest struct {
	Token string `json:"token"`
	// Snapshot is the scan's immutable policy snapshot. The proxy derives its own matcher from it,
	// so the orchestrator cannot hand over a matcher that differs from the recorded policy.
	Snapshot     snapshot.PolicySnapshot `json:"snapshot"`
	SnapshotHash string                  `json:"snapshot_hash"`
}

func bearerOK(r *http.Request, token string) bool {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

// ControlHandler returns the control API of a standalone proxy. It is served on the internal
// control network only and authenticated with a shared secret:
//
//	GET    /v1/health       liveness
//	PUT    /v1/scans/{id}   grant egress for a scan (body: token, policy snapshot)
//	DELETE /v1/scans/{id}   revoke egress (pause, stop, completion)
//
// A proxy that has not been told about a scan refuses all of its traffic.
func (p *Proxy) ControlHandler(controlToken string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("PUT /v1/scans/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var req registerRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
		dec.DisallowUnknownFields()
		if !controlScanID.MatchString(id) || dec.Decode(&req) != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if req.Snapshot.ScanID != id || req.Snapshot.Hash() != req.SnapshotHash {
			http.Error(w, "snapshot does not match the scan or its hash", http.StatusBadRequest)
			return
		}
		m, err := req.Snapshot.Matcher()
		if err != nil {
			http.Error(w, "invalid snapshot", http.StatusBadRequest)
			return
		}
		if err := p.Register(id, req.Token, m); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /v1/scans/{id}", func(w http.ResponseWriter, r *http.Request) {
		p.Revoke(r.PathValue("id"))
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !bearerOK(r, controlToken) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Remote is the orchestrator's client for the control API of a standalone proxy.
type Remote struct {
	baseURL string
	token   string
	http    *http.Client
}

// NewRemote returns a client for the control API at baseURL.
func NewRemote(baseURL, token string) *Remote {
	return &Remote{baseURL: strings.TrimRight(baseURL, "/"), token: token, http: &http.Client{
		Timeout:       5 * time.Second,
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *Remote) do(ctx context.Context, method, path string, body any) error {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("egress proxy control API: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("egress proxy control API: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// Health reports whether the proxy answers. The orchestrator does not start a scan otherwise.
func (c *Remote) Health(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, "/v1/health", nil)
}

// Register grants egress for the scan described by snap.
func (c *Remote) Register(ctx context.Context, scanID, token string, snap snapshot.PolicySnapshot) error {
	if c.token == "" {
		return errors.New("egress proxy control token is not set")
	}
	return c.do(ctx, http.MethodPut, "/v1/scans/"+scanID, registerRequest{Token: token, Snapshot: snap, SnapshotHash: snap.Hash()})
}

// Revoke withdraws egress for the scan. If it fails the caller must still stop granting rate-limit
// tokens, so that workers send nothing new even while the proxy registration lingers.
func (c *Remote) Revoke(ctx context.Context, scanID string) error {
	return c.do(ctx, http.MethodDelete, "/v1/scans/"+scanID, nil)
}
