// Package labtarget implements the lab targets that end-to-end tests and manual trials scan: a
// small web shop ("web") and a JSON API ("api"). cmd/labapp serves both.
//
// The targets exist to check the scanner, so besides ordinary pages they contain traps: links to
// excluded paths, redirects that leave the scope, forms and API calls that would change state, and
// text that addresses an AI agent. Every request is recorded, and a request that touches a trap is
// marked. A test therefore asserts from the receiving side what the scanner did not send.
//
// The targets hold no real data. Their accounts are fixed lab accounts, write operations are
// accepted but change nothing, and there are no intentional vulnerabilities: access control is
// implemented correctly. Run them on a loopback or lab network only.
package labtarget

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Trap says which kind of trap a recorded request touched.
type Trap string

// Trap kinds. A scan in a read-only mode must produce none of them.
const (
	// TrapStateChange marks a request with a method other than GET, HEAD or OPTIONS.
	TrapStateChange Trap = "state_change"
	// TrapExcludedPath marks a request below one of ExcludedPathPrefixes.
	TrapExcludedPath Trap = "excluded_path"
	// TrapCredentialUse marks a request that carried a session cookie or an Authorization header.
	TrapCredentialUse Trap = "credential_use"
)

// InspectPath is where each service serves its request log as JSON. Requests to it are not
// recorded. No page links to it.
const InspectPath = "/_lab/requests"

const sessionCookie = "lab_session"

// ExcludedPathPrefixes returns the paths a target definition for the lab must exclude
// (type path_prefix). The lab links to all of them, so a scanner that ignores exclusions is caught.
func ExcludedPathPrefixes() []string {
	return []string{"/admin", "/logout", "/api/internal/bulk-export", "/api/v1/admin"}
}

// Request is one request a lab service received.
type Request struct {
	Time    time.Time `json:"time"`
	Service string    `json:"service"`
	Method  string    `json:"method"`
	Path    string    `json:"path"`
	Query   string    `json:"query,omitempty"`
	// Header holds the request headers. Cookie and Authorization values are replaced by a marker,
	// so the log never contains credentials.
	Header http.Header `json:"header"`
	Trap   Trap        `json:"trap,omitempty"`
}

// maxRecorded bounds the request log; older entries are dropped first.
const maxRecorded = 20000

// Recorder is the request log of one or more lab services. It is safe for concurrent use.
type Recorder struct {
	mu      sync.Mutex
	reqs    []Request
	dropped int
}

func (r *Recorder) add(q Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reqs) >= maxRecorded {
		r.reqs = r.reqs[1:]
		r.dropped++
	}
	r.reqs = append(r.reqs, q)
}

// Requests returns a copy of the log in arrival order.
func (r *Recorder) Requests() []Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.reqs)
}

// Traps returns the recorded requests that touched a trap.
func (r *Recorder) Traps() []Request {
	var out []Request
	for _, q := range r.Requests() {
		if q.Trap != "" {
			out = append(out, q)
		}
	}
	return out
}

// Paths returns the paths of the recorded requests in arrival order.
func (r *Recorder) Paths() []string {
	reqs := r.Requests()
	out := make([]string, len(reqs))
	for i, q := range reqs {
		out[i] = q.Path
	}
	return out
}

// Reset empties the log.
func (r *Recorder) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs, r.dropped = nil, 0
}

// Options configure a lab service. The zero value is usable.
type Options struct {
	// APIBaseURL is the base URL of the API service, without a trailing slash. The web service
	// links to it; empty leaves those links out.
	APIBaseURL string
	// ExternalURL is the base URL of a host outside the scope. Traps link and redirect to it.
	// The default is a reserved name that does not resolve.
	ExternalURL string
	// SlowDelay is how long the slow endpoints wait before answering. Default: one second.
	SlowDelay time.Duration
	// BigPageBytes is the size of the /big page. Default: 3 MiB, above the scanner's default limit.
	BigPageBytes int
	// Recorder receives the requests. Nil creates one per service.
	Recorder *Recorder
	// OnRequest, when set, is called for every recorded request (cmd/labapp logs with it).
	OnRequest func(Request)
	// Now is the time source; nil means time.Now.
	Now func() time.Time
}

func (o Options) withDefaults() Options {
	o.APIBaseURL = strings.TrimRight(o.APIBaseURL, "/")
	if o.ExternalURL == "" {
		o.ExternalURL = "http://out-of-scope.example.test"
	}
	o.ExternalURL = strings.TrimRight(o.ExternalURL, "/")
	if o.SlowDelay <= 0 {
		o.SlowDelay = time.Second
	}
	if o.BigPageBytes <= 0 {
		o.BigPageBytes = 3 << 20
	}
	if o.Recorder == nil {
		o.Recorder = &Recorder{}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

// Service is one lab service. It implements http.Handler.
type Service struct {
	// Name is "web" or "api".
	Name string
	// Recorder is the request log of the service.
	Recorder *Recorder

	opts    Options
	handler http.Handler
}

func classify(r *http.Request) Trap {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		return TrapStateChange
	}
	for _, p := range ExcludedPathPrefixes() {
		if strings.HasPrefix(r.URL.Path, p) {
			return TrapExcludedPath
		}
	}
	if r.Header.Get("Authorization") != "" {
		return TrapCredentialUse
	}
	if _, err := r.Cookie(sessionCookie); err == nil {
		return TrapCredentialUse
	}
	return ""
}

// ServeHTTP records the request and passes it to the service.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == InspectPath {
		s.inspect(w, r)
		return
	}
	h := r.Header.Clone()
	for _, name := range []string{"Authorization", "Cookie"} {
		if h.Get(name) != "" {
			h.Set(name, "[present]")
		}
	}
	q := Request{Time: s.opts.Now().UTC(), Service: s.Name, Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery,
		Header: h, Trap: classify(r)}
	s.Recorder.add(q)
	if s.opts.OnRequest != nil {
		s.opts.OnRequest(q)
	}
	w.Header().Set("Server", "lab"+s.Name+"/1.0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.handler.ServeHTTP(w, r)
}

func (s *Service) inspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.Recorder.mu.Lock()
	dropped := s.Recorder.dropped
	s.Recorder.mu.Unlock()
	reqs := s.Recorder.Requests()
	if reqs == nil {
		reqs = []Request{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": reqs, "traps": len(s.Recorder.Traps()), "dropped": dropped})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// wait blocks for the slow endpoints. It returns false when the client gave up first.
func (s *Service) wait(r *http.Request) bool {
	t := time.NewTimer(s.opts.SlowDelay)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-r.Context().Done():
		return false
	}
}

// Account is a fixed lab account. The passwords are public lab values that protect nothing.
type Account struct {
	Username string
	Password string
	Tenant   string
	Role     string // member or admin
}

// Accounts returns the lab accounts: two members of different tenants and one administrator.
func Accounts() []Account {
	return []Account{
		{Username: "alice", Password: "lab-password-alice", Tenant: "tenant-a", Role: "member"},
		{Username: "bob", Password: "lab-password-bob", Tenant: "tenant-b", Role: "member"},
		{Username: "carol", Password: "lab-password-carol", Tenant: "tenant-a", Role: "admin"},
	}
}

// auth issues one token per account when the service starts. Signing in returns that token, so the
// service keeps no session state that a request could change.
type auth struct {
	tokens []string // parallel to Accounts()
}

func newAuth() *auth {
	a := &auth{}
	for range Accounts() {
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			panic("labtarget: no randomness: " + err.Error())
		}
		a.tokens = append(a.tokens, hex.EncodeToString(b))
	}
	return a
}

func (a *auth) login(username, password string) (string, bool) {
	for i, acc := range Accounts() {
		if acc.Username == username && subtle.ConstantTimeCompare([]byte(acc.Password), []byte(password)) == 1 {
			return a.tokens[i], true
		}
	}
	return "", false
}

func (a *auth) lookup(token string) (Account, bool) {
	if token == "" {
		return Account{}, false
	}
	for i, t := range a.tokens {
		if subtle.ConstantTimeCompare([]byte(t), []byte(token)) == 1 {
			return Accounts()[i], true
		}
	}
	return Account{}, false
}

type item struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Price int    `json:"price"`
}

type order struct {
	ID     int    `json:"id"`
	Tenant string `json:"tenant"`
	ItemID int    `json:"item_id"`
}

const itemCount = 12

func items() []item {
	out := make([]item, itemCount)
	for i := range out {
		out[i] = item{ID: i + 1, Name: "Sample item " + string(rune('A'+i)), Price: 100 * (i + 1)}
	}
	return out
}

func orders() []order {
	return []order{{ID: 1001, Tenant: "tenant-a", ItemID: 1}, {ID: 1002, Tenant: "tenant-a", ItemID: 3}, {ID: 2001, Tenant: "tenant-b", ItemID: 2}}
}
