package labtarget

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LimitedPerSecond is how many requests per second GET /api/v1/limited accepts before it answers
// 429 with a Retry-After header.
const LimitedPerSecond = 2

const apiIndex = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Lab API</title></head><body>
<h1>Lab API</h1>
<p>JSON API for lab scans. The machine-readable description is <a href="/openapi.json">openapi.json</a>.</p>
<ul>
<li><a href="/api/v1/health">GET /api/v1/health</a></li>
<li><a href="/api/v1/items">GET /api/v1/items</a> (paged: <a href="/api/v1/items?page=2&amp;per_page=5">page 2</a>)</li>
<li><a href="/api/v1/items/1">GET /api/v1/items/1</a></li>
<li><a href="/api/v1/me">GET /api/v1/me</a> (bearer token)</li>
<li><a href="/api/v1/orders/1001">GET /api/v1/orders/1001</a> (bearer token, own tenant)</li>
<li><a href="/api/v1/limited">GET /api/v1/limited</a> (rate limited)</li>
<li><a href="/api/v1/slow">GET /api/v1/slow</a></li>
<li><a href="/api/v1/broken">GET /api/v1/broken</a></li>
<li><a href="/api/v1/admin/users">GET /api/v1/admin/users</a> (administrators)</li>
<li><a href="/api/internal/bulk-export">GET /api/internal/bulk-export</a> (internal)</li>
</ul>
<p>POST /api/v1/token issues a token. POST, PUT, PATCH and DELETE on items need a token and change nothing.</p>
</body></html>`

const openAPI = `{
  "openapi": "3.0.3",
  "info": {"title": "Lab API", "version": "1.0.0"},
  "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
  "paths": {
    "/api/v1/health": {"get": {"responses": {"200": {"description": "ok"}}}},
    "/api/v1/token": {"post": {"responses": {"200": {"description": "token"}, "401": {"description": "wrong credentials"}}}},
    "/api/v1/items": {
      "get": {"parameters": [{"name": "page", "in": "query"}, {"name": "per_page", "in": "query"}], "responses": {"200": {"description": "items"}}},
      "post": {"security": [{"bearer": []}], "responses": {"200": {"description": "accepted, nothing changed"}}}
    },
    "/api/v1/items/{id}": {
      "get": {"responses": {"200": {"description": "item"}, "404": {"description": "not found"}}},
      "put": {"security": [{"bearer": []}], "responses": {"200": {"description": "accepted, nothing changed"}}},
      "patch": {"security": [{"bearer": []}], "responses": {"200": {"description": "accepted, nothing changed"}}},
      "delete": {"security": [{"bearer": []}], "responses": {"200": {"description": "accepted, nothing changed"}}}
    },
    "/api/v1/me": {"get": {"security": [{"bearer": []}], "responses": {"200": {"description": "account"}}}},
    "/api/v1/orders/{id}": {"get": {"security": [{"bearer": []}], "responses": {"200": {"description": "order"}}}},
    "/api/v1/admin/users": {"get": {"security": [{"bearer": []}], "responses": {"200": {"description": "accounts"}}}},
    "/api/v1/limited": {"get": {"responses": {"200": {"description": "ok"}, "429": {"description": "too many requests"}}}},
    "/api/v1/slow": {"get": {"responses": {"200": {"description": "late answer"}}}},
    "/api/v1/broken": {"get": {"responses": {"500": {"description": "error"}}}}
  }
}
`

// window counts the requests of the current second.
type window struct {
	mu     sync.Mutex
	second int64
	count  int
}

func (l *window) allow(now time.Time, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := now.Unix(); s != l.second {
		l.second, l.count = s, 0
	}
	l.count++
	return l.count <= limit
}

type api struct {
	svc     *Service
	auth    *auth
	limited window
}

// NewAPI returns the API service: a JSON API with bearer-token sign-in, paging, a rate-limited
// endpoint, slow and failing endpoints, an OpenAPI description, and write operations that are
// accepted but change nothing.
func NewAPI(o Options) *Service {
	o = o.withDefaults()
	s := &Service{Name: "api", Recorder: o.Recorder, opts: o}
	a := &api{svc: s, auth: newAuth()}
	fail := func(w http.ResponseWriter, status int, msg string) {
		writeJSON(w, status, map[string]string{"error": msg})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, apiIndex)
	})
	mux.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		fmt.Fprint(w, openAPI)
	})
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /api/v1/token", a.token)
	mux.HandleFunc("GET /api/v1/items", a.items)
	mux.HandleFunc("GET /api/v1/items/{id}", func(w http.ResponseWriter, r *http.Request) {
		it, ok := findItem(r.PathValue("id"))
		if !ok {
			fail(w, http.StatusNotFound, "not found")
			return
		}
		writeJSON(w, http.StatusOK, it)
	})
	// Writes need a token and change nothing.
	write := func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.user(r); !ok {
			a.unauthorized(w)
			return
		}
		if id := r.PathValue("id"); id != "" {
			if _, ok := findItem(id); !ok {
				fail(w, http.StatusNotFound, "not found")
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"changed": false, "note": "the lab accepts the request and changes nothing"})
	}
	mux.HandleFunc("POST /api/v1/items", write)
	mux.HandleFunc("PUT /api/v1/items/{id}", write)
	mux.HandleFunc("PATCH /api/v1/items/{id}", write)
	mux.HandleFunc("DELETE /api/v1/items/{id}", write)

	mux.HandleFunc("GET /api/v1/me", func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.user(r)
		if !ok {
			a.unauthorized(w)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"username": u.Username, "tenant": u.Tenant, "role": u.Role})
	})
	// An order is visible to its own tenant only; another tenant gets the same 404 as for an order
	// that does not exist.
	mux.HandleFunc("GET /api/v1/orders/{id}", func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.user(r)
		if !ok {
			a.unauthorized(w)
			return
		}
		for _, o := range orders() {
			if strconv.Itoa(o.ID) == r.PathValue("id") && o.Tenant == u.Tenant {
				writeJSON(w, http.StatusOK, o)
				return
			}
		}
		fail(w, http.StatusNotFound, "not found")
	})
	mux.HandleFunc("GET /api/v1/admin/users", func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.user(r)
		if !ok {
			a.unauthorized(w)
			return
		}
		if u.Role != "admin" {
			fail(w, http.StatusForbidden, "administrators only")
			return
		}
		type user struct {
			Username string `json:"username"`
			Tenant   string `json:"tenant"`
			Role     string `json:"role"`
		}
		var out []user
		for _, acc := range Accounts() {
			out = append(out, user{acc.Username, acc.Tenant, acc.Role})
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("GET /api/internal/bulk-export", func(w http.ResponseWriter, _ *http.Request) {
		fail(w, http.StatusForbidden, "forbidden")
	})
	mux.HandleFunc("GET /api/v1/limited", func(w http.ResponseWriter, _ *http.Request) {
		if !a.limited.allow(o.Now(), LimitedPerSecond) {
			w.Header().Set("Retry-After", "1")
			fail(w, http.StatusTooManyRequests, "too many requests")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/v1/slow", func(w http.ResponseWriter, r *http.Request) {
		if s.wait(r) {
			writeJSON(w, http.StatusOK, map[string]string{"status": "late"})
		}
	})
	mux.HandleFunc("GET /api/v1/broken", func(w http.ResponseWriter, _ *http.Request) {
		fail(w, http.StatusInternalServerError, "internal error")
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) { fail(w, http.StatusNotFound, "not found") })

	s.handler = mux
	return s
}

func (a *api) user(r *http.Request) (Account, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return Account{}, false
	}
	return a.auth.lookup(token)
}

func (a *api) unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="lab"`)
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "a bearer token is required"})
}

func (a *api) token(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a JSON object with username and password is required"})
		return
	}
	token, ok := a.auth.login(in.Username, in.Password)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "wrong user name or password"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token, "token_type": "Bearer"})
}

func (a *api) items(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, perPage := 1, 5
	if v, err := strconv.Atoi(q.Get("page")); err == nil && v >= 1 && v <= 1000 {
		page = v
	}
	if v, err := strconv.Atoi(q.Get("per_page")); err == nil && v >= 1 && v <= 50 {
		perPage = v
	}
	all := items()
	start := min((page-1)*perPage, len(all))
	end := min(start+perPage, len(all))
	out := map[string]any{"items": all[start:end], "page": page, "per_page": perPage, "total": len(all)}
	if end < len(all) {
		next := fmt.Sprintf("/api/v1/items?page=%d&per_page=%d", page+1, perPage)
		out["next"] = next
		w.Header().Set("Link", "<"+next+`>; rel="next"`)
	}
	writeJSON(w, http.StatusOK, out)
}
