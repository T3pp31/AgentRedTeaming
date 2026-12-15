// Package web implements the local Web UI (design §7.1, §13.1) and its security controls (§14.6).
//
// The UI is single-user and local-only. Every request passes, in this order:
//
//  1. Host header validation (DNS rebinding defence): only the configured loopback names are served.
//  2. Security headers, including a Content-Security-Policy without inline script.
//  3. For state-changing methods, an Origin / Sec-Fetch-Site check.
//  4. Authentication: a random token generated at startup is exchanged for an HttpOnly,
//     SameSite=Strict session cookie.
//  5. For state-changing methods, a per-session CSRF token.
//
// State changes are never performed by GET. All HTML is rendered with html/template; data that
// originates from targets or from user input is never marked as trusted HTML.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/audit"
	"github.com/T3pp31/AgentRedTeaming/internal/authz"
	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/llm"
	"github.com/T3pp31/AgentRedTeaming/internal/redact"
)

//go:embed templates/*.html static/*
var assets embed.FS

const (
	sessionCookie = "agentredteam_session"
	sessionTTL    = 12 * time.Hour
	maxBodyBytes  = 1 << 20
	maxSessions   = 64

	// contentSecurityPolicy forbids inline script and every external resource (design §14.6).
	contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; " +
		"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)

// pages lists the page templates; each is parsed together with the shared layout.
var pages = []string{"login.html", "dashboard.html", "target_form.html", "target.html", "manifest_form.html", "audit.html",
	"llm.html", "scans.html", "scan.html", "scan_confirm.html", "error.html", "endpoints.html", "finding.html"}

type session struct {
	csrf    string
	expires time.Time
}

// Options configure New.
type Options struct {
	Config config.Config
	DB     *sql.DB
	// Now is the time source; nil means time.Now.
	Now func() time.Time
	// Logger receives operational logs; nil discards them.
	Logger *slog.Logger
	// Resolvers overrides the DNS resolvers from the configuration (for tests).
	Resolvers []authz.TXTResolver
	// LLM overrides the Model Gateway built from the configuration (for tests).
	LLM ModelGateway
	// Scans is the Scan Orchestrator. When nil, scans cannot be started or controlled from the UI.
	Scans ScanController
	// Redactor is applied to audit payloads; nil applies pattern-based redaction only.
	Redactor *redact.Redactor
}

// Server is the local Web UI.
type Server struct {
	cfg       config.Config
	db        *sql.DB
	now       func() time.Time
	log       *slog.Logger
	redactor  *redact.Redactor
	resolvers []authz.TXTResolver
	llm       ModelGateway
	scans     ScanController
	token     string
	hosts     map[string]bool
	tmpl      map[string]*template.Template
	handler   http.Handler

	mu       sync.Mutex
	sessions map[string]session
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// New builds the server and generates the local auth token for this process.
func New(opts Options) (*Server, error) {
	if opts.DB == nil {
		return nil, errors.New("web: database is required")
	}
	token, err := randomToken()
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: opts.Config, db: opts.DB, now: opts.Now, log: opts.Logger, redactor: opts.Redactor,
		resolvers: opts.Resolvers, token: token, sessions: map[string]session{}, tmpl: map[string]*template.Template{},
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.redactor == nil {
		s.redactor = redact.New(nil)
	}
	if s.resolvers == nil {
		for _, r := range opts.Config.Safety.DNSResolvers {
			s.resolvers = append(s.resolvers, authz.NewNetResolver(r))
		}
	}
	s.hosts = allowedHosts(opts.Config.UI)
	s.llm = opts.LLM
	s.scans = opts.Scans
	if s.llm == nil {
		gw, err := llm.New(llm.Options{Config: opts.Config.LLM, Redactor: s.redactor,
			Audit: func(eventType, scanID, taskID string, payload map[string]any) {
				ev, err := audit.NewEvent(eventType, scanID, taskID, "model-gateway", payload, s.redactor, s.now())
				if err == nil {
					err = db.InsertAuditEvent(context.Background(), s.db, ev.EventID, scanID, taskID, ev.Actor, ev.EventType, ev.Payload, ev.CreatedAt)
				}
				if err != nil {
					s.log.Error("audit event not stored", "event_type", eventType, "err", err)
				}
			}})
		if err != nil {
			return nil, fmt.Errorf("web: %w", err)
		}
		s.llm = gw
	}
	for _, p := range pages {
		t, err := template.New("layout.html").Funcs(template.FuncMap{"httpClass": httpClass}).ParseFS(assets, "templates/layout.html", "templates/"+p)
		if err != nil {
			return nil, fmt.Errorf("web: parse %s: %w", p, err)
		}
		s.tmpl[p] = t
	}
	s.handler = s.middleware(s.routes())
	return s, nil
}

// allowedHosts returns the exact Host header values that are served. Anything else is rejected,
// which defeats DNS rebinding: an attacker-controlled name that resolves to 127.0.0.1 still sends
// its own name in the Host header.
func allowedHosts(ui config.UI) map[string]bool {
	port := strconv.Itoa(ui.Port)
	hosts := map[string]bool{
		net.JoinHostPort("127.0.0.1", port): true,
		net.JoinHostPort("localhost", port): true,
		net.JoinHostPort("::1", port):       true,
	}
	if ui.ExposeToNetwork {
		hosts[net.JoinHostPort(ui.BindHost, port)] = true
	}
	return hosts
}

// Token returns the local auth token to show to the operator at startup.
func (s *Server) Token() string { return s.token }

// Addr returns the listen address from the configuration.
func (s *Server) Addr() string {
	host := s.cfg.UI.BindHost
	if host == "localhost" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(s.cfg.UI.Port))
}

// LoginURL returns the one-step sign-in URL printed at startup.
func (s *Server) LoginURL() string {
	return "http://" + s.BrowserAddr() + "/login?token=" + url.QueryEscape(s.token)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

// ListenAndServe serves until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.Addr(),
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	static, _ := fs.Sub(assets, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))

	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /logout", s.handleLogout)

	mux.HandleFunc("GET /{$}", s.handleDashboard)
	mux.HandleFunc("GET /targets/new", s.handleTargetNew)
	mux.HandleFunc("POST /targets", s.handleTargetCreate)
	mux.HandleFunc("GET /targets/{name}", s.handleTarget)
	mux.HandleFunc("GET /targets/{name}/edit", s.handleTargetEdit)
	mux.HandleFunc("POST /targets/{name}", s.handleTargetUpdate)
	mux.HandleFunc("GET /targets/{name}/manifest/new", s.handleManifestNew)
	mux.HandleFunc("POST /targets/{name}/manifest", s.handleManifestCreate)
	mux.HandleFunc("POST /targets/{name}/dns-token", s.handleDNSToken)
	mux.HandleFunc("POST /targets/{name}/verify", s.handleVerify)
	mux.HandleFunc("POST /targets/{name}/scope-check", s.handleScopeCheck)
	mux.HandleFunc("GET /audit", s.handleAudit)
	mux.HandleFunc("GET /llm", s.handleLLM)
	mux.HandleFunc("POST /llm/check", s.handleLLMCheck)
	mux.HandleFunc("GET /scans", s.handleScans)
	mux.HandleFunc("POST /targets/{name}/scans", s.handleScanStart)
	mux.HandleFunc("GET /scans/{id}", s.handleScan)
	mux.HandleFunc("GET /scans/{id}/confirm/{action}", s.handleScanConfirm)
	mux.HandleFunc("GET /scans/{id}/files/{file}", s.handleScanDownload)
	mux.HandleFunc("GET /scans/{id}/endpoints", s.handleScanEndpoints)
	mux.HandleFunc("GET /scans/{id}/findings/{fid}", s.handleFinding)
	mux.HandleFunc("GET /scans/{id}/findings/{fid}/evidence/{eid}", s.handleEvidenceDownload)
	mux.HandleFunc("POST /scans/{id}/{action}", s.handleScanAction)
	return mux
}

func isSafeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func isPublicPath(p string) bool {
	return p == "/login" || strings.HasPrefix(p, "/static/")
}

type ctxKey int

const sessionKey ctxKey = 0

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")

		if !s.hosts[strings.ToLower(r.Host)] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		unsafe := !isSafeMethod(r.Method)
		if unsafe {
			if !s.sameOrigin(r) {
				http.Error(w, "cross-origin request rejected", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "invalid form", http.StatusBadRequest)
				return
			}
		}
		if isPublicPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		sess, ok := s.session(r)
		if !ok {
			if unsafe {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if unsafe && subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(sess.csrf)) != 1 {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	})
}

// sameOrigin rejects state-changing requests that a browser marks as coming from another site.
// Requests without these headers (curl, the CLI) are still subject to the session and CSRF checks.
func (s *Server) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "http" || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}

func (s *Server) session(r *http.Request) (session, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[c.Value]
	if !ok {
		return session{}, false
	}
	if !s.now().Before(sess.expires) {
		delete(s.sessions, c.Value)
		return session{}, false
	}
	return sess, true
}

func (s *Server) newSession(w http.ResponseWriter) error {
	id, err := randomToken()
	if err != nil {
		return err
	}
	csrf, err := randomToken()
	if err != nil {
		return err
	}
	now := s.now()
	s.mu.Lock()
	for k, v := range s.sessions {
		if !now.Before(v.expires) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= maxSessions {
		s.mu.Unlock()
		return errors.New("too many sessions")
	}
	s.sessions[id] = session{csrf: csrf, expires: now.Add(sessionTTL)}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		MaxAge: int(sessionTTL.Seconds()),
	})
	return nil
}

func (s *Server) tokenValid(candidate string) bool {
	return candidate != "" && subtle.ConstantTimeCompare([]byte(candidate), []byte(s.token)) == 1
}

// view is the data passed to every template.
type view struct {
	Title    string
	CSRF     string
	LoggedIn bool
	LabMode  bool
	Exposed  bool
	Flash    string
	// Refresh, when positive, reloads the page after that many seconds (progress of a running scan).
	Refresh int
	Data    any
}

// flashMessages maps the ?msg= key to fixed text, so request data is never echoed as a message.
var flashMessages = map[string]string{
	"target_saved":   "target を保存しました。scope が変わった場合は、manifest と DNS TXT の再設定が必要です。",
	"manifest_saved": "authorization manifest を保存しました。",
	"token_issued":   "DNS TXT verification token を発行しました。下のレコードを DNS に公開してください。",
	"token_exists":   "この scope の token は発行済みです。scope を変更しない限り同じ値を使います。",
	"scan_pause":     "一時停止を受け付けました。進行中のリクエストを止め、対象への通信経路を閉じます。",
	"scan_resume":    "再開を受け付けました。認可を再確認してから続行します。",
	"scan_stop":      "終了を受け付けました。収集済みの結果は保持されます。",
}

// viewFor builds the data common to every page.
func (s *Server) viewFor(r *http.Request, title string, data any) view {
	v := view{Title: title, LabMode: s.cfg.Safety.LabMode, Exposed: s.cfg.UI.ExposeToNetwork && !s.cfg.UI.PublishedLocally, Data: data,
		Flash: flashMessages[r.URL.Query().Get("msg")]}
	if sess, ok := r.Context().Value(sessionKey).(session); ok {
		v.CSRF, v.LoggedIn = sess.csrf, true
	}
	return v
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page, title string, data any) {
	s.renderView(w, status, page, s.viewFor(r, title, data))
}

func (s *Server) renderView(w http.ResponseWriter, status int, page string, v view) {
	var buf strings.Builder
	if err := s.tmpl[page].ExecuteTemplate(&buf, "layout.html", v); err != nil {
		s.log.Error("render failed", "page", page, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(buf.String()))
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.render(w, r, status, "error.html", "エラー", map[string]any{"Status": status, "Message": msg})
}

// internalError logs the cause and shows a generic message, so internal details and any secret in
// an error string never reach the page.
func (s *Server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("request failed", "path", r.URL.Path, "err", err)
	s.fail(w, r, http.StatusInternalServerError, "内部エラーが発生しました。ログを確認してください。")
}

// record stores a redacted audit event for a UI operation (design §7.1: every operation is audited).
func (s *Server) record(ctx context.Context, eventType string, payload any) {
	ev, err := audit.NewEvent(eventType, "", "", "operator", payload, s.redactor, s.now())
	if err == nil {
		err = db.InsertAuditEvent(ctx, s.db, ev.EventID, "", "", ev.Actor, ev.EventType, ev.Payload, ev.CreatedAt)
	}
	if err != nil {
		s.log.Error("audit event not stored", "event_type", eventType, "err", err)
	}
}

// BrowserAddr returns the address to open in a browser. In a container the listener binds all
// interfaces, but the port is published on the host's loopback interface.
func (s *Server) BrowserAddr() string {
	if s.cfg.UI.PublishedLocally {
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(s.cfg.UI.Port))
	}
	return s.Addr()
}
