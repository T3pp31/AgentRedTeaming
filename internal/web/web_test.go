package web_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/authz"
	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/llm"
	tf "github.com/T3pp31/AgentRedTeaming/internal/testfixture"
	"github.com/T3pp31/AgentRedTeaming/internal/web"
)

const host = "127.0.0.1:8765"

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

type env struct {
	t         *testing.T
	srv       *web.Server
	now       time.Time
	resolvers []*tf.FakeResolver
	cookie    *http.Cookie
	csrf      string
}

func newEnv(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	conn, err := db.Init(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	cfg := config.Default()
	if mutate != nil {
		mutate(&cfg)
	}
	e := &env{t: t, now: tf.Now}
	e.resolvers = []*tf.FakeResolver{{ID: "r1", Records: map[string][]string{}}, {ID: "r2", Records: map[string][]string{}}}
	srv, err := web.New(web.Options{Config: cfg, DB: conn, Now: func() time.Time { return e.now },
		Resolvers: []authz.TXTResolver{e.resolvers[0], e.resolvers[1]}})
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	return e
}

type reqOpt func(*http.Request)

func withHost(h string) reqOpt      { return func(r *http.Request) { r.Host = h } }
func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }
func withoutCookie() reqOpt         { return func(r *http.Request) { r.Header.Del("Cookie") } }
func (e *env) get(path string, opts ...reqOpt) *httptest.ResponseRecorder {
	return e.do(http.MethodGet, path, nil, opts...)
}

func (e *env) do(method, path string, form url.Values, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	r := httptest.NewRequest(method, "http://"+host+path, body)
	r.Host = host
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if e.cookie != nil {
		r.AddCookie(e.cookie)
	}
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	return w
}

// post submits a form with the session's CSRF token.
func (e *env) post(path string, form url.Values, opts ...reqOpt) *httptest.ResponseRecorder {
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf", e.csrf)
	return e.do(http.MethodPost, path, form, opts...)
}

func (e *env) login() {
	e.t.Helper()
	w := e.get("/login?token=" + url.QueryEscape(e.srv.Token()))
	if w.Code != http.StatusSeeOther {
		e.t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	e.cookie = w.Result().Cookies()[0]
	m := csrfRE.FindStringSubmatch(e.get("/").Body.String())
	if m == nil {
		e.t.Fatal("no CSRF token in page")
	}
	e.csrf = m[1]
}

func targetForm() url.Values {
	return url.Values{
		"name": {"example-staging"}, "owner": {"security-team"}, "environment": {"staging"},
		"scope_value": {"*.staging.example.test", "idp.example.test", ""},
		"scope_type":  {"auto", "auto", "auto"},
		"scope_role":  {"testable", "supporting_only", "testable"},
		"scope_ports": {"", "", ""},
		"excl_type":   {"path_prefix", "hostname"},
		"excl_value":  {"/api/internal/bulk-export", ""},
		"excl_host":   {"api.staging.example.test", ""},
		"excl_reason": {"bulk export out of scope", ""},
		"cred_name":   {"admin-a", ""}, "cred_role": {"admin", ""}, "cred_tenant": {"tenant-a", ""},
		"cred_username_ref": {"", ""}, "cred_secret_ref": {"env:ADMIN_A_PW", ""}, "cred_totp_ref": {"", ""},
		"cred_login_url": {"", ""}, "cred_note": {"", ""},
	}
}

func manifestForm() url.Values {
	return url.Values{
		"approver": {"ciso@example.test"}, "requested_by": {"engineer@example.test"},
		"valid_from": {"2026-12-14T00:00"}, "valid_until": {"2027-01-14T00:00"},
		"modes": {"enumeration_only", "authenticated"}, "max_rate": {"5"}, "confirm": {"on"},
	}
}

func (e *env) createTarget() {
	e.t.Helper()
	if w := e.post("/targets", targetForm()); w.Code != http.StatusSeeOther {
		e.t.Fatalf("create target: %d %s", w.Code, w.Body)
	}
}

func mustContain(t *testing.T, body string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(body, s) {
			t.Errorf("page should contain %q", s)
		}
	}
}

// ---------------------------------------------------------------- authentication (§14.6)

func TestRequiresAuthentication(t *testing.T) {
	e := newEnv(t, nil)
	for _, p := range []string{"/", "/targets/new", "/targets/x", "/audit"} {
		w := e.get(p)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
			t.Errorf("GET %s without session: %d %s", p, w.Code, w.Header().Get("Location"))
		}
	}
	for _, p := range []string{"/targets", "/targets/x/verify", "/targets/x/dns-token", "/logout"} {
		if w := e.do(http.MethodPost, p, url.Values{"csrf": {"x"}}); w.Code != http.StatusUnauthorized {
			t.Errorf("POST %s without session: %d", p, w.Code)
		}
	}
	if w := e.get("/login"); w.Code != http.StatusOK {
		t.Errorf("login page: %d", w.Code)
	}
	if w := e.get("/static/app.css"); w.Code != http.StatusOK {
		t.Errorf("static asset: %d", w.Code)
	}
}

func TestLoginTokenAndCookieFlags(t *testing.T) {
	e := newEnv(t, nil)
	for _, bad := range []string{"wrong", e.srv.Token() + "x", strings.ToUpper(e.srv.Token())} {
		w := e.get("/login?token=" + url.QueryEscape(bad))
		if w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
			t.Errorf("token %q must be rejected: %d", bad, w.Code)
		}
	}
	if w := e.do(http.MethodPost, "/login", url.Values{"token": {"wrong"}}); w.Code != http.StatusUnauthorized {
		t.Errorf("POST login with wrong token: %d", w.Code)
	}
	w := e.do(http.MethodPost, "/login", url.Values{"token": {e.srv.Token()}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("POST login: %d", w.Code)
	}
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Errorf("session cookie flags: %+v", c)
	}
	if c.Value == e.srv.Token() {
		t.Error("the session cookie must not be the login token itself")
	}
	if len(e.srv.Token()) < 40 {
		t.Errorf("token too short: %d", len(e.srv.Token()))
	}
	other := newEnv(t, nil)
	if other.srv.Token() == e.srv.Token() {
		t.Error("each start must generate a new token")
	}
}

func TestSessionExpiryAndLogout(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	if e.get("/").Code != http.StatusOK {
		t.Fatal("session should be valid")
	}
	e.now = e.now.Add(13 * time.Hour)
	if e.get("/").Code != http.StatusSeeOther {
		t.Error("session must expire")
	}
	e.now = tf.Now
	e.login()
	if w := e.post("/logout", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("logout: %d", w.Code)
	}
	if e.get("/").Code != http.StatusSeeOther {
		t.Error("session must be invalid after logout")
	}
}

// ---------------------------------------------------------------- DNS rebinding / CSRF (§14.6)

func TestHostHeaderValidation(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	for _, h := range []string{"evil.example.com:8765", "evil.example.com", "127.0.0.1:9999", "127.0.0.1",
		"127.0.0.1.nip.io:8765", "192.168.1.10:8765", "0.0.0.0:8765", ""} {
		for _, p := range []string{"/", "/login", "/static/app.css"} {
			if w := e.get(p, withHost(h)); w.Code != http.StatusForbidden {
				t.Errorf("Host %q on %s must be rejected, got %d", h, p, w.Code)
			}
		}
	}
	for _, h := range []string{"127.0.0.1:8765", "localhost:8765", "LOCALHOST:8765", "[::1]:8765"} {
		if w := e.get("/", withHost(h)); w.Code != http.StatusOK {
			t.Errorf("Host %q should be served, got %d", h, w.Code)
		}
	}
}

func TestCSRFAndCrossOrigin(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	form := targetForm()

	if w := e.do(http.MethodPost, "/targets", form); w.Code != http.StatusForbidden {
		t.Errorf("POST without CSRF token: %d", w.Code)
	}
	form.Set("csrf", "guess")
	if w := e.do(http.MethodPost, "/targets", form); w.Code != http.StatusForbidden {
		t.Errorf("POST with wrong CSRF token: %d", w.Code)
	}
	for name, opt := range map[string]reqOpt{
		"foreign Origin":   withHeader("Origin", "http://evil.example.com"),
		"same host https":  withHeader("Origin", "https://127.0.0.1:8765"),
		"other local port": withHeader("Origin", "http://127.0.0.1:3000"),
		"null Origin":      withHeader("Origin", "null"),
		"cross-site fetch": withHeader("Sec-Fetch-Site", "cross-site"),
		"same-site fetch":  withHeader("Sec-Fetch-Site", "same-site"),
	} {
		// Even with a valid session and CSRF token, a cross-origin request is refused.
		if w := e.post("/targets", targetForm(), opt); w.Code != http.StatusForbidden {
			t.Errorf("%s: got %d", name, w.Code)
		}
		if w := e.do(http.MethodPost, "/login", url.Values{"token": {e.srv.Token()}}, opt, withoutCookie()); w.Code != http.StatusForbidden {
			t.Errorf("%s on /login: got %d", name, w.Code)
		}
	}
	if w := e.get("/"); strings.Contains(w.Body.String(), "example-staging") {
		t.Fatal("no target may have been created by the rejected requests")
	}
	if w := e.post("/targets", targetForm(), withHeader("Origin", "http://127.0.0.1:8765"), withHeader("Sec-Fetch-Site", "same-origin")); w.Code != http.StatusSeeOther {
		t.Errorf("same-origin POST should succeed: %d %s", w.Code, w.Body)
	}
}

func TestStateChangesAreNeverGET(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	e.createTarget()
	for _, p := range []string{"/targets/example-staging/verify", "/targets/example-staging/dns-token",
		"/targets/example-staging/manifest", "/targets/example-staging/scope-check", "/logout", "/targets"} {
		if w := e.get(p + "?csrf=" + url.QueryEscape(e.csrf)); w.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s must be 405, got %d", p, w.Code)
		}
	}
	for _, m := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch} {
		if w := e.do(m, "/targets/example-staging", url.Values{"csrf": {e.csrf}}); w.Code != http.StatusMethodNotAllowed && w.Code != http.StatusForbidden {
			t.Errorf("%s must be refused, got %d", m, w.Code)
		}
	}
}

func TestSecurityHeadersAndNoInlineScript(t *testing.T) {
	e := newEnv(t, nil)
	check := func(name string, w *httptest.ResponseRecorder) {
		h := w.Header()
		csp := h.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'self'", "script-src 'self'", "object-src 'none'", "base-uri 'none'",
			"frame-ancestors 'none'", "form-action 'self'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: CSP lacks %q", name, want)
			}
		}
		if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
			t.Errorf("%s: CSP must not allow inline script: %s", name, csp)
		}
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" ||
			h.Get("Referrer-Policy") != "no-referrer" || h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: missing security headers: %v", name, h)
		}
	}
	check("login", e.get("/login"))
	check("redirect", e.get("/"))
	check("forbidden host", e.get("/", withHost("evil.example.com")))
	e.login()
	e.createTarget()
	e.post("/targets/example-staging/manifest", manifestForm())
	inline := regexp.MustCompile(`(?i)<script|\son[a-z]+\s*=|\sstyle\s*=|javascript:`)
	for _, p := range []string{"/", "/targets/new", "/targets/example-staging", "/targets/example-staging/edit",
		"/targets/example-staging/manifest/new", "/audit"} {
		w := e.get(p)
		check(p, w)
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", p, w.Code)
		}
		if m := inline.FindString(w.Body.String()); m != "" {
			t.Errorf("%s contains inline script/style %q, which the CSP forbids", p, m)
		}
	}
}

func TestBodySizeLimit(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	form := targetForm()
	form.Set("owner", strings.Repeat("a", 2<<20))
	if w := e.post("/targets", form); w.Code != http.StatusBadRequest {
		t.Errorf("oversized body: %d", w.Code)
	}
}

// ---------------------------------------------------------------- output safety (§14.6)

func TestUntrustedTextIsEscaped(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	form := targetForm()
	form.Set("owner", `<script>alert("owner")</script>`)
	form["excl_reason"] = []string{`"><img src=x onerror=alert(1)>`, ""}
	form["cred_role"] = []string{`<b onmouseover=alert(2)>admin</b>`, ""}
	if w := e.post("/targets", form); w.Code != http.StatusSeeOther {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	mf := manifestForm()
	mf.Set("approver", `<script>alert("approver")</script>`)
	if w := e.post("/targets/example-staging/manifest", mf); w.Code != http.StatusSeeOther {
		t.Fatalf("manifest: %d %s", w.Code, w.Body)
	}
	check := e.post("/targets/example-staging/scope-check", url.Values{
		"urls": {"https://app.staging.example.test/\"><script>alert(3)</script>\njavascript:alert(4)"}})

	pages := map[string]string{
		"dashboard": e.get("/").Body.String(),
		"detail":    e.get("/targets/example-staging").Body.String(),
		"edit":      e.get("/targets/example-staging/edit").Body.String(),
		"manifest":  e.get("/targets/example-staging/manifest/new").Body.String(),
		"audit":     e.get("/audit").Body.String(),
		"scope":     check.Body.String(),
	}
	// Escaped text may still contain the letters "onerror="; what matters is that no injected tag
	// survives. Attribute break-out is checked separately below.
	live := regexp.MustCompile(`(?i)<script|<img|<b on`)
	for name, body := range pages {
		if m := live.FindString(body); m != "" {
			t.Errorf("%s: unescaped markup %q reached the page", name, m)
		}
	}
	mustContain(t, pages["detail"], "&lt;script&gt;alert(&#34;owner&#34;)&lt;/script&gt;", "&lt;img src=x onerror=alert(1)&gt;")
	mustContain(t, pages["scope"], "&lt;script&gt;alert(3)&lt;/script&gt;", "拒否")
	// Inside an attribute the quote is escaped too, so the value cannot break out of the attribute.
	mustContain(t, pages["edit"], `value="&#34;&gt;&lt;img src=x onerror=alert(1)&gt;"`)
}

func TestLiteralSecretsAreRejectedAndNotEchoed(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	form := targetForm()
	form["cred_secret_ref"] = []string{"hunter2-my-real-password", ""}
	form["cred_totp_ref"] = []string{"JBSWY3DPEHPK3PXP", ""}
	w := e.post("/targets", form)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("literal secret must be rejected: %d", w.Code)
	}
	for _, page := range []string{w.Body.String(), e.get("/").Body.String(), e.get("/audit").Body.String()} {
		if strings.Contains(page, "hunter2-my-real-password") || strings.Contains(page, "JBSWY3DPEHPK3PXP") {
			t.Fatal("a literal secret typed into the form must never be shown again")
		}
	}
	mustContain(t, w.Body.String(), "admin-a", "*.staging.example.test") // the rest of the input is kept
	if strings.Contains(e.get("/").Body.String(), "example-staging") {
		t.Error("the target must not have been saved")
	}
}

// ---------------------------------------------------------------- workflow

func TestTargetValidationUsesTheSameRulesAsTheCLI(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	cases := map[string]func(url.Values){
		"userinfo host":       func(f url.Values) { f["scope_value"] = []string{"user@app.example.test", "", ""} },
		"numeric host":        func(f url.Values) { f["scope_value"] = []string{"2130706433", "", ""} },
		"oversized cidr":      func(f url.Values) { f["scope_value"] = []string{"93.184.0.0/16", "", ""} },
		"no testable entry":   func(f url.Values) { f["scope_role"] = []string{"supporting_only", "supporting_only", "testable"} },
		"exclusion no reason": func(f url.Values) { f["excl_reason"] = []string{" ", ""} },
		"bad environment":     func(f url.Values) { f.Set("environment", "prod") },
		"bad name":            func(f url.Values) { f.Set("name", "../etc") },
		"bad port":            func(f url.Values) { f["scope_ports"] = []string{"http", "", ""} },
	}
	for name, mutate := range cases {
		f := targetForm()
		mutate(f)
		if w := e.post("/targets", f); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: want 422, got %d", name, w.Code)
		}
	}
	e.createTarget()
	if w := e.post("/targets", targetForm()); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("duplicate name must be rejected, got %d", w.Code)
	}
	if w := e.get("/targets/does-not-exist"); w.Code != http.StatusNotFound {
		t.Errorf("unknown target: %d", w.Code)
	}
}

func TestFullAuthorizationFlow(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	e.createTarget()

	detail := e.get("/targets/example-staging").Body.String()
	mustContain(t, detail, "*.staging.example.test", "wildcard", "supporting_only", "bulk export out of scope",
		"env:ADMIN_A_PW", "manifest がありません", "pending")

	// Verifying without a manifest fails closed.
	w := e.post("/targets/example-staging/verify", url.Values{"mode": {"enumeration_only"}})
	mustContain(t, w.Body.String(), "認可の検証に失敗しました", "authorization manifest is required")

	if w := e.post("/targets/example-staging/manifest", manifestForm()); w.Code != http.StatusSeeOther {
		t.Fatalf("manifest: %d %s", w.Code, w.Body)
	}
	mustContain(t, e.get("/targets/example-staging").Body.String(), "ciso@example.test", "enumeration_only", "TXT レコードの値を発行")

	// Issue the TXT token; a second request returns the same value.
	if w := e.post("/targets/example-staging/dns-token", nil); !strings.Contains(w.Header().Get("Location"), "msg=token_issued") {
		t.Fatalf("dns-token: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := e.post("/targets/example-staging/dns-token", nil); !strings.Contains(w.Header().Get("Location"), "msg=token_exists") {
		t.Fatalf("second dns-token: %s", w.Header().Get("Location"))
	}
	detail = e.get("/targets/example-staging").Body.String()
	value := regexp.MustCompile(`agentredteam-verify=[A-Za-z0-9_-]+`).FindString(detail)
	if value == "" || !strings.Contains(detail, "_agentredteam-verify.staging.example.test") {
		t.Fatal("TXT record not shown")
	}

	// Not published yet -> fails. Published on one resolver only -> still fails.
	verify := func() string {
		return e.post("/targets/example-staging/verify", url.Values{"mode": {"enumeration_only"}}).Body.String()
	}
	mustContain(t, verify(), "認可の検証に失敗しました", "DNS TXT verification missing")
	e.resolvers[0].Records["_agentredteam-verify.staging.example.test"] = []string{value}
	mustContain(t, verify(), "認可の検証に失敗しました")
	mustContain(t, e.get("/").Body.String(), "failed")

	e.resolvers[1].Records["_agentredteam-verify.staging.example.test"] = []string{value}
	mustContain(t, verify(), "認可の検証に成功しました", "r1", "r2")
	mustContain(t, e.get("/").Body.String(), "verified")

	// A mode the manifest does not allow is refused.
	w = e.post("/targets/example-staging/verify", url.Values{"mode": {"white_box"}})
	mustContain(t, w.Body.String(), "認可の検証に失敗しました", "not allowed by the manifest")
	if w := e.post("/targets/example-staging/verify", url.Values{"mode": {"yolo"}}); w.Code != http.StatusBadRequest {
		t.Errorf("unknown mode: %d", w.Code)
	}

	// Every operation and both verification outcomes are in the audit log, including resolver answers.
	audit := e.get("/audit").Body.String()
	mustContain(t, audit, "target.create", "manifest.create", "dns_token.issue", "authorization.failed", "authorization.verified", "r2")
}

func TestScopeEditInvalidatesManifestAndToken(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	e.createTarget()
	e.post("/targets/example-staging/manifest", manifestForm())
	e.post("/targets/example-staging/dns-token", nil)
	before := regexp.MustCompile(`agentredteam-verify=[A-Za-z0-9_-]+`).FindString(e.get("/targets/example-staging").Body.String())
	for _, r := range e.resolvers {
		r.Records["_agentredteam-verify.staging.example.test"] = []string{before}
	}

	// Widen the scope. The name in the form is ignored: the path decides which target is edited.
	form := targetForm()
	form.Set("name", "some-other-name")
	form["scope_value"] = []string{"*.staging.example.test", "idp.example.test", "*.prod.example.test"}
	if w := e.post("/targets/example-staging", form); w.Code != http.StatusSeeOther {
		t.Fatalf("update: %d %s", w.Code, w.Body)
	}
	detail := e.get("/targets/example-staging").Body.String()
	mustContain(t, detail, "*.prod.example.test", "manifest 作成後に scope が変更されています", "TXT レコードの値を発行", "pending")
	if strings.Contains(detail, before) {
		t.Error("the old TXT value must not be offered for the new scope")
	}
	if strings.Contains(e.get("/").Body.String(), "some-other-name") {
		t.Error("the target must not be renamed through the form")
	}
	w := e.post("/targets/example-staging/verify", url.Values{"mode": {"enumeration_only"}})
	mustContain(t, w.Body.String(), "認可の検証に失敗しました", "scope_hash does not match")
}

func TestManifestFormValidation(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	e.createTarget()
	cases := map[string]func(url.Values){
		"not confirmed":   func(f url.Values) { f.Del("confirm") },
		"no modes":        func(f url.Values) { f.Del("modes") },
		"unknown mode":    func(f url.Values) { f["modes"] = []string{"yolo"} },
		"reversed window": func(f url.Values) { f.Set("valid_until", "2026-01-01T00:00") },
		"bad date":        func(f url.Values) { f.Set("valid_from", "tomorrow") },
		"no approver":     func(f url.Values) { f.Set("approver", " ") },
		"huge rate":       func(f url.Values) { f.Set("max_rate", "100000") },
	}
	for name, mutate := range cases {
		f := manifestForm()
		mutate(f)
		if w := e.post("/targets/example-staging/manifest", f); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: want 422, got %d", name, w.Code)
		}
	}
	mustContain(t, e.get("/targets/example-staging").Body.String(), "manifest がありません")

	f := manifestForm()
	f.Set("requested_by", "CISO@example.test")
	e.post("/targets/example-staging/manifest", f)
	mustContain(t, e.get("/targets/example-staging").Body.String(), "self-attested")
}

func TestScopeCheckIsOfflineAndBounded(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	e.createTarget()
	w := e.post("/targets/example-staging/scope-check", url.Values{"urls": {strings.Join([]string{
		"https://app.staging.example.test/",
		"https://api.staging.example.test/api/internal/%2562ulk-export",
		"https://evil.example.com/",
		"http://169.254.169.254/latest/meta-data/",
		"https://idp.example.test/authorize",
	}, "\r\n")}})
	body := w.Body.String()
	mustContain(t, body, "in_scope", "excluded_path", "out_of_scope_host", "supporting_only")
	if got := strings.Count(body, ">許可<"); got != 2 {
		t.Errorf("want 2 allowed URLs, got %d", got)
	}
	for _, r := range e.resolvers {
		if len(r.Queries) != 0 {
			t.Error("scope check must not perform any lookup")
		}
	}
	many := strings.Repeat("https://app.staging.example.test/\n", 60)
	mustContain(t, e.post("/targets/example-staging/scope-check", url.Values{"urls": {many}}).Body.String(), "50 件まで")
	mustContain(t, e.post("/targets/example-staging/scope-check", url.Values{"urls": {"  \n"}}).Body.String(), "1行に1つ")
}

func TestLabModeNeedsNoDNS(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Safety.LabMode, c.Safety.AllowPrivateNetworks = true, true })
	e.login()
	f := targetForm()
	f.Set("name", "local-lab")
	f.Set("environment", "lab")
	f["scope_value"] = []string{"172.30.0.0/24", "lab-app", ""}
	f["scope_role"] = []string{"testable", "testable", "testable"}
	f["excl_value"], f["excl_reason"], f["excl_host"] = []string{"", ""}, []string{"", ""}, []string{"", ""}
	if w := e.post("/targets", f); w.Code != http.StatusSeeOther {
		t.Fatalf("create lab target: %d %s", w.Code, w.Body)
	}
	e.post("/targets/local-lab/manifest", manifestForm())
	detail := e.get("/targets/local-lab").Body.String()
	mustContain(t, detail, "lab mode", "DNS TXT の確認は不要です", "cidr")
	w := e.post("/targets/local-lab/verify", url.Values{"mode": {"enumeration_only"}})
	mustContain(t, w.Body.String(), "認可の検証に成功しました")
	for _, r := range e.resolvers {
		if len(r.Queries) != 0 {
			t.Error("lab mode must not query DNS")
		}
	}
}

func TestListenAddressIsLoopbackByDefault(t *testing.T) {
	e := newEnv(t, nil)
	if e.srv.Addr() != "127.0.0.1:8765" {
		t.Errorf("default address: %s", e.srv.Addr())
	}
	if !strings.HasPrefix(e.srv.LoginURL(), "http://127.0.0.1:8765/login?token=") {
		t.Errorf("login URL: %s", e.srv.LoginURL())
	}
}

// ---------------------------------------------------------------- LLM page

type fakeGateway struct {
	result llm.CheckResult
	checks int
}

func (f *fakeGateway) Check(context.Context) llm.CheckResult { f.checks++; return f.result }
func (f *fakeGateway) Model(p llm.Profile) string            { return "local-" + string(p) }
func (f *fakeGateway) Endpoint() string                      { return "http://localhost:11434/v1" }

func TestLLMPageRunsOnlyTheSelfTest(t *testing.T) {
	gw := &fakeGateway{result: llm.CheckResult{Endpoint: "http://localhost:11434/v1", Reachable: true, Structured: true, OK: true, Errors: []string{}}}
	conn, err := db.Init(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	srv, err := web.New(web.Options{Config: config.Default(), DB: conn, Now: func() time.Time { return tf.Now }, LLM: gw})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, srv: srv, now: tf.Now}
	e.login()

	page := e.get("/llm").Body.String()
	mustContain(t, page, "http://localhost:11434/v1", "local-planner", "ローカル", "接続を確認")
	if gw.checks != 0 {
		t.Fatal("viewing the page must not call the model")
	}
	if w := e.get("/llm/check"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("the check must not run by GET: %d", w.Code)
	}
	mustContain(t, e.post("/llm/check", nil).Body.String(), "LLM は利用できます")
	if gw.checks != 1 {
		t.Fatalf("want 1 check, got %d", gw.checks)
	}

	gw.result = llm.CheckResult{Endpoint: "x", Errors: []string{`model local-planner: <script>alert(1)</script>`}}
	body := e.post("/llm/check", nil).Body.String()
	mustContain(t, body, "LLM を利用できません", "&lt;script&gt;alert(1)&lt;/script&gt;")
	if strings.Contains(body, "<script>") {
		t.Error("errors from the endpoint are untrusted text and must be escaped")
	}
	mustContain(t, e.get("/audit").Body.String(), "llm.check")
}
