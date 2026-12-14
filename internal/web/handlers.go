package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/T3pp31/AgentRedTeaming/internal/authz"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/scope"
	"github.com/T3pp31/AgentRedTeaming/internal/snapshot"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
)

const (
	maxScopeCheckURLs = 50
	verifyTimeout     = 30 * time.Second
)

// ---------------------------------------------------------------- login

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if tok := r.URL.Query().Get("token"); tok != "" {
		if !s.tokenValid(tok) {
			s.render(w, r, http.StatusUnauthorized, "login.html", "ログイン", map[string]any{"Error": true})
			return
		}
		if err := s.newSession(w); err != nil {
			s.internalError(w, r, err)
			return
		}
		// Redirect immediately so the token does not stay in the address bar.
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if _, ok := s.session(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "login.html", "ログイン", map[string]any{})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.tokenValid(strings.TrimSpace(r.PostForm.Get("token"))) {
		s.render(w, r, http.StatusUnauthorized, "login.html", "ログイン", map[string]any{"Error": true})
		return
	}
	if err := s.newSession(w); err != nil {
		s.internalError(w, r, err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---------------------------------------------------------------- dashboard

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	targets, err := db.ListTargets(r.Context(), s.db)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "dashboard.html", "Targets", map[string]any{
		"Targets":    targets,
		"RequireDNS": s.cfg.Safety.RequireDNSTXTVerification && !s.cfg.Safety.LabMode,
	})
}

// ---------------------------------------------------------------- target create / edit

func (s *Server) handleTargetNew(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "target_form.html", "target を登録", newTargetForm(nil))
}

func (s *Server) handleTargetCreate(w http.ResponseWriter, r *http.Request) {
	form := parseTargetForm(r.PostForm, "")
	t, err := form.build()
	if err == nil {
		if _, lookupErr := db.TargetID(r.Context(), s.db, t.Target.Name); lookupErr == nil {
			err = errors.New("同じ名前の target が既にあります。既存の target を編集してください。")
		} else if !errors.Is(lookupErr, db.ErrTargetNotFound) {
			s.internalError(w, r, lookupErr)
			return
		}
	}
	if err != nil {
		form.Error = err.Error()
		s.render(w, r, http.StatusUnprocessableEntity, "target_form.html", "target を登録", form)
		return
	}
	s.saveTarget(w, r, t, "create")
}

func (s *Server) handleTargetEdit(w http.ResponseWriter, r *http.Request) {
	t, _, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "target_form.html", "target を編集", newTargetForm(t))
}

func (s *Server) handleTargetUpdate(w http.ResponseWriter, r *http.Request) {
	existing, _, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	// The name is the identity of the target and cannot be changed by the form.
	form := parseTargetForm(r.PostForm, existing.Target.Name)
	t, err := form.build()
	if err != nil {
		form.Error = err.Error()
		s.render(w, r, http.StatusUnprocessableEntity, "target_form.html", "target を編集", form)
		return
	}
	s.saveTarget(w, r, t, "update")
}

func (s *Server) saveTarget(w http.ResponseWriter, r *http.Request, t *target.Target, op string) {
	if _, err := db.UpsertTarget(r.Context(), s.db, t, s.now()); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.record(r.Context(), "ui.operation", map[string]any{
		"operation": "target." + op, "target": t.Target.Name, "scope_hash": t.ScopeHash(),
		"scope_entries": len(t.Scope), "exclusions": len(t.Exclusions), "credentials": len(t.Credentials),
	})
	http.Redirect(w, r, "/targets/"+url.PathEscape(t.Target.Name)+"?msg=target_saved", http.StatusSeeOther)
}

// loadTarget loads the target named in the path, or writes the error response.
func (s *Server) loadTarget(w http.ResponseWriter, r *http.Request) (*target.Target, db.TargetSummary, bool) {
	t, sum, err := db.LoadTarget(r.Context(), s.db, r.PathValue("name"))
	if errors.Is(err, db.ErrTargetNotFound) {
		s.fail(w, r, http.StatusNotFound, "target が見つかりません。")
		return nil, sum, false
	}
	if err != nil {
		s.internalError(w, r, err)
		return nil, sum, false
	}
	return t, sum, true
}

// ---------------------------------------------------------------- target detail

type manifestView struct {
	Exists       bool
	Approver     string
	RequestedBy  string
	ValidFrom    string
	ValidUntil   string
	Modes        []enums.ScanMode
	MaxRate      float64
	SelfAttested bool
	HashMatches  bool
	Expired      bool
	NotStarted   bool
	StateChanges bool
	Hash         string
}

type dnsRecord struct{ Name, Value string }

type scopeResult struct {
	URL     string
	Allowed bool
	Reason  string
	Entry   string
	Role    string
}

type targetView struct {
	Target      *target.Target
	Summary     db.TargetSummary
	ScopeHash   string
	Manifest    manifestView
	NeedsDNS    bool
	Domains     []string
	TokenIssued bool
	Records     []dnsRecord
	Resolvers   []string
	Modes       []enums.ScanMode
	Verify      *authz.Result
	VerifyMode  enums.ScanMode
	ScopeCheck  []scopeResult
	ScopeInput  string
	ScopeError  string
	// ScanReady and ScanNote say whether a scan can be started here and over which egress path.
	ScanReady bool
	ScanNote  string
	Scans     []db.ScanRow
	// WorkerProblems lists workers whose network self-check failed (Compose topology).
	WorkerProblems []string
}

func (s *Server) targetView(ctx context.Context, t *target.Target, sum db.TargetSummary) (*targetView, *target.Manifest, string, error) {
	v := &targetView{Target: t, Summary: sum, ScopeHash: t.ScopeHash(), Modes: enums.AllScanModes,
		VerifyMode: s.cfg.Scan.DefaultMode}
	m, hash, ok, err := db.LatestManifest(ctx, s.db, sum.ID)
	if err != nil {
		return nil, nil, "", err
	}
	if ok {
		now := s.now()
		v.Manifest = manifestView{
			Exists: true, Approver: m.Approver, RequestedBy: m.RequestedBy,
			ValidFrom: m.ValidFrom.UTC().Format(time.RFC3339), ValidUntil: m.ValidUntil.UTC().Format(time.RFC3339),
			Modes: m.AllowedModes, MaxRate: m.MaxRateLimitRPS, SelfAttested: m.SelfAttested(),
			HashMatches: m.ScopeHash == v.ScopeHash, Expired: !now.Before(m.ValidUntil.Time),
			NotStarted: now.Before(m.ValidFrom.Time), StateChanges: m.AllowStateChangingTests, Hash: hash,
		}
	} else {
		m = nil
	}
	v.Domains = authz.VerificationDomains(t)
	v.NeedsDNS = !s.cfg.Safety.LabMode && s.cfg.Safety.RequireDNSTXTVerification && len(v.Domains) > 0
	if v.NeedsDNS {
		token, issued, err := db.LookupDNSToken(ctx, s.db, t.Target.Name, v.ScopeHash)
		if err != nil {
			return nil, nil, "", err
		}
		v.TokenIssued = issued
		if issued {
			for _, d := range v.Domains {
				v.Records = append(v.Records, dnsRecord{authz.RecordName(d), authz.ExpectedTXTValue(token)})
			}
		}
		for _, r := range s.resolvers {
			v.Resolvers = append(v.Resolvers, r.Name())
		}
	}
	if p, ok := s.scans.(interface{ WorkerProblems() []string }); ok {
		v.WorkerProblems = p.WorkerProblems()
	}
	if s.scans != nil {
		v.ScanReady, v.ScanNote = s.scans.EgressReady()
	} else {
		v.ScanNote = "scan の実行機能が有効になっていません。"
	}
	if v.Scans, err = db.ListScans(ctx, s.db, sum.ID, 10); err != nil {
		return nil, nil, "", err
	}
	return v, m, hash, nil
}

func (s *Server) handleTarget(w http.ResponseWriter, r *http.Request) {
	t, sum, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	v, _, _, err := s.targetView(r.Context(), t, sum)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "target.html", t.Target.Name, v)
}

// ---------------------------------------------------------------- manifest

func (s *Server) handleManifestNew(w http.ResponseWriter, r *http.Request) {
	t, _, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "manifest_form.html", "authorization manifest", newManifestForm(t, s.now()))
}

func (s *Server) handleManifestCreate(w http.ResponseWriter, r *http.Request) {
	t, sum, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	form := parseManifestForm(r.PostForm, t)
	m, err := form.build(t)
	var raw []byte
	if err == nil {
		raw, err = yaml.Marshal(m)
	}
	var hash string
	if err == nil {
		// Round-trip through the strict parser: what is stored is exactly what will be verified.
		m, hash, err = target.ParseManifest(raw)
	}
	if err != nil {
		form.Error = err.Error()
		s.render(w, r, http.StatusUnprocessableEntity, "manifest_form.html", "authorization manifest", form)
		return
	}
	if err := db.SaveManifest(r.Context(), s.db, sum.ID, m, string(raw), hash, s.now()); err != nil {
		s.internalError(w, r, err)
		return
	}
	if err := db.SetVerificationStatus(r.Context(), s.db, sum.ID, "pending"); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.record(r.Context(), "ui.operation", map[string]any{
		"operation": "manifest.create", "target": t.Target.Name, "manifest_hash": hash, "scope_hash": m.ScopeHash,
		"approver": m.Approver, "requested_by": m.RequestedBy, "self_attested": m.SelfAttested(),
		"valid_from": m.ValidFrom.UTC().Format(time.RFC3339), "valid_until": m.ValidUntil.UTC().Format(time.RFC3339),
		"allowed_modes": m.AllowedModes, "allow_state_changing_tests": m.AllowStateChangingTests,
	})
	http.Redirect(w, r, "/targets/"+url.PathEscape(t.Target.Name)+"?msg=manifest_saved", http.StatusSeeOther)
}

// ---------------------------------------------------------------- DNS token / verify

func (s *Server) handleDNSToken(w http.ResponseWriter, r *http.Request) {
	t, _, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	_, created, err := db.EnsureDNSToken(r.Context(), s.db, t.Target.Name, t.ScopeHash(), authz.IssueToken, s.now())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	msg := "token_exists"
	if created {
		msg = "token_issued"
		// The token itself is not a secret (it is published in DNS), but it is not needed in the log.
		s.record(r.Context(), "ui.operation", map[string]any{
			"operation": "dns_token.issue", "target": t.Target.Name, "scope_hash": t.ScopeHash(),
		})
	}
	http.Redirect(w, r, "/targets/"+url.PathEscape(t.Target.Name)+"?msg="+msg, http.StatusSeeOther)
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	t, sum, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	mode, err := enums.ParseScanMode(r.PostForm.Get("mode"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, "scan mode が不正です。")
		return
	}
	v, m, hash, err := s.targetView(r.Context(), t, sum)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	in := authz.Input{Target: t, Manifest: m, ManifestHash: hash, Config: s.cfg, Mode: mode, Resolvers: s.resolvers}
	if v.NeedsDNS {
		if in.DNSToken, _, err = db.LookupDNSToken(r.Context(), s.db, t.Target.Name, v.ScopeHash); err != nil {
			s.internalError(w, r, err)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), verifyTimeout)
	defer cancel()
	res := authz.Verify(ctx, in, s.now())

	status, event := "failed", "authorization.failed"
	if res.OK {
		status, event = "verified", "authorization.verified"
	}
	if err := db.SetVerificationStatus(r.Context(), s.db, sum.ID, status); err != nil {
		s.internalError(w, r, err)
		return
	}
	// The resolver answers and the time are part of the result (design §14.8).
	s.record(r.Context(), event, map[string]any{"target": t.Target.Name, "mode": mode, "result": res})

	v.Summary.VerificationStatus, v.Verify, v.VerifyMode = status, &res, mode
	s.render(w, r, http.StatusOK, "target.html", t.Target.Name, v)
}

// ---------------------------------------------------------------- scope check

func (s *Server) handleScopeCheck(w http.ResponseWriter, r *http.Request) {
	t, sum, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	v, _, _, err := s.targetView(r.Context(), t, sum)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	v.ScopeInput = r.PostForm.Get("urls")
	m, err := scope.NewMatcher(t.Scope, t.Exclusions, snapshot.MatcherOptions(s.cfg))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	// This is an offline check: no request is sent to any of these URLs.
	lines := strings.FieldsFunc(v.ScopeInput, func(c rune) bool { return c == '\n' || c == '\r' })
	n := 0
	for _, line := range lines {
		u := strings.TrimSpace(line)
		if u == "" {
			continue
		}
		if n++; n > maxScopeCheckURLs {
			v.ScopeError = "一度に判定できる URL は 50 件までです。"
			break
		}
		d := m.CheckURL(u)
		res := scopeResult{URL: u, Allowed: d.Allowed, Reason: d.Reason, Role: string(d.Role())}
		if d.Entry != nil {
			res.Entry = d.Entry.Label()
		}
		v.ScopeCheck = append(v.ScopeCheck, res)
	}
	if n == 0 {
		v.ScopeError = "URL を1行に1つ入力してください。"
	}
	s.render(w, r, http.StatusOK, "target.html", t.Target.Name, v)
}

// ---------------------------------------------------------------- audit

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	events, err := db.ListAuditEvents(r.Context(), s.db, 200)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "audit.html", "監査ログ", map[string]any{"Events": events})
}
