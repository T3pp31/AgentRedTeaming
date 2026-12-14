package redact_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/audit"
	"github.com/T3pp31/AgentRedTeaming/internal/redact"
)

func TestPatternRedaction(t *testing.T) {
	cases := map[string]string{
		"Authorization: Bearer abcdefghijklmnop.qrstuv":                        "abcdefghijklmnop",
		"cookie: session=abcdef123456":                                         "abcdef123456",
		"Set-Cookie: sid=deadbeefcafebabe; HttpOnly":                           "deadbeefcafebabe",
		"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4":    "dozjgNryP4",
		"key=sk-proj-ABCDEFGHIJKLMNOPQRSTUV":                                   "ABCDEFGHIJKLMNOP",
		"aws AKIAIOSFODNN7EXAMPLE":                                             "AKIAIOSFODNN7EXAMPLE",
		"otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example":  "JBSWY3DPEHPK3PXP",
		"password=hunter2hunter2":                                              "hunter2hunter2",
		`{"access_token": "abc.def.ghi-123456"}`:                               "abc.def.ghi-123456",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----": "MIIE",
	}
	r := redact.New(nil)
	for in, secret := range cases {
		out := r.Text(in)
		if strings.Contains(out, secret) || !strings.Contains(out, redact.Redacted) {
			t.Errorf("%q -> %q", in, out)
		}
	}
}

func TestKnownSecretValues(t *testing.T) {
	reg := redact.NewRegistry()
	reg.Add("Tr0ub4dor&3-unique")
	r := redact.New(reg)
	if strings.Contains(r.Text("login failed for Tr0ub4dor&3-unique!"), "Tr0ub4dor") {
		t.Fatal("registered secret leaked")
	}
	if strings.Contains(fmt.Sprintf("%v %#v %s", reg, reg, reg), "Tr0ub4dor") {
		t.Fatal("registry must not print values")
	}
}

func TestHeadersAndValues(t *testing.T) {
	r := redact.New(nil)
	h := r.Headers(map[string][]string{"Authorization": {"Basic Zm9vOmJhcg=="}, "Accept": {"text/html"}})
	if h["Authorization"][0] != redact.Redacted || h["Accept"][0] != "text/html" {
		t.Fatal(h)
	}
	v := r.Value(map[string]any{
		"user": "alice", "password": "xxxxxxxxxx", "count": 3.0,
		"nested": []any{map[string]any{"api_key": "kkkkkkkkkkkkkkkkkkkk"}},
	}).(map[string]any)
	if v["password"] != redact.Redacted || v["user"] != "alice" || v["count"] != 3.0 {
		t.Fatal(v)
	}
	if v["nested"].([]any)[0].(map[string]any)["api_key"] != redact.Redacted {
		t.Fatal("nested key not redacted")
	}
}

func TestLabelsNotOverRedacted(t *testing.T) {
	in := map[string]any{"credential": "admin-a", "footprint": "abc", "role": "admin"}
	out := redact.New(nil).Value(in).(map[string]any)
	for k, v := range in {
		if out[k] != v {
			t.Errorf("%s over-redacted", k)
		}
	}
}

func TestAuditLoggerRedactsAndWritesJSONL(t *testing.T) {
	reg := redact.NewRegistry()
	reg.Add("super-secret-password")
	path := filepath.Join(t.TempDir(), "audit", "events.jsonl")
	log, err := audit.NewLogger(path, redact.New(reg))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Emit("credential.used", "s1", "", "broker", map[string]any{"note": "used super-secret-password"}); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Emit("policy.deny", "s1", "", "policy", map[string]any{"headers": map[string]any{"cookie": "a=b"}}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 || strings.Contains(string(data), "super-secret-password") || strings.Contains(string(data), "a=b") {
		t.Fatalf("bad audit log: %s", data)
	}
	for _, l := range lines {
		var ev map[string]any
		if err := json.Unmarshal([]byte(l), &ev); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"event_id", "created_at", "actor", "event_type", "payload"} {
			if _, ok := ev[k]; !ok {
				t.Errorf("missing %s", k)
			}
		}
		if !strings.HasSuffix(ev["created_at"].(string), "Z") {
			t.Error("created_at must be UTC")
		}
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("audit log mode %v", st.Mode().Perm())
	}
	if _, err := log.Emit("free.form", "", "", "x", nil); err == nil {
		t.Fatal("unknown event types must be rejected")
	}
}

func TestHeadersQuotedMidLineAreRedacted(t *testing.T) {
	r := redact.New(nil)
	for in, secret := range map[string]string{
		"Response had Set-Cookie: sid=deadbeefcafebabe; Path=/":             "deadbeefcafebabe",
		"the request sent cookie: session=abcdef123456 to the server":       "abcdef123456",
		"upstream said X-Api-Key: k-0123456789abcdef":                       "k-0123456789abcdef",
		"line one\n  > Proxy-Authorization: Basic Zm9vOmJhcg==\nline three": "Zm9vOmJhcg==",
	} {
		out := r.Text(in)
		if strings.Contains(out, secret) {
			t.Errorf("%q -> %q", in, out)
		}
	}
	if out := r.Text("line one\ncookie: a=b\nline three"); !strings.Contains(out, "line one") || !strings.Contains(out, "line three") {
		t.Errorf("only the header line may be removed: %q", out)
	}
}
