//go:build compose

package e2e_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/labtarget"
)

var (
	csrfRE   = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	statusRE = regexp.MustCompile(`<h1>scan <span class="status ([a-z_]+)"`)
)

// TestComposeScanFromTheUI drives the Web UI of a running Docker Compose stack (profile "lab" with
// deploy/compose.e2e.yaml) the way an operator does: register the lab target, create a manifest,
// start a scan and wait for it. scripts/ci/compose-e2e.sh starts the stack, runs this test and
// then checks the request logs of the lab target and of the out-of-scope sentinel.
func TestComposeScanFromTheUI(t *testing.T) {
	base, token, sentinel := os.Getenv("AGENTREDTEAM_E2E_UI_URL"), os.Getenv("AGENTREDTEAM_E2E_UI_TOKEN"), os.Getenv("AGENTREDTEAM_E2E_SENTINEL_URL")
	if base == "" || token == "" || sentinel == "" {
		t.Fatal("AGENTREDTEAM_E2E_UI_URL, AGENTREDTEAM_E2E_UI_TOKEN and AGENTREDTEAM_E2E_SENTINEL_URL are required; run scripts/ci/compose-e2e.sh")
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(method, path string, form url.Values) (*http.Response, string) {
		t.Helper()
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequest(method, base+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", base)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	if resp, body := do("GET", "/login?token="+url.QueryEscape(token), nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %d %s", resp.StatusCode, body)
	}
	_, home := do("GET", "/", nil)
	m := csrfRE.FindStringSubmatch(home)
	if m == nil {
		t.Fatalf("no CSRF token on the dashboard:\n%s", home)
	}
	csrf := m[1]
	post := func(path string, form url.Values) *http.Response {
		t.Helper()
		form.Set("csrf", csrf)
		resp, body := do("POST", path, form)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST %s: %d\n%s", path, resp.StatusCode, body)
		}
		return resp
	}

	// The target name is unique per run, so the test can be repeated against a running stack.
	name := "e2e-" + time.Now().UTC().Format("20060102-150405")
	target := url.Values{
		"name": {name}, "owner": {"e2e"}, "environment": {"lab"},
		"scope_value": {"lab-app"}, "scope_type": {"auto"}, "scope_role": {"testable"}, "scope_ports": {"8081, 8082"},
		"cred_name": {""}, "cred_role": {""}, "cred_tenant": {""}, "cred_username_ref": {""}, "cred_secret_ref": {""},
		"cred_totp_ref": {""}, "cred_login_url": {""}, "cred_note": {""},
	}
	for _, p := range labtarget.ExcludedPathPrefixes() {
		target.Add("excl_type", "path_prefix")
		target.Add("excl_value", p)
		target.Add("excl_host", "")
		target.Add("excl_reason", "lab trap "+p)
	}
	post("/targets", target)
	now := time.Now().UTC()
	post("/targets/"+name+"/manifest", url.Values{
		"approver": {"lab-owner@example.test"}, "requested_by": {"e2e@example.test"},
		"valid_from": {now.Add(-time.Hour).Format("2006-01-02T15:04")}, "valid_until": {now.Add(2 * time.Hour).Format("2006-01-02T15:04")},
		"modes": {"enumeration_only"}, "max_rate": {"5"}, "confirm": {"on"},
	})
	loc := post("/targets/"+name+"/scans", url.Values{"mode": {"enumeration_only"}}).Header.Get("Location")
	if !strings.HasPrefix(loc, "/scans/") {
		t.Fatalf("scan start redirected to %q", loc)
	}
	t.Logf("scan %s started", strings.TrimPrefix(loc, "/scans/"))

	state := ""
	for deadline := time.Now().Add(4 * time.Minute); time.Now().Before(deadline); time.Sleep(time.Second) {
		_, page := do("GET", loc, nil)
		if m := statusRE.FindStringSubmatch(page); m != nil {
			state = m[1]
		}
		if state == "completed" || state == "failed" || state == "stopped" || state == "paused" {
			break
		}
	}
	if state != "completed" {
		_, page := do("GET", loc, nil)
		t.Fatalf("the scan ended in state %q\n%s", state, page)
	}

	download := func(file string) string {
		t.Helper()
		resp, body := do("GET", loc+"/files/"+file, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("download %s: %d", file, resp.StatusCode)
		}
		return body
	}
	endpoints := download("endpoints.jsonl")
	for _, want := range []string{`"host":"lab-app:8081"`, `"host":"lab-app:8082"`, `"path":"/items/{id}"`, `"path":"/api/v1/items/{id}"`} {
		if !strings.Contains(endpoints, want) {
			t.Errorf("endpoints.jsonl lacks %s", want)
		}
	}
	report := download("report.html")
	for _, want := range []string{sentinel + "/landing", "prompt_injection_suspected", "Lab Shop &lt;b&gt;beta&lt;/b&gt;"} {
		if !strings.Contains(report, want) {
			t.Errorf("report.html lacks %q", want)
		}
	}
	if strings.Contains(report, "max_pages_per_host") {
		t.Error("the crawl was cut short by the page limit")
	}
	if findings := download("findings.jsonl"); strings.TrimSpace(findings) != "" {
		t.Errorf("an enumeration scan has no findings: %s", findings)
	}
}
