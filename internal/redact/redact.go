// Package redact removes secrets from logs, artifacts, reports and LLM prompts
// (design §12.1, §12.10, §21.2).
//
// Two layers:
//   - exact-value redaction of secrets known to the Credential Broker (Registry)
//   - pattern-based redaction of secret-looking material (headers, JWTs, common token formats)
package redact

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Redacted is the placeholder written in place of every removed secret.
const Redacted = "[REDACTED]"

var sensitiveHeaders = map[string]bool{
	"authorization":        true,
	"proxy-authorization":  true,
	"cookie":               true,
	"set-cookie":           true,
	"x-api-key":            true,
	"x-auth-token":         true,
	"x-csrf-token":         true,
	"x-xsrf-token":         true,
	"x-amz-security-token": true,
}

var sensitiveKey = regexp.MustCompile(`(?i)(pass(word|wd)?$|passphrase|secret|token|api[_-]?key|totp|(^|[_-])otp($|[_-])|session[_-]?(id|token|cookie)|cookie|authorization|private[_-]?key)`)

type pattern struct {
	re   *regexp.Regexp
	repl string
}

var patterns = []pattern{
	// Header-style "name: value" anywhere in a line, not only at its start: target data and error
	// messages often quote headers mid-sentence. The rest of the line is removed.
	{regexp.MustCompile(`(?im)\b((?:proxy-)?authorization|set-cookie|cookie|x-api-key|x-auth-token)[ \t]*:[ \t]*.+$`), "${1}: " + Redacted},
	{regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+[A-Za-z0-9\-._~+/]{8,}=*`), "${1} " + Redacted},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`), Redacted},
	{regexp.MustCompile(`\b(sk|pk|rk)-[A-Za-z0-9_-]{16,}`), Redacted},
	{regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), Redacted},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}`), Redacted},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), Redacted},
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----`), Redacted},
	{regexp.MustCompile(`otpauth://[^\s"'<>]+`), Redacted},
	{regexp.MustCompile(`(?i)(["']?(?:password|passwd|pwd|secret|token|access_token|refresh_token|id_token|api_key|apikey|session(?:id)?|totp|otp|client_secret)["']?\s*[:=]\s*["']?)([^"'&\s,;}]+)`), "${1}" + Redacted},
}

// Registry holds exact secret values loaded by the Credential Broker. Values are never printed.
type Registry struct {
	mu     sync.RWMutex
	values map[string]struct{}
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{values: map[string]struct{}{}} }

// Add registers a secret value (values shorter than 4 bytes are ignored to avoid over-redaction).
func (r *Registry) Add(v string) {
	if len(v) < 4 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.values[v] = struct{}{}
}

func (r *Registry) sorted() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.values))
	for v := range r.values {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// String never reveals values.
func (r *Registry) String() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return fmt.Sprintf("Registry(<%d values>)", len(r.values))
}

// GoString never reveals values, so %#v is as safe as %v.
func (r *Registry) GoString() string { return r.String() }

// Redactor applies both layers.
type Redactor struct{ reg *Registry }

// New returns a Redactor backed by reg; a nil registry applies pattern-based redaction only.
func New(reg *Registry) *Redactor {
	if reg == nil {
		reg = NewRegistry()
	}
	return &Redactor{reg: reg}
}

// Text redacts free text.
func (r *Redactor) Text(s string) string {
	if s == "" {
		return s
	}
	for _, v := range r.reg.sorted() {
		s = strings.ReplaceAll(s, v, Redacted)
	}
	for _, p := range patterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

// Headers redacts sensitive header values entirely and other values by pattern.
func (r *Redactor) Headers(h map[string][]string) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, vs := range h {
		cp := make([]string, len(vs))
		for i, v := range vs {
			if sensitiveHeaders[strings.ToLower(k)] {
				cp[i] = Redacted
			} else {
				cp[i] = r.Text(v)
			}
		}
		out[k] = cp
	}
	return out
}

// Value recursively redacts a JSON-like value (map[string]any, []any, string, ...).
// Values under sensitive keys are fully replaced unless they are booleans or numbers.
func (r *Redactor) Value(v any) any { return r.value(v, "") }

func (r *Redactor) value(v any, key string) any {
	if key != "" && sensitiveKey.MatchString(key) && !isEmpty(v) {
		switch v.(type) {
		case bool, int, int64, float64, float32:
			return v
		}
		return Redacted
	}
	switch t := v.(type) {
	case string:
		return r.Text(t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, vv := range t {
			out[k] = r.value(vv, k)
		}
		return out
	case map[string]string:
		out := make(map[string]any, len(t))
		for k, vv := range t {
			out[k] = r.value(vv, k)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, vv := range t {
			out[i] = r.value(vv, "")
		}
		return out
	case []string:
		out := make([]any, len(t))
		for i, vv := range t {
			out[i] = r.value(vv, "")
		}
		return out
	}
	return v
}

func isEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}
