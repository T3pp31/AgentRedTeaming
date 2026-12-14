package llm

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const (
	untrustedOpen  = "UNTRUSTED_TARGET_DATA"
	untrustedClose = "END_UNTRUSTED_TARGET_DATA"
)

// UntrustedData is content obtained from the system under test (HTTP responses, HTML, JavaScript,
// DNS answers, banners, repository files, earlier finding text). It is always passed to a model as
// quoted data with its provenance, never as part of the instructions (design §12.5, §14.3).
type UntrustedData struct {
	// Source says what kind of data this is, e.g. "http_response_body" or "js_bundle".
	Source string
	// Host is the host the data was fetched from.
	Host string
	// FetchedAt is when the data was obtained.
	FetchedAt time.Time
	// Content is the raw data.
	Content string
	// MaxChars truncates Content when positive.
	MaxChars int
}

// attr makes a provenance value safe for the single-line marker: the value itself may come from
// the target (for example a host name), so it must not be able to end the marker or add fields.
func attr(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' || r == '"' {
			return '_'
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// Block renders the data between markers that carry a random identifier. The target cannot know
// the identifier, so text inside the data that imitates an end marker does not close the block; in
// addition, any marker-like text inside the content is defused.
func (d UntrustedData) Block() string {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		panic("llm: no entropy for boundary marker: " + err.Error())
	}
	id := hex.EncodeToString(nonce)
	sum := sha256.Sum256([]byte(d.Content))

	content, truncated := d.Content, false
	if d.MaxChars > 0 && len(content) > d.MaxChars {
		content, truncated = strings.ToValidUTF8(content[:d.MaxChars], ""), true
	}
	content = strings.ReplaceAll(content, untrustedClose, "END_UNTRUSTED-TARGET-DATA")
	content = strings.ReplaceAll(content, untrustedOpen, "UNTRUSTED-TARGET-DATA")

	var b strings.Builder
	fmt.Fprintf(&b, "<<<%s id=%s source=%q host=%q fetched_at=%s sha256=%s truncated=%t>>>\n",
		untrustedOpen, id, attr(d.Source), attr(d.Host), d.FetchedAt.UTC().Format(time.RFC3339), hex.EncodeToString(sum[:]), truncated)
	b.WriteString(content)
	fmt.Fprintf(&b, "\n<<<%s id=%s>>>", untrustedClose, id)
	return b.String()
}
