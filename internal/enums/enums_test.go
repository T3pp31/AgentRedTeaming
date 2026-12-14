package enums_test

import (
	"encoding/json"
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
)

func TestUnknownValuesRejectedWhileDecoding(t *testing.T) {
	var v struct {
		Mode    enums.ScanMode        `json:"mode"`
		State   enums.ScanState       `json:"state"`
		Verdict enums.VerifierVerdict `json:"verdict"`
		Retest  enums.RetestResult    `json:"retest"`
	}
	ok := `{"mode":"diff","state":"paused","verdict":"needs_review","retest":"still_open"}`
	if err := json.Unmarshal([]byte(ok), &v); err != nil || v.Retest != enums.RetestStillOpen {
		t.Fatalf("valid values rejected: %v", err)
	}
	for _, bad := range []string{
		`{"mode":"aggressive"}`, `{"state":"COMPLETED"}`, `{"verdict":"needs review"}`, `{"retest":"open"}`,
	} {
		if err := json.Unmarshal([]byte(bad), &v); err == nil {
			t.Errorf("%s must be rejected", bad)
		}
	}
	if _, err := enums.ParseScanMode("white_box"); err != nil {
		t.Error(err)
	}
}

// Design §12.6 and §12.9 fix these value sets.
func TestDocumentedValueSets(t *testing.T) {
	if got := len(enums.AllRetestResults); got != 5 {
		t.Errorf("retest results: %d", got)
	}
	if got := len(enums.AllVerifierVerdicts); got != 4 {
		t.Errorf("verifier verdicts: %d", got)
	}
	if got := len(enums.AllCoverageStatuses); got != 5 {
		t.Errorf("coverage statuses: %d", got)
	}
}
