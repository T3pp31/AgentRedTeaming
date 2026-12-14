package enums_test

import (
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
)

func TestParseScanMode(t *testing.T) {
	for _, m := range enums.AllScanModes {
		got, err := enums.ParseScanMode(string(m))
		if err != nil || got != m {
			t.Errorf("ParseScanMode(%q) = %q, %v", m, got, err)
		}
	}
	for _, bad := range []string{"", "ENUMERATION_ONLY", "enumeration_only ", "destructive"} {
		if _, err := enums.ParseScanMode(bad); err == nil {
			t.Errorf("ParseScanMode(%q) must fail", bad)
		}
	}
}
