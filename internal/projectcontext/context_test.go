package projectcontext

import (
	"strings"
	"testing"
)

func TestNormalizePreservesLegacyContextAndRejectsInvalidInput(t *testing.T) {
	for _, criticality := range []string{"", "low", "normal", "high", "critical"} {
		got, environment, err := Normalize(" "+criticality+" ", " 東京 production ")
		if err != nil || got != criticality || environment != "東京 production" {
			t.Fatal("context was lost or inferred", err)
		}
	}
	for _, input := range [][2]string{{"urgent", "production"}, {"high", strings.Repeat("x", 61)}, {"high", "prod\x00secret"}} {
		if _, _, err := Normalize(input[0], input[1]); err == nil {
			t.Fatal("invalid context accepted")
		}
	}
}
