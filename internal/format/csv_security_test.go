package format

import (
	"bytes"
	"strings"
	"testing"

	"github.com/opensecbench/thresher/internal/core"
)

func TestCSVFormatter_FormulaInjection(t *testing.T) {
	cases := []struct {
		title    string
		expected string
	}{
		{"=CMD()", "'=CMD()"},
		{"+cmd", "'+cmd"},
		{"-cmd", "'-cmd"},
		{"@SUM(A1)", "'@SUM(A1)"},
		{"\tcmd", "'\tcmd"},
		{"\rcmd", "'\rcmd"},
		{"normal title", "normal title"},
	}

	for _, tc := range cases {
		var buf bytes.Buffer
		f := &CSVFormatter{W: &buf}
		f.FormatFindingList([]core.Finding{
			{
				ID:       "test-1",
				RuleID:   "test",
				Severity: core.SeverityHigh,
				Title:    tc.title,
				Source:   "test",
				Status:   core.FindingOpen,
			},
		})
		output := buf.String()
		lines := strings.Split(strings.TrimSpace(output), "\n")
		if len(lines) < 2 {
			t.Fatalf("expected at least 2 lines (header + data), got %d", len(lines))
		}
		dataLine := lines[1]
		if !strings.Contains(dataLine, tc.expected) {
			t.Errorf("title %q: expected CSV to contain %q, got line: %s", tc.title, tc.expected, dataLine)
		}
	}
}
