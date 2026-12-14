package format

import (
	"encoding/csv"
	"io"

	"github.com/opensecbench/thresher/internal/core"
)

type CSVFormatter struct {
	W io.Writer
}

func (f *CSVFormatter) FormatFindingList(findings []core.Finding) error {
	w := csv.NewWriter(f.W)
	defer w.Flush()

	w.Write([]string{"id", "rule_id", "severity", "title", "file", "start_line", "source", "status"})

	for _, finding := range findings {
		file := ""
		startLine := ""
		if finding.Location != nil {
			file = finding.Location.File
			if finding.Location.StartLine > 0 {
				startLine = itoa(finding.Location.StartLine)
			}
		}
		w.Write([]string{
			escapeCSVCell(finding.ID),
			escapeCSVCell(finding.RuleID),
			string(finding.Severity),
			escapeCSVCell(finding.Title),
			escapeCSVCell(file),
			startLine,
			escapeCSVCell(finding.Source),
			string(finding.Status),
		})
	}

	return w.Error()
}

func escapeCSVCell(s string) string {
	if len(s) == 0 {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
