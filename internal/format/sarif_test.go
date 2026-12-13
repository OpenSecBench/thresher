package format

import (
	"bytes"
	"strings"
	"testing"

	"github.com/opensecbench/thresher/internal/core"
)

const testSARIF = `{
  "version": "2.1.0",
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "semgrep",
          "version": "1.0.0"
        }
      },
      "results": [
        {
          "ruleId": "python.lang.security.audit.dangerous-system-call",
          "level": "error",
          "message": {
            "text": "Dangerous system call detected"
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {
                  "uri": "src/main.py"
                },
                "region": {
                  "startLine": 42,
                  "endLine": 42
                }
              }
            }
          ]
        },
        {
          "ruleId": "python.lang.best-practice.open-never-closed",
          "level": "warning",
          "message": {
            "text": "File opened but never closed"
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {
                  "uri": "src/util.py"
                },
                "region": {
                  "startLine": 10
                }
              }
            }
          ]
        },
        {
          "ruleId": "info-rule",
          "level": "none",
          "message": {
            "text": "Informational note"
          }
        }
      ]
    }
  ]
}`

func TestParseSARIF(t *testing.T) {
	findings, err := ParseSARIF(strings.NewReader(testSARIF))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(findings))
	}

	f0 := findings[0]
	if f0.RuleID != "python.lang.security.audit.dangerous-system-call" {
		t.Errorf("expected ruleId, got %s", f0.RuleID)
	}
	if f0.Severity != core.SeverityHigh {
		t.Errorf("expected high severity, got %s", f0.Severity)
	}
	if f0.Title != "Dangerous system call detected" {
		t.Errorf("unexpected title: %s", f0.Title)
	}
	if f0.Source != "semgrep" {
		t.Errorf("expected source semgrep, got %s", f0.Source)
	}
	if f0.Location == nil {
		t.Fatal("expected location")
	}
	if f0.Location.File != "src/main.py" {
		t.Errorf("expected file src/main.py, got %s", f0.Location.File)
	}
	if f0.Location.StartLine != 42 {
		t.Errorf("expected start line 42, got %d", f0.Location.StartLine)
	}
	if f0.Status != core.FindingOpen {
		t.Errorf("expected status open, got %s", f0.Status)
	}
	if f0.ID == "" {
		t.Error("expected non-empty ID")
	}

	f1 := findings[1]
	if f1.Severity != core.SeverityMedium {
		t.Errorf("expected medium severity for warning, got %s", f1.Severity)
	}

	f2 := findings[2]
	if f2.Severity != core.SeverityInfo {
		t.Errorf("expected info severity for none, got %s", f2.Severity)
	}
	if f2.Location != nil {
		t.Error("expected nil location for result without locations")
	}
}

func TestSARIFRoundTrip(t *testing.T) {
	original := []core.Finding{
		{
			ID:       "id1",
			RuleID:   "test-rule",
			Source:   "test-tool",
			Severity: core.SeverityHigh,
			Title:    "A high finding",
			Location: &core.Location{
				File:      "app.go",
				StartLine: 15,
				EndLine:   20,
			},
			Status: core.FindingOpen,
		},
		{
			ID:       "id2",
			RuleID:   "low-rule",
			Source:   "test-tool",
			Severity: core.SeverityLow,
			Title:    "A low finding",
			Status:   core.FindingOpen,
		},
	}

	var buf bytes.Buffer
	formatter := &SARIFFormatter{W: &buf}
	if err := formatter.FormatFindingList(original); err != nil {
		t.Fatal(err)
	}

	parsed, err := ParseSARIF(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(parsed))
	}

	if parsed[0].RuleID != "test-rule" {
		t.Errorf("expected ruleId test-rule, got %s", parsed[0].RuleID)
	}
	if parsed[0].Severity != core.SeverityHigh {
		t.Errorf("expected high, got %s", parsed[0].Severity)
	}
	if parsed[0].Title != "A high finding" {
		t.Errorf("unexpected title: %s", parsed[0].Title)
	}
	if parsed[0].Location == nil || parsed[0].Location.File != "app.go" {
		t.Error("expected location with file app.go")
	}
	if parsed[0].Location.StartLine != 15 {
		t.Errorf("expected start line 15, got %d", parsed[0].Location.StartLine)
	}

	if parsed[1].RuleID != "low-rule" {
		t.Errorf("expected ruleId low-rule, got %s", parsed[1].RuleID)
	}
	if parsed[1].Severity != core.SeverityLow {
		t.Errorf("expected low, got %s", parsed[1].Severity)
	}
}
