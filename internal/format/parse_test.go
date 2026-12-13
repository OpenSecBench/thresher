package format

import (
	"strings"
	"testing"
)

// --- SARIF edge cases ---

func TestParseSARIF_EmptyRuns(t *testing.T) {
	input := `{"version":"2.1.0","runs":[]}`
	findings, err := ParseSARIF(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

func TestParseSARIF_EmptyResults(t *testing.T) {
	input := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"test"}},"results":[]}]}`
	findings, err := ParseSARIF(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

func TestParseSARIF_NullLocations(t *testing.T) {
	input := `{
		"version":"2.1.0",
		"runs":[{
			"tool":{"driver":{"name":"test"}},
			"results":[{
				"ruleId":"no-location",
				"level":"error",
				"message":{"text":"finding with no location"},
				"locations":[]
			}]
		}]
	}`
	findings, err := ParseSARIF(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Location != nil {
		t.Error("expected nil location for empty locations array")
	}
}

func TestParseSARIF_MissingPhysicalLocation(t *testing.T) {
	input := `{
		"version":"2.1.0",
		"runs":[{
			"tool":{"driver":{"name":"test"}},
			"results":[{
				"ruleId":"no-physical",
				"level":"warning",
				"message":{"text":"has location but no physical"},
				"locations":[{}]
			}]
		}]
	}`
	findings, err := ParseSARIF(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Location != nil {
		t.Error("expected nil location when physicalLocation is nil")
	}
}

func TestParseSARIF_InvalidJSON(t *testing.T) {
	_, err := ParseSARIF(strings.NewReader("not json"))
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if !strings.Contains(err.Error(), "decode SARIF") {
		t.Errorf("expected decode error, got: %v", err)
	}
}

func TestParseSARIF_MissingRunsKey(t *testing.T) {
	input := `{"version":"2.1.0"}`
	findings, err := ParseSARIF(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for missing runs, got %d", len(findings))
	}
}

func TestParseSARIF_UnknownLevel(t *testing.T) {
	input := `{
		"version":"2.1.0",
		"runs":[{
			"tool":{"driver":{"name":"test"}},
			"results":[{
				"ruleId":"unknown-level",
				"level":"banana",
				"message":{"text":"unknown severity level"}
			}]
		}]
	}`
	findings, err := ParseSARIF(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity != "info" {
		t.Errorf("unknown levels should map to info, got %s", findings[0].Severity)
	}
}

func TestParseSARIF_SeverityMapping(t *testing.T) {
	cases := []struct {
		level    string
		expected string
	}{
		{"error", "high"},
		{"warning", "medium"},
		{"note", "low"},
		{"none", "info"},
		{"", "info"},
	}
	for _, tc := range cases {
		got := string(sarifLevelToSeverity(tc.level))
		if got != tc.expected {
			t.Errorf("sarifLevelToSeverity(%q) = %q, want %q", tc.level, got, tc.expected)
		}
	}
}

// --- JSON parse edge cases ---

func TestParseJSONFindings_EmptyArray(t *testing.T) {
	_, err := ParseJSONFindings(strings.NewReader("[]"))
	if err == nil {
		t.Fatal("expected error for empty array")
	}
}

func TestParseJSONFindings_InvalidJSON(t *testing.T) {
	_, err := ParseJSONFindings(strings.NewReader("not json"))
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestParseJSONFindings_EmptyWrapper(t *testing.T) {
	_, err := ParseJSONFindings(strings.NewReader(`{"findings":[]}`))
	if err == nil {
		t.Fatal("expected error for empty findings wrapper")
	}
}

func TestParseJSONFindings_NonArrayRoot(t *testing.T) {
	_, err := ParseJSONFindings(strings.NewReader(`{"something":"else"}`))
	if err == nil {
		t.Fatal("expected error for non-array root without findings key")
	}
}

func TestParseJSONFindings_PlainArray(t *testing.T) {
	input := `[{"rule_id":"test","severity":"high","title":"found","location":{"file":"a.go","start_line":1}}]`
	findings, err := ParseJSONFindings(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
}

func TestParseJSONFindings_WrappedArray(t *testing.T) {
	input := `{"findings":[{"rule_id":"test","severity":"high","title":"found","location":{"file":"a.go","start_line":1}}]}`
	findings, err := ParseJSONFindings(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
}

func TestParseJSONFindings_EmptyInput(t *testing.T) {
	_, err := ParseJSONFindings(strings.NewReader(""))
	if err == nil {
		t.Fatal("expected error for empty input")
	}
}
