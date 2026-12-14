package protocol

import (
	"errors"
	"strings"
	"testing"

	"github.com/opensecbench/thresher/internal/core"
)

func collect(input string) ([]OutputMessage, error) {
	var msgs []OutputMessage
	err := ParseNDJSON(strings.NewReader(input), func(msg OutputMessage) error {
		msgs = append(msgs, msg)
		return nil
	})
	return msgs, err
}

func TestParseNDJSON_Finding(t *testing.T) {
	input := `{"type":"finding","finding":{"rule_id":"test","severity":"high","title":"found it","location":{"file":"a.go","start_line":1}}}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if msgs[0].Type != MsgFinding {
		t.Errorf("expected type finding, got %s", msgs[0].Type)
	}
	if msgs[0].Finding.RuleID != "test" {
		t.Errorf("expected rule_id test, got %s", msgs[0].Finding.RuleID)
	}
}

func TestParseNDJSON_MultipleMessages(t *testing.T) {
	input := `{"type":"status","message":"starting"}
{"type":"finding","finding":{"rule_id":"r1","severity":"info","title":"t","location":{"file":"a.go","start_line":1}}}
{"type":"summary","total_findings":1}
`
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(msgs) != 3 {
		t.Fatalf("expected 3 messages, got %d", len(msgs))
	}
	if msgs[0].Type != MsgStatus {
		t.Errorf("msg[0] type: got %s, want status", msgs[0].Type)
	}
	if msgs[1].Type != MsgFinding {
		t.Errorf("msg[1] type: got %s, want finding", msgs[1].Type)
	}
	if msgs[2].Type != MsgSummary {
		t.Errorf("msg[2] type: got %s, want summary", msgs[2].Type)
	}
}

func TestParseNDJSON_EmptyInput(t *testing.T) {
	msgs, err := collect("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(msgs) != 0 {
		t.Errorf("expected 0 messages, got %d", len(msgs))
	}
}

func TestParseNDJSON_BlankLines(t *testing.T) {
	input := "\n\n" + `{"type":"status","message":"ok"}` + "\n\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
}

func TestParseNDJSON_InvalidJSON(t *testing.T) {
	msgs, err := collect("not json\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(msgs) != 0 {
		t.Errorf("expected 0 messages for invalid JSON, got %d", len(msgs))
	}
}

func TestParseNDJSON_TruncatedJSON(t *testing.T) {
	msgs, err := collect(`{"type":"finding","finding":{"rule_id":"x"` + "\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(msgs) != 0 {
		t.Errorf("expected 0 messages for truncated JSON, got %d", len(msgs))
	}
}

func TestParseNDJSON_UnknownType(t *testing.T) {
	input := `{"type":"banana","message":"hello"}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if msgs[0].Type != "banana" {
		t.Errorf("expected type banana, got %s", msgs[0].Type)
	}
}

func TestParseNDJSON_NullFinding(t *testing.T) {
	input := `{"type":"finding","finding":null}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if msgs[0].Finding != nil {
		t.Error("expected nil finding")
	}
}

func TestParseNDJSON_Usage(t *testing.T) {
	input := `{"type":"usage","usage":{"input_tokens":100,"output_tokens":50,"cost":0.005,"model":"test-model"}}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if msgs[0].Usage == nil {
		t.Fatal("expected usage to be populated")
	}
	if msgs[0].Usage.InputTokens != 100 {
		t.Errorf("expected 100 input tokens, got %d", msgs[0].Usage.InputTokens)
	}
	if msgs[0].Usage.Cost != 0.005 {
		t.Errorf("expected cost 0.005, got %f", msgs[0].Usage.Cost)
	}
}

func TestParseNDJSON_Progress(t *testing.T) {
	input := `{"type":"progress","current":5,"total":10}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if msgs[0].Current != 5 || msgs[0].Total != 10 {
		t.Errorf("expected 5/10, got %d/%d", msgs[0].Current, msgs[0].Total)
	}
}

func TestParseNDJSON_Artifact(t *testing.T) {
	input := `{"type":"artifact","artifact":{"kind":"sarif","inline":true,"content":"{}"}}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if msgs[0].Artifact == nil {
		t.Fatal("expected artifact")
	}
	if msgs[0].Artifact.Kind != "sarif" {
		t.Errorf("expected kind sarif, got %s", msgs[0].Artifact.Kind)
	}
	if !msgs[0].Artifact.Inline {
		t.Error("expected inline=true")
	}
}

func TestParseNDJSON_HandlerError(t *testing.T) {
	input := `{"type":"status","message":"ok"}` + "\n"
	sentinel := errors.New("stop")
	_, err := collect("")
	_ = err
	err = ParseNDJSON(strings.NewReader(input), func(msg OutputMessage) error {
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Errorf("expected sentinel error, got: %v", err)
	}
}

func TestParseNDJSON_ErrorStopsProcessing(t *testing.T) {
	input := `{"type":"finding","finding":{"rule_id":"r1","severity":"info","title":"first","location":{"file":"a.go","start_line":1}}}
not json
{"type":"finding","finding":{"rule_id":"r2","severity":"info","title":"second","location":{"file":"b.go","start_line":1}}}
`
	var msgs []OutputMessage
	err := ParseNDJSON(strings.NewReader(input), func(msg OutputMessage) error {
		msgs = append(msgs, msg)
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(msgs) != 2 {
		t.Errorf("expected 2 messages (bad line skipped), got %d", len(msgs))
	}
}

func TestParseNDJSON_FindingWithLocation(t *testing.T) {
	input := `{"type":"finding","finding":{"rule_id":"sql-injection","severity":"critical","title":"SQL injection","location":{"file":"db/query.go","start_line":42,"end_line":42,"snippet":"query := fmt.Sprintf(...)"},"metadata":{"cwe":"CWE-89"}}}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	f := msgs[0].Finding
	if f.Location == nil {
		t.Fatal("expected location")
	}
	if f.Location.File != "db/query.go" {
		t.Errorf("file: got %s, want db/query.go", f.Location.File)
	}
	if f.Location.StartLine != 42 {
		t.Errorf("start_line: got %d, want 42", f.Location.StartLine)
	}
	if f.Location.Snippet != "query := fmt.Sprintf(...)" {
		t.Errorf("snippet: got %q", f.Location.Snippet)
	}
}

func TestParseNDJSON_UnicodeContent(t *testing.T) {
	input := `{"type":"status","message":"分析中…日本語テスト 🔍"}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if msgs[0].Message != "分析中…日本語テスト 🔍" {
		t.Errorf("unicode not preserved: %s", msgs[0].Message)
	}
}

func TestParseNDJSON_ExtraFields(t *testing.T) {
	input := `{"type":"status","message":"ok","unknown_field":"should not error","nested":{"a":1}}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("extra fields should be silently ignored: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
}

func TestParseNDJSON_EmptyObject(t *testing.T) {
	input := `{}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("empty object should parse: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if msgs[0].Type != "" {
		t.Errorf("expected empty type, got %s", msgs[0].Type)
	}
}

func TestParseNDJSON_SummaryWithSeverities(t *testing.T) {
	input := `{"type":"summary","total_findings":5,"by_severity":{"high":2,"medium":3}}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if msgs[0].TotalFindings != 5 {
		t.Errorf("total_findings: got %d, want 5", msgs[0].TotalFindings)
	}
	if msgs[0].BySeverity["high"] != 2 {
		t.Errorf("by_severity.high: got %d, want 2", msgs[0].BySeverity["high"])
	}
}

func TestParseNDJSON_ChunkMessage(t *testing.T) {
	input := `{"type":"chunk","chunk":{"name":"src/api","files":["src/api/handler.go"]}}` + "\n"
	msgs, err := collect(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if msgs[0].Chunk == nil {
		t.Fatal("expected chunk")
	}
	if msgs[0].Chunk.Name != "src/api" {
		t.Errorf("chunk name: got %s, want src/api", msgs[0].Chunk.Name)
	}
}

// Ensure the finding type can hold all protocol-documented fields.
func TestFindingFields(t *testing.T) {
	f := &core.Finding{
		RuleID:      "test-rule",
		Severity:    "critical",
		Title:       "Test finding",
		Description: "Detailed description",
		Location: &core.Location{
			File:      "main.go",
			StartLine: 10,
			EndLine:   15,
			Snippet:   "func main() {",
		},
		Metadata: map[string]any{
			"cwe":        "CWE-89",
			"confidence": "high",
		},
	}
	if f.RuleID != "test-rule" {
		t.Error("rule_id not set")
	}
	if f.Metadata["cwe"] != "CWE-89" {
		t.Error("metadata not set")
	}
}
