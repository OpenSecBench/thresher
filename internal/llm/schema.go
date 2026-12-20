package llm

import (
	"encoding/json"
	"fmt"

	"github.com/opensecbench/thresher/internal/core"
)

var ReportFindingsSchema = json.RawMessage(`{
	"type": "object",
	"properties": {
		"findings": {
			"type": "array",
			"items": {
				"type": "object",
				"properties": {
					"rule_id": {
						"type": "string",
						"enum": [
							"sql-injection",
							"xss",
							"command-injection",
							"path-traversal",
							"ssrf",
							"xxe",
							"deserialization",
							"auth-bypass",
							"broken-access-control",
							"idor",
							"csrf",
							"open-redirect",
							"header-injection",
							"log-injection",
							"template-injection",
							"code-injection",
							"ldap-injection",
							"xpath-injection",
							"hardcoded-secret",
							"weak-crypto",
							"insecure-random",
							"missing-encryption",
							"sensitive-data-exposure",
							"insecure-deserialization",
							"race-condition",
							"resource-leak",
							"denial-of-service",
							"privilege-escalation",
							"insecure-config",
							"missing-auth",
							"missing-validation",
							"other"
						],
						"description": "Security vulnerability category. Use the most specific value that fits. Use 'other' only when no listed category applies."
					},
					"severity": {
						"type": "string",
						"enum": ["critical", "high", "medium", "low"],
						"description": "Severity of the finding"
					},
					"title": {
						"type": "string",
						"description": "One-line finding title"
					},
					"file": {
						"type": "string",
						"description": "Relative file path where the issue was found"
					},
					"start_line": {
						"type": "integer",
						"description": "Starting line number"
					},
					"end_line": {
						"type": "integer",
						"description": "Ending line number of the vulnerable code span"
					},
					"description": {
						"type": "string",
						"description": "Detailed explanation including attack vector and suggested fix"
					},
					"confidence": {
						"type": "string",
						"enum": ["high", "medium", "low"],
						"description": "Your confidence this is a real issue"
					},
					"tags": {
						"type": "array",
						"items": { "type": "string" },
						"description": "Optional flat tags for this finding (e.g. reachable, network-accessible, auth-required)"
					}
				},
				"required": ["rule_id", "severity", "title", "file", "start_line", "end_line", "description", "confidence"]
			}
		}
	},
	"required": ["findings"]
}`)

func ReportFindingsTool() ToolDef {
	return ToolDef{
		Name:        "report_findings",
		Description: "Report security findings from your analysis. Call this tool with all findings you have identified.",
		InputSchema: ReportFindingsSchema,
	}
}

type ReportFindingsInput struct {
	Findings []SchemaFinding `json:"findings"`
}

type SchemaFinding struct {
	RuleID      string            `json:"rule_id"`
	Severity    string            `json:"severity"`
	Title       string            `json:"title"`
	File        string            `json:"file"`
	StartLine   int               `json:"start_line"`
	EndLine     int               `json:"end_line"`
	Description string            `json:"description"`
	Confidence  string            `json:"confidence"`
	Tags        []string          `json:"tags,omitempty"`
}

func ExtractFindings(toolInput json.RawMessage) ([]core.Finding, error) {
	var input ReportFindingsInput
	if err := json.Unmarshal(toolInput, &input); err != nil {
		// Some models string-encode the findings array. Try unwrapping once.
		var wrapper struct {
			Findings json.RawMessage `json:"findings"`
		}
		if json.Unmarshal(toolInput, &wrapper) == nil && len(wrapper.Findings) > 0 && wrapper.Findings[0] == '"' {
			var encoded string
			if json.Unmarshal(wrapper.Findings, &encoded) == nil {
				if json.Unmarshal([]byte(encoded), &input.Findings) == nil {
					goto parsed
				}
			}
		}
		return nil, fmt.Errorf("parse report_findings input: %w", err)
	}
parsed:

	findings := make([]core.Finding, 0, len(input.Findings))
	for _, sf := range input.Findings {
		f := core.Finding{
			RuleID:   sf.RuleID,
			Severity: core.Severity(sf.Severity),
			Title:    sf.Title,
			Location: &core.Location{
				File:      sf.File,
				StartLine: sf.StartLine,
				EndLine:   sf.EndLine,
			},
			Description: sf.Description,
			Metadata: map[string]any{
				"confidence": sf.Confidence,
			},
			Tags: sf.Tags,
		}
		findings = append(findings, f)
	}
	return findings, nil
}
