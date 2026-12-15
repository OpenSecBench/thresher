package format

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

// SARIF 2.1.0 structures (minimal, for read and write)

type sarifLog struct {
	Schema  string     `json:"$schema,omitempty"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool      `json:"tool"`
	Results []sarifResult  `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type sarifResult struct {
	RuleID    string           `json:"ruleId,omitempty"`
	Level     string           `json:"level,omitempty"`
	Message   sarifMessage     `json:"message"`
	Locations []sarifLocation  `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation *sarifArtifactLocation `json:"artifactLocation,omitempty"`
	Region           *sarifRegion           `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine,omitempty"`
	EndLine   int `json:"endLine,omitempty"`
}

func sarifLevelToSeverity(level string) core.Severity {
	switch level {
	case "error":
		return core.SeverityHigh
	case "warning":
		return core.SeverityMedium
	case "note":
		return core.SeverityLow
	case "none", "":
		return core.SeverityInfo
	default:
		return core.SeverityInfo
	}
}

func severityToSarifLevel(sev core.Severity) string {
	switch sev {
	case core.SeverityCritical, core.SeverityHigh:
		return "error"
	case core.SeverityMedium:
		return "warning"
	case core.SeverityLow:
		return "note"
	case core.SeverityInfo:
		return "none"
	default:
		return "none"
	}
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func sarifFindingID(ruleID, file string, startLine int) string {
	raw := fmt.Sprintf("%s:%s:%d", ruleID, file, startLine)
	h := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", h[:16])
}

// ParseSARIF reads a SARIF 2.1.0 JSON document and extracts findings.
func ParseSARIF(r io.Reader) ([]core.Finding, error) {
	var log sarifLog
	if err := json.NewDecoder(r).Decode(&log); err != nil {
		return nil, fmt.Errorf("decode SARIF: %w", err)
	}

	now := time.Now()
	var findings []core.Finding

	for _, run := range log.Runs {
		source := run.Tool.Driver.Name

		for _, result := range run.Results {
			f := core.Finding{
				RuleID:    result.RuleID,
				Source:    source,
				Severity:  sarifLevelToSeverity(result.Level),
				Title:     truncate(result.Message.Text, 200),
				Status:    core.FindingOpen,
				FirstSeen: now,
				LastSeen:  now,
			}

			if len(result.Locations) > 0 {
				loc := result.Locations[0]
				if loc.PhysicalLocation != nil {
					f.Location = &core.Location{}
					if loc.PhysicalLocation.ArtifactLocation != nil {
						uri := loc.PhysicalLocation.ArtifactLocation.URI
						cleaned := filepath.Clean(uri)
						if !filepath.IsAbs(cleaned) && !strings.HasPrefix(cleaned, "..") {
							f.Location.File = cleaned
						}
					}
					if loc.PhysicalLocation.Region != nil {
						f.Location.StartLine = loc.PhysicalLocation.Region.StartLine
						f.Location.EndLine = loc.PhysicalLocation.Region.EndLine
					}
				}
			}

			file := ""
			startLine := 0
			if f.Location != nil {
				file = f.Location.File
				startLine = f.Location.StartLine
			}
			f.ID = sarifFindingID(f.RuleID, file, startLine)

			findings = append(findings, f)
		}
	}

	return findings, nil
}

// SARIFFormatter writes findings as SARIF 2.1.0 JSON.
type SARIFFormatter struct {
	W io.Writer
}

func (f *SARIFFormatter) FormatFindingList(findings []core.Finding) error {
	var results []sarifResult
	for _, finding := range findings {
		r := sarifResult{
			RuleID:  finding.RuleID,
			Level:   severityToSarifLevel(finding.Severity),
			Message: sarifMessage{Text: finding.Title},
		}
		if finding.Location != nil {
			loc := sarifLocation{
				PhysicalLocation: &sarifPhysicalLocation{},
			}
			if finding.Location.File != "" {
				loc.PhysicalLocation.ArtifactLocation = &sarifArtifactLocation{
					URI: finding.Location.File,
				}
			}
			if finding.Location.StartLine > 0 || finding.Location.EndLine > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{
					StartLine: finding.Location.StartLine,
					EndLine:   finding.Location.EndLine,
				}
			}
			r.Locations = []sarifLocation{loc}
		}
		results = append(results, r)
	}

	log := sarifLog{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{Name: "thresher"},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(f.W)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
