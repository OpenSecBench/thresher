package format

import (
	"fmt"
	"io"
	"strings"

	"github.com/opensecbench/scanner/internal/core"
)

type TextFormatter struct {
	W io.Writer
}

func (f *TextFormatter) FormatModuleResult(r *core.ModuleResult) {
	fmt.Fprintf(f.W, "Module: %s  Status: %s  Duration: %s\n", r.ModuleName, r.Status, r.Duration)

	if len(r.Findings) > 0 {
		fmt.Fprintf(f.W, "Findings: %d\n", len(r.Findings))
		for _, finding := range r.Findings {
			f.FormatFinding(&finding)
		}
	}

	if len(r.Artifacts) > 0 {
		fmt.Fprintf(f.W, "Artifacts: %d\n", len(r.Artifacts))
		for _, a := range r.Artifacts {
			fmt.Fprintf(f.W, "  %s  %s  %s\n", a.ID[:12], a.Kind, a.Source)
		}
	}

	if r.Error != "" {
		fmt.Fprintf(f.W, "Error: %s\n", r.Error)
	}
}

func (f *TextFormatter) FormatFinding(finding *core.Finding) {
	loc := ""
	if finding.Location != nil {
		loc = finding.Location.File
		if finding.Location.StartLine > 0 {
			loc = fmt.Sprintf("%s:%d", loc, finding.Location.StartLine)
		}
	}
	fmt.Fprintf(f.W, "  [%s] %s", strings.ToUpper(string(finding.Severity)), finding.Title)
	if loc != "" {
		fmt.Fprintf(f.W, "  %s", loc)
	}
	fmt.Fprintln(f.W)
}

func (f *TextFormatter) FormatArtifactList(artifacts []core.Artifact) {
	if len(artifacts) == 0 {
		fmt.Fprintln(f.W, "No artifacts found.")
		return
	}
	fmt.Fprintf(f.W, "%-14s %-10s %-15s %-20s %s\n", "ID", "KIND", "SOURCE", "TARGET", "CREATED")
	for _, a := range artifacts {
		id := a.ID
		if len(id) > 12 {
			id = id[:12]
		}
		fmt.Fprintf(f.W, "%-14s %-10s %-15s %-20s %s\n",
			id, a.Kind, a.Source, a.Target, a.CreatedAt.Format("2006-01-02 15:04"))
	}
}

func (f *TextFormatter) FormatFindingList(findings []core.Finding) {
	if len(findings) == 0 {
		fmt.Fprintln(f.W, "No findings found.")
		return
	}
	for _, finding := range findings {
		f.FormatFinding(&finding)
	}
}

func (f *TextFormatter) FormatSnapshot(s *core.Snapshot) {
	complete := "incomplete"
	if s.Complete {
		complete = "complete"
	}
	fmt.Fprintf(f.W, "Snapshot: %s  (%s)\n", s.ID[:12], complete)
	fmt.Fprintf(f.W, "  Target: %s\n", s.Target)
	if s.Ref != "" {
		fmt.Fprintf(f.W, "  Ref: %s\n", s.Ref)
	}
	fmt.Fprintf(f.W, "  Chunks: %d\n", len(s.Chunks))
	fmt.Fprintf(f.W, "  Created: %s\n", s.CreatedAt.Format("2006-01-02 15:04:05"))
}
