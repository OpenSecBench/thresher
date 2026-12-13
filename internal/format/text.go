package format

import (
	"fmt"
	"io"
	"strings"

	"github.com/opensecbench/thresher/internal/core"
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

	u := r.Usage
	if u.TotalTokens > 0 || u.BytesIn > 0 || u.BytesSkipped > 0 {
		fmt.Fprintf(f.W, "Usage:\n")
		if u.ChunksRun > 0 || u.ChunksSkipped > 0 {
			fmt.Fprintf(f.W, "  Chunks: %d run, %d skipped (cached)\n", u.ChunksRun, u.ChunksSkipped)
		}
		if u.BytesIn > 0 || u.BytesSkipped > 0 {
			fmt.Fprintf(f.W, "  Bytes: %s analyzed, %s skipped\n", formatBytes(u.BytesIn), formatBytes(u.BytesSkipped))
		}
		if u.TotalTokens > 0 {
			fmt.Fprintf(f.W, "  Tokens: %d in, %d out (%d total)\n", u.InputTokens, u.OutputTokens, u.TotalTokens)
		}
		if u.Cost > 0 {
			fmt.Fprintf(f.W, "  Cost: $%.4f\n", u.Cost)
		}
		if u.Model != "" {
			fmt.Fprintf(f.W, "  Model: %s\n", u.Model)
		}
	}

	if r.Error != "" {
		fmt.Fprintf(f.W, "Error: %s\n", r.Error)
	}
}

func formatBytes(b int64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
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
