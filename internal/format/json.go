package format

import (
	"encoding/json"
	"io"

	"github.com/opensecbench/thresher/internal/core"
)

type JSONFormatter struct {
	W io.Writer
}

func (f *JSONFormatter) FormatModuleResult(r *core.ModuleResult) error {
	return f.encode(r)
}

func (f *JSONFormatter) FormatArtifactList(artifacts []core.Artifact) error {
	return f.encode(artifacts)
}

func (f *JSONFormatter) FormatFindingList(findings []core.Finding) error {
	return f.encode(findings)
}

func (f *JSONFormatter) FormatSnapshot(s *core.Snapshot) error {
	return f.encode(s)
}

func (f *JSONFormatter) FormatSnapshotList(snapshots []core.Snapshot) error {
	return f.encode(snapshots)
}

func (f *JSONFormatter) FormatEventList(events []core.Event) error {
	return f.encode(events)
}

func (f *JSONFormatter) FormatChunkCoverage(chunks []core.Chunk, allFiles, covered, uncovered []string, overlaps map[string][]string) error {
	return f.encode(map[string]any{
		"chunks":    chunks,
		"total":     len(allFiles),
		"covered":   len(covered),
		"uncovered": uncovered,
		"overlaps":  overlaps,
	})
}

func (f *JSONFormatter) encode(v any) error {
	enc := json.NewEncoder(f.W)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
