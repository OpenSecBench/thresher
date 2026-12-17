package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/spf13/cobra"
)

type Manifest struct {
	SnapshotID string          `json:"snapshot_id"`
	Target     string          `json:"target"`
	Ref        string          `json:"ref,omitempty"`
	Chunks     []ManifestChunk `json:"chunks"`
	Summary    ManifestSummary `json:"summary"`
}

type ManifestChunk struct {
	Name      string         `json:"name"`
	Hash      string         `json:"hash"`
	FileCount int            `json:"file_count"`
	Findings  map[string]int `json:"findings,omitempty"`
	Artifacts []string       `json:"artifacts,omitempty"`
}

type ManifestSummary struct {
	TotalFindings int            `json:"total_findings"`
	BySeverity    map[string]int `json:"by_severity"`
	TotalChunks   int            `json:"total_chunks"`
	Complete      bool           `json:"complete"`
}

func newManifestCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "manifest [snapshot-id]",
		Short: "Show agent-friendly manifest for a snapshot",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig()
			if err != nil {
				return err
			}

			eng, err := newEngine(cfg)
			if err != nil {
				return err
			}
			ctx := context.Background()
			target := cfg.ResolveTarget()

			var snap core.Snapshot
			if len(args) > 0 {
				snap, err = eng.Store.GetSnapshot(ctx, args[0])
			} else {
				snap, err = eng.Store.GetLatestSnapshot(ctx, target.Name)
			}
			if err != nil {
				return fmt.Errorf("get snapshot: %w", err)
			}

			findings, _ := eng.Store.ListFindings(ctx, core.FindingQuery{})

			manifest := buildManifest(snap, findings, cfg)

			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(manifest)
		},
	}
}

func buildManifest(snap core.Snapshot, findings []core.Finding, cfg interface{ ResolveTarget() core.Target }) Manifest {
	severityCounts := map[string]int{}
	for _, f := range findings {
		if f.Status == core.FindingSuppressed {
			continue
		}
		severityCounts[string(f.Severity)]++
	}

	totalFindings := 0
	for _, c := range severityCounts {
		totalFindings += c
	}

	var chunks []ManifestChunk
	for name, state := range snap.Chunks {
		mc := ManifestChunk{
			Name:      name,
			Hash:      state.ContentHash,
			FileCount: state.FileCount,
		}
		for key, artIDs := range snap.Artifacts {
			if len(key) > len(name)+1 && key[:len(name)] == name && key[len(name)] == ':' {
				mc.Artifacts = append(mc.Artifacts, artIDs...)
			}
		}
		chunks = append(chunks, mc)
	}

	return Manifest{
		SnapshotID: snap.ID,
		Target:     snap.Target,
		Ref:        snap.Ref,
		Chunks:     chunks,
		Summary: ManifestSummary{
			TotalFindings: totalFindings,
			BySeverity:    severityCounts,
			TotalChunks:   len(snap.Chunks),
			Complete:      snap.Complete,
		},
	}
}
