package cli

import (
	"context"
	"fmt"
	"sort"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/spf13/cobra"
)

func newGCCmd() *cobra.Command {
	var dryRun bool

	cmd := &cobra.Command{
		Use:   "gc",
		Short: "Clean up old snapshots and unreferenced artifacts",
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

			snapshots, err := eng.Store.ListSnapshots(ctx, core.SnapshotQuery{Target: target.Name})
			if err != nil {
				return fmt.Errorf("list snapshots: %w", err)
			}

			keepCount := cfg.Store.Retention.Snapshots
			if keepCount <= 0 {
				keepCount = 10
			}

			if len(snapshots) <= keepCount {
				fmt.Printf("Nothing to clean up (%d snapshots, keeping %d).\n", len(snapshots), keepCount)
				return nil
			}

			sort.Slice(snapshots, func(i, j int) bool {
				return snapshots[i].CreatedAt.After(snapshots[j].CreatedAt)
			})

			keep := snapshots[:keepCount]
			remove := snapshots[keepCount:]

			referencedArtifacts := make(map[string]bool)
			for _, s := range keep {
				for _, ids := range s.Artifacts {
					for _, id := range ids {
						referencedArtifacts[id] = true
					}
				}
			}

			if dryRun {
				fmt.Printf("Would remove %d snapshot(s):\n", len(remove))
				for _, s := range remove {
					fmt.Printf("  %s  %s\n", s.ID[:12], s.CreatedAt.Format("2006-01-02 15:04:05"))
				}
				return nil
			}

			removed := 0
			for _, s := range remove {
				if err := eng.Store.DeleteSnapshot(ctx, s.ID); err != nil {
					fmt.Printf("  warning: could not remove snapshot %s: %v\n", s.ID[:12], err)
					continue
				}
				removed++
			}

			fmt.Printf("Removed %d snapshot(s), kept %d.\n", removed, keepCount)
			return nil
		},
	}

	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be removed without deleting")

	return cmd
}
