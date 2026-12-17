package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
)

func newBaselineCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "baseline",
		Short: "Manage pinned baseline snapshot",
	}

	cmd.AddCommand(newBaselineSetCmd())
	cmd.AddCommand(newBaselineShowCmd())
	cmd.AddCommand(newBaselineClearCmd())

	return cmd
}

func newBaselineSetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "set [snapshot-id]",
		Short: "Pin a snapshot as the baseline",
		Long:  "Pin a specific snapshot as the baseline for @baseline input qualifiers. If no snapshot ID is given, uses the latest snapshot.",
		Args:  cobra.MaximumNArgs(1),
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

			var snapID string
			if len(args) == 1 {
				snapID = args[0]
				_, err := eng.Store.GetSnapshot(ctx, snapID)
				if err != nil {
					return fmt.Errorf("snapshot %q not found: %w", snapID, err)
				}
			} else {
				snap, err := eng.Store.GetLatestSnapshot(ctx, target.Name)
				if err != nil {
					return fmt.Errorf("no snapshots found for target %q", target.Name)
				}
				snapID = snap.ID
			}

			if err := eng.Store.SetBaseline(ctx, target.Name, snapID); err != nil {
				return err
			}
			fmt.Printf("Baseline set to snapshot %s for target %s\n", snapID, target.Name)
			return nil
		},
	}
}

func newBaselineShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show the current baseline snapshot",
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

			snapID, err := eng.Store.GetBaseline(ctx, target.Name)
			if err != nil {
				return err
			}
			if snapID == "" {
				fmt.Printf("No baseline set for target %s\n", target.Name)
				return nil
			}

			snap, err := eng.Store.GetSnapshot(ctx, snapID)
			if err != nil {
				fmt.Printf("Baseline: %s (snapshot not found)\n", snapID)
				return nil
			}

			fmt.Printf("Baseline for %s:\n", target.Name)
			fmt.Printf("  Snapshot: %s\n", snap.ID)
			fmt.Printf("  Ref:      %s\n", snap.Ref)
			fmt.Printf("  Created:  %s\n", snap.CreatedAt.Format("2006-01-02 15:04:05"))
			if snap.CommitSHA != "" {
				fmt.Printf("  Commit:   %s\n", snap.CommitSHA[:12])
			}
			fmt.Printf("  Modules:  ")
			first := true
			for name, prov := range snap.Provenance {
				if !first {
					fmt.Print(", ")
				}
				fmt.Printf("%s (%s, %d findings)", name, prov.Status, prov.FindingsCount)
				first = false
			}
			fmt.Println()
			return nil
		},
	}
}

func newBaselineClearCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "clear",
		Short: "Remove the pinned baseline",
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

			if err := eng.Store.ClearBaseline(ctx, target.Name); err != nil {
				return err
			}
			fmt.Printf("Baseline cleared for target %s\n", target.Name)
			return nil
		},
	}
}
