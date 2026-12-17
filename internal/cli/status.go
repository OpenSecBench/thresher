package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/format"
	"github.com/opensecbench/thresher/internal/git"
	"github.com/spf13/cobra"
)

func newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show target info and scan status",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig()
			if err != nil {
				return err
			}

			target := cfg.ResolveTarget()
			fmt.Printf("Target: %s (%s)\n", target.Name, target.Path)
			if target.Kind == core.TargetRepo {
				fmt.Printf("  Kind: git repo\n")
				if target.Ref != "" {
					ref := target.Ref
					if len(ref) > 12 {
						ref = ref[:12]
					}
					branch, _ := git.CurrentBranch(target.Path)
					if branch != "" {
						fmt.Printf("  Branch: %s  Ref: %s\n", branch, ref)
					} else {
						fmt.Printf("  Ref: %s\n", ref)
					}
				}
				if target.Remote != "" {
					fmt.Printf("  Remote: %s\n", target.Remote)
				}
			}
			fmt.Printf("Store:  %s\n", cfg.Store.Path)
			fmt.Printf("Modules: %d configured\n", len(cfg.Modules))
			for _, m := range cfg.Modules {
				fmt.Printf("  - %s (%s)\n", m.Name, m.Command)
			}

			eng, err := newEngine(cfg)
			if err != nil {
				return err
			}
			ctx := context.Background()

			// Show staleness per module
			if eng.Registry != nil && cfg.Cache.IsEnabled() {
				changed, changedFiles, err := eng.Registry.HasChanged(ctx, target, cfg.Cache.FilePatterns)
				if err == nil {
					if changed {
						fmt.Printf("\nFiles changed since last scan: %d\n", len(changedFiles))
						limit := 10
						for i, f := range changedFiles {
							if i >= limit {
								fmt.Printf("  ... and %d more\n", len(changedFiles)-limit)
								break
							}
							fmt.Printf("  %s\n", f)
						}
					} else {
						fmt.Println("\nNo files changed since last scan.")
					}

					fmt.Println("\nModule staleness:")
					for _, m := range cfg.Modules {
						lastRun, runErr := eng.Registry.GetLastRun(ctx, target.Name, m.Name, target.Ref)
						if runErr != nil || lastRun.IsZero() {
							fmt.Printf("  %s: never run\n", m.Name)
						} else if changed {
							fmt.Printf("  %s: stale (last run %s)\n", m.Name, lastRun.Format("2006-01-02 15:04:05"))
						} else {
							fmt.Printf("  %s: up to date (last run %s)\n", m.Name, lastRun.Format("2006-01-02 15:04:05"))
						}
					}
				}
			}

			snap, err := eng.Store.GetLatestSnapshot(ctx, target.Name)
			if err != nil {
				fmt.Println("\nNo snapshots yet.")
				return nil
			}

			fmt.Println()
			f := &format.TextFormatter{W: os.Stdout}
			f.FormatSnapshot(&snap)

			findings, err := eng.Store.ListFindings(ctx, core.FindingQuery{})
			if err == nil && len(findings) > 0 {
				counts := map[core.Severity]int{}
				for _, f := range findings {
					counts[f.Severity]++
				}
				fmt.Printf("\nFindings: %d total", len(findings))
				for _, sev := range []core.Severity{core.SeverityCritical, core.SeverityHigh, core.SeverityMedium, core.SeverityLow, core.SeverityInfo} {
					if c, ok := counts[sev]; ok {
						fmt.Printf("  %s:%d", sev, c)
					}
				}
				fmt.Println()
			}

			return nil
		},
	}
}
