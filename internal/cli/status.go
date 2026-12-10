package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/opensecbench/scanner/internal/core"
	"github.com/opensecbench/scanner/internal/format"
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
			fmt.Printf("Store:  %s\n", cfg.Store.Path)
			fmt.Printf("Modules: %d configured\n", len(cfg.Modules))
			for _, m := range cfg.Modules {
				fmt.Printf("  - %s (%s)\n", m.Name, m.Command)
			}

			eng := newEngine(cfg)
			ctx := context.Background()

			snap, err := eng.Store.GetLatestSnapshot(ctx, target.Name)
			if err != nil {
				fmt.Println("\nNo scans yet.")
				return nil
			}

			fmt.Println()
			f := &format.TextFormatter{W: os.Stdout}
			f.FormatSnapshot(&snap)

			findings, err := eng.Store.ListFindings(ctx, core.FindingQuery{Target: target.Name})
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
