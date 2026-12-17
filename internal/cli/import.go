package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
)

func newImportCmd() *cobra.Command {
	var (
		source string
		kind   string
	)

	cmd := &cobra.Command{
		Use:   "import <file> [file...]",
		Short: "Import existing scan results as artifacts",
		Args:  cobra.MinimumNArgs(1),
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

			result, err := eng.Import(ctx, args, source, kind)
			if err != nil {
				return err
			}

			if result.Unchanged {
				fmt.Println("No changes detected")
				return nil
			}

			fmt.Printf("Imported %d artifact(s), %d finding(s)\n", len(result.Artifacts), len(result.Findings))
			if result.NewFindings > 0 {
				fmt.Printf("  new:    %d\n", result.NewFindings)
			}
			if result.AbsentFindings > 0 {
				fmt.Printf("  absent: %d\n", result.AbsentFindings)
			}

			for _, a := range result.Artifacts {
				id := a.ID
				if len(id) > 12 {
					id = id[:12]
				}
				fmt.Printf("  %s  %s  %s\n", id, a.Kind, a.Source)
			}

			return nil
		},
	}

	cmd.Flags().StringVar(&source, "source", "", "label the source (default: filename)")
	cmd.Flags().StringVar(&kind, "kind", "", "artifact kind (auto-detected if omitted)")

	return cmd
}
