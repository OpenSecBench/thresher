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

			eng := newEngine(cfg)
			ctx := context.Background()

			artifacts, findings, err := eng.Import(ctx, args, source, kind)
			if err != nil {
				return err
			}

			fmt.Printf("Imported %d artifact(s)", len(artifacts))
			if len(findings) > 0 {
				fmt.Printf(", %d finding(s)", len(findings))
			}
			fmt.Println()

			for _, a := range artifacts {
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
