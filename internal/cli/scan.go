package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newScanCmd() *cobra.Command {
	var (
		moduleName string
		force      bool
		dryRun     bool
		output     string
	)

	cmd := &cobra.Command{
		Use:   "scan [pipeline]",
		Short: "Run analysis modules",
		RunE: func(cmd *cobra.Command, args []string) error {
			_ = force
			_ = dryRun
			_ = output
			_ = moduleName
			// TODO: implement scan
			fmt.Println("scan not yet implemented")
			return nil
		},
	}

	cmd.Flags().StringVarP(&moduleName, "module", "m", "", "run a specific module")
	cmd.Flags().BoolVar(&force, "force", false, "ignore cache, re-run everything")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would run")
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format (text, json)")

	return cmd
}
