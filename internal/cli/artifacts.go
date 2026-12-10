package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newArtifactsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "artifacts",
		Short: "List artifacts",
		RunE: func(cmd *cobra.Command, args []string) error {
			// TODO: implement artifacts listing
			fmt.Println("artifacts not yet implemented")
			return nil
		},
	}

	cmd.Flags().String("module", "", "filter by source module")
	cmd.Flags().String("kind", "", "filter by artifact kind")
	cmd.Flags().StringP("format", "f", "text", "output format (text, json)")

	return cmd
}
