package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show target info and scan status",
		RunE: func(cmd *cobra.Command, args []string) error {
			// TODO: implement status
			fmt.Println("status not yet implemented")
			return nil
		},
	}
}
