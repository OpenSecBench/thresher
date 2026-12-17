package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/format"
	"github.com/spf13/cobra"
)

func newSnapshotsCmd() *cobra.Command {
	var formatStr string

	cmd := &cobra.Command{
		Use:   "snapshots",
		Short: "List snapshots",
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
			snapshots, err := eng.Store.ListSnapshots(ctx, core.SnapshotQuery{
				Target: target.Name,
			})
			if err != nil {
				return err
			}

			switch formatStr {
			case "json":
				f := &format.JSONFormatter{W: os.Stdout}
				return f.FormatSnapshotList(snapshots)
			default:
				if len(snapshots) == 0 {
					fmt.Println("No snapshots found.")
					return nil
				}
				f := &format.TextFormatter{W: os.Stdout}
				for _, s := range snapshots {
					f.FormatSnapshot(&s)
					fmt.Println()
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&formatStr, "format", "f", "text", "output format (text, json)")

	return cmd
}
