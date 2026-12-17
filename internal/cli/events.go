package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/format"
	"github.com/spf13/cobra"
)

func newEventsCmd() *cobra.Command {
	var (
		kind      string
		formatStr string
	)

	cmd := &cobra.Command{
		Use:   "events",
		Short: "List events",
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

			q := core.EventQuery{
				Kind: core.EventKind(kind),
			}

			events, err := eng.Store.ListEvents(ctx, q)
			if err != nil {
				return err
			}

			switch formatStr {
			case "json":
				f := &format.JSONFormatter{W: os.Stdout}
				return f.FormatEventList(events)
			default:
				if len(events) == 0 {
					fmt.Println("No events found.")
					return nil
				}
				for _, e := range events {
					fmt.Printf("%s  %-20s  %-15s  %s\n",
						e.Timestamp.Format("2006-01-02 15:04:05"),
						e.Kind,
						e.Module,
						e.Target,
					)
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&kind, "kind", "", "filter by event kind")
	cmd.Flags().StringVarP(&formatStr, "format", "f", "text", "output format (text, json)")

	return cmd
}
