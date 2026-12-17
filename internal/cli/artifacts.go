package cli

import (
	"context"
	"os"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/format"
	"github.com/spf13/cobra"
)

func newArtifactsCmd() *cobra.Command {
	var (
		moduleName string
		kind       string
		formatStr  string
		labelFlags []string
	)

	cmd := &cobra.Command{
		Use:   "artifacts",
		Short: "List artifacts",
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

			filterLabels, err := parseLabels(labelFlags)
			if err != nil {
				return err
			}

			q := core.ArtifactQuery{
				Target: cfg.Target.Name,
				Source: moduleName,
				Kind:   kind,
				Labels: filterLabels,
			}
			artifacts, err := eng.Store.ListArtifacts(ctx, q)
			if err != nil {
				return err
			}

			switch formatStr {
			case "json":
				f := &format.JSONFormatter{W: os.Stdout}
				return f.FormatArtifactList(artifacts)
			default:
				f := &format.TextFormatter{W: os.Stdout}
				f.FormatArtifactList(artifacts)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&moduleName, "module", "", "filter by source module")
	cmd.Flags().StringVar(&kind, "kind", "", "filter by artifact kind")
	cmd.Flags().StringVarP(&formatStr, "format", "f", "text", "output format (text, json)")
	cmd.Flags().StringArrayVar(&labelFlags, "label", nil, "filter by label (key=value), repeatable")

	return cmd
}
