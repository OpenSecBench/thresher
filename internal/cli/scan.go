package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/opensecbench/scanner/internal/format"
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
			_ = force  // TODO: wire to cache bypass in M2
			_ = dryRun // TODO: implement in M2

			cfg, err := loadConfig()
			if err != nil {
				return err
			}

			eng := newEngine(cfg)

			ctx := context.Background()

			if moduleName != "" {
				result, err := eng.RunModule(ctx, moduleName)
				if err != nil {
					return err
				}
				switch output {
				case "json":
					f := &format.JSONFormatter{W: os.Stdout}
					return f.FormatModuleResult(result)
				default:
					f := &format.TextFormatter{W: os.Stdout}
					f.FormatModuleResult(result)
				}
				return nil
			}

			if len(args) > 0 {
				pipeline := cfg.FindPipeline(args[0])
				if pipeline == nil {
					return fmt.Errorf("unknown pipeline: %s", args[0])
				}
				for _, mn := range pipeline.Modules {
					result, err := eng.RunModule(ctx, mn)
					if err != nil {
						return err
					}
					switch output {
					case "json":
						f := &format.JSONFormatter{W: os.Stdout}
						f.FormatModuleResult(result)
					default:
						f := &format.TextFormatter{W: os.Stdout}
						f.FormatModuleResult(result)
					}
				}
				return nil
			}

			results, err := eng.RunAll(ctx)
			if err != nil {
				return err
			}
			for _, result := range results {
				switch output {
				case "json":
					f := &format.JSONFormatter{W: os.Stdout}
					f.FormatModuleResult(&result)
				default:
					f := &format.TextFormatter{W: os.Stdout}
					f.FormatModuleResult(&result)
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&moduleName, "module", "m", "", "run a specific module")
	cmd.Flags().BoolVar(&force, "force", false, "ignore cache, re-run everything")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would run")
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format (text, json)")

	return cmd
}
