package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/engine"
	"github.com/opensecbench/thresher/internal/format"
	"github.com/spf13/cobra"
)

func newScanCmd() *cobra.Command {
	var (
		moduleName  string
		force       bool
		dryRun      bool
		output      string
		concurrency int
		tagFlags    []string
	)

	cmd := &cobra.Command{
		Use:   "scan [pipeline]",
		Short: "Run analysis modules",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig()
			if err != nil {
				return err
			}

			cliTags, err := parseTags(tagFlags)
			if err != nil {
				return err
			}
			if len(cliTags) > 0 {
				cfg.Target.Tags = config.MergeTags(cfg.Target.Tags, cliTags)
			}

			eng := newEngine(cfg)
			eng.Force = force
			eng.DryRun = dryRun

			ctx := context.Background()

			if cfg.IsMultiTarget() {
				targets := cfg.ResolveTargets()
				slog.Info("running multi-target scan", "targets", len(targets), "concurrency", concurrency)
				repoResults := eng.RunMulti(ctx, targets, concurrency)
				report := engine.Aggregate(repoResults)
				fmt.Print(engine.FormatAggregate(report))
				if report.Failed > 0 {
					return fmt.Errorf("%d target(s) failed", report.Failed)
				}
				return nil
			}

			if moduleName != "" {
				slog.Info("running single module", "module", moduleName)
				result, err := eng.RunModule(ctx, moduleName)
				if err != nil {
					return err
				}
				printResult(result, output)
				warnSnippets([]core.ModuleResult{*result})
				return exitCodeFromResult(result)
			}

			if len(args) > 0 {
				slog.Info("running pipeline", "pipeline", args[0])
				results, err := eng.RunPipeline(ctx, args[0])
				if err != nil {
					return err
				}
				for i := range results {
					printResult(&results[i], output)
				}
				warnSnippets(results)
				return exitCodeFromResults(results)
			}

			slog.Info("running all modules")
			results, err := eng.RunAll(ctx)
			if err != nil {
				return err
			}
			for i := range results {
				printResult(&results[i], output)
			}
			warnSnippets(results)
			return exitCodeFromResults(results)
		},
	}

	cmd.Flags().StringVarP(&moduleName, "module", "m", "", "run a specific module")
	cmd.Flags().BoolVar(&force, "force", false, "ignore cache, re-run everything")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would run")
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format (text, json)")
	cmd.Flags().IntVar(&concurrency, "concurrency", 4, "max parallel targets for multi-target scans")
	cmd.Flags().StringArrayVar(&tagFlags, "tag", nil, "add tag (key=value), repeatable")

	return cmd
}

func printResult(result *core.ModuleResult, output string) {
	switch output {
	case "json":
		f := &format.JSONFormatter{W: os.Stdout}
		f.FormatModuleResult(result)
	default:
		f := &format.TextFormatter{W: os.Stdout}
		f.FormatModuleResult(result)
	}
}

func exitCodeFromResult(r *core.ModuleResult) error {
	if r.Status == core.StatusError {
		return fmt.Errorf("module %s failed: %s", r.ModuleName, r.Error)
	}
	return nil
}

func exitCodeFromResults(results []core.ModuleResult) error {
	for _, r := range results {
		if r.Status == core.StatusError {
			return fmt.Errorf("module %s failed: %s", r.ModuleName, r.Error)
		}
	}
	return nil
}

func warnSnippets(results []core.ModuleResult) {
	count := 0
	for _, r := range results {
		for _, f := range r.Findings {
			if f.Location != nil && f.Location.Snippet != "" {
				count++
			}
		}
	}
	if count > 0 {
		slog.Warn("findings contain source snippets that may include secrets",
			"count", count,
			"hint", "consider enabling store encryption",
		)
	}
}
