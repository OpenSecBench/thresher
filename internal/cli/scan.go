package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/opensecbench/thresher/internal/config"
	runctx "github.com/opensecbench/thresher/internal/context"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/engine"
	"github.com/opensecbench/thresher/internal/format"
	"github.com/spf13/cobra"
)

func newScanCmd() *cobra.Command {
	var (
		moduleName     string
		force          bool
		dryRun         bool
		output         string
		concurrency    int
		labelFlags     []string
		mode           string
		trigger        string
		baseRef        string
		failOnFindings bool
	)

	cmd := &cobra.Command{
		Use:   "scan [pipeline]",
		Short: "Run analysis modules",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig()
			if err != nil {
				return err
			}

			cliLabels, err := parseLabels(labelFlags)
			if err != nil {
				return err
			}
			if len(cliLabels) > 0 {
				cfg.Target.Labels = config.MergeLabels(cfg.Target.Labels, cliLabels)
			}

			rc := buildRunContext(cfg, mode, trigger, baseRef)
			slog.Info("run context", "mode", rc.Mode, "trigger", rc.Trigger, "provider", rc.Provider)

			eng := newEngine(cfg)
			eng.Force = force
			eng.DryRun = dryRun
			eng.RunContext = rc

			if !cmd.Flags().Changed("output") {
				if rc.Mode == core.ModeCI {
					output = "json"
				}
			}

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
				return checkFindings([]core.ModuleResult{*result}, rc, failOnFindings, cmd.Flags().Changed("fail-on-findings"))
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
				return checkFindings(results, rc, failOnFindings, cmd.Flags().Changed("fail-on-findings"))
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
			return checkFindings(results, rc, failOnFindings, cmd.Flags().Changed("fail-on-findings"))
		},
	}

	cmd.Flags().StringVarP(&moduleName, "module", "m", "", "run a specific module")
	cmd.Flags().BoolVar(&force, "force", false, "ignore cache, re-run everything")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would run")
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format (text, json)")
	cmd.Flags().IntVar(&concurrency, "concurrency", 4, "max parallel targets for multi-target scans")
	cmd.Flags().StringArrayVar(&labelFlags, "label", nil, "add label (key=value), repeatable")
	cmd.Flags().StringVar(&mode, "mode", "", "execution mode (local, ci) — overrides detection")
	cmd.Flags().StringVar(&trigger, "trigger", "", "run trigger (manual, pull_request, push, schedule) — overrides detection")
	cmd.Flags().StringVar(&baseRef, "base-ref", "", "base ref for diff-aware modules — overrides detection")
	cmd.Flags().BoolVar(&failOnFindings, "fail-on-findings", false, "exit 1 when findings exist (default: true in ci mode)")

	return cmd
}

func buildRunContext(cfg *config.Config, mode, trigger, baseRef string) *core.RunContext {
	rc := runctx.Detect()

	if cfg.RunCtx.Mode != "" && rc.Mode == core.ModeLocal {
		rc.Mode = core.RunMode(cfg.RunCtx.Mode)
	}
	if cfg.RunCtx.Trigger != "" && rc.Trigger == core.TriggerManual {
		rc.Trigger = core.RunTrigger(cfg.RunCtx.Trigger)
	}
	if len(cfg.RunCtx.Metadata) > 0 {
		if rc.Metadata == nil {
			rc.Metadata = make(map[string]string)
		}
		for k, v := range cfg.RunCtx.Metadata {
			if _, exists := rc.Metadata[k]; !exists {
				rc.Metadata[k] = v
			}
		}
	}

	if mode != "" {
		rc.Mode = core.RunMode(mode)
	}
	if trigger != "" {
		rc.Trigger = core.RunTrigger(trigger)
	}
	if baseRef != "" {
		rc.BaseRef = baseRef
	}

	return rc
}

func checkFindings(results []core.ModuleResult, rc *core.RunContext, failOnFindings bool, flagSet bool) error {
	for _, r := range results {
		if r.Status == core.StatusError {
			return fmt.Errorf("module %s failed: %s", r.ModuleName, r.Error)
		}
	}

	shouldFail := rc.Mode == core.ModeCI
	if flagSet {
		shouldFail = failOnFindings
	}

	if shouldFail {
		count := 0
		for _, r := range results {
			count += len(r.Findings)
		}
		if count > 0 {
			return fmt.Errorf("found %d finding(s)", count)
		}
	}

	return nil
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
