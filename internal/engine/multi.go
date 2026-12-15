package engine

import (
	"context"
	"fmt"
	"sync"

	"github.com/opensecbench/thresher/internal/core"
)

type RepoResult struct {
	Target  core.Target
	Results []core.ModuleResult
	Err     error
}

func (e *Engine) RunMulti(ctx context.Context, targets []core.Target, concurrency int, pipeline string) []RepoResult {
	if concurrency < 1 {
		concurrency = 4
	}

	results := make([]RepoResult, len(targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, target := range targets {
		wg.Add(1)
		go func(idx int, t core.Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			child := e.ForTarget(t)
			var moduleResults []core.ModuleResult
			var err error
			if pipeline != "" {
				moduleResults, err = child.RunPipeline(ctx, pipeline)
			} else {
				moduleResults, err = child.RunAll(ctx)
			}

			results[idx] = RepoResult{
				Target:  t,
				Results: moduleResults,
				Err:     err,
			}
		}(i, target)
	}

	wg.Wait()
	return results
}

func (e *Engine) ForTarget(t core.Target) *Engine {
	cfgCopy := *e.Config
	cfgCopy.Target.Path = t.Path
	cfgCopy.Target.Name = t.Name
	cfgCopy.Target.Kind = string(t.Kind)
	cfgCopy.Target.Ref = t.Ref
	cfgCopy.Target.Remote = t.Remote
	return &Engine{
		Config:     &cfgCopy,
		Store:      e.Store,
		Registry:   e.Registry,
		Runner:     e.Runner,
		LLMRunner:  e.LLMRunner,
		Chunker:    e.Chunker,
		HookBus:    e.HookBus,
		Logger:     e.Logger,
		RunContext: e.RunContext,
		Force:      e.Force,
		DryRun:     e.DryRun,
	}
}

type AggregateReport struct {
	TotalTargets int                    `json:"total_targets"`
	Succeeded    int                    `json:"succeeded"`
	Failed       int                    `json:"failed"`
	TotalFindings int                   `json:"total_findings"`
	BySeverity   map[string]int         `json:"by_severity"`
	ByTarget     []TargetSummary        `json:"by_target"`
}

type TargetSummary struct {
	Name      string         `json:"name"`
	Status    string         `json:"status"`
	Findings  int            `json:"findings"`
	Artifacts int            `json:"artifacts"`
	Error     string         `json:"error,omitempty"`
}

func Aggregate(results []RepoResult) AggregateReport {
	report := AggregateReport{
		TotalTargets: len(results),
		BySeverity:   make(map[string]int),
	}

	for _, rr := range results {
		summary := TargetSummary{Name: rr.Target.Name}

		if rr.Err != nil {
			report.Failed++
			summary.Status = "error"
			summary.Error = rr.Err.Error()
		} else {
			report.Succeeded++
			summary.Status = "success"
			for _, mr := range rr.Results {
				summary.Findings += len(mr.Findings)
				summary.Artifacts += len(mr.Artifacts)
				for _, f := range mr.Findings {
					report.BySeverity[string(f.Severity)]++
				}
				if mr.Status == core.StatusError {
					summary.Status = "error"
					summary.Error = mr.Error
				} else if mr.Status == core.StatusFailure && summary.Status != "error" {
					summary.Status = "failure"
				}
			}
		}

		report.TotalFindings += summary.Findings
		report.ByTarget = append(report.ByTarget, summary)
	}

	return report
}

func FormatAggregate(report AggregateReport) string {
	out := fmt.Sprintf("Targets: %d (%d succeeded, %d failed)\n", report.TotalTargets, report.Succeeded, report.Failed)
	out += fmt.Sprintf("Total findings: %d\n", report.TotalFindings)
	if len(report.BySeverity) > 0 {
		out += "By severity:"
		for sev, count := range report.BySeverity {
			out += fmt.Sprintf(" %s:%d", sev, count)
		}
		out += "\n"
	}
	out += "\nPer target:\n"
	for _, ts := range report.ByTarget {
		out += fmt.Sprintf("  %-30s %s  findings:%d  artifacts:%d", ts.Name, ts.Status, ts.Findings, ts.Artifacts)
		if ts.Error != "" {
			out += fmt.Sprintf("  error:%s", ts.Error)
		}
		out += "\n"
	}
	return out
}
