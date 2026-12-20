package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/llm"
	"github.com/opensecbench/thresher/internal/llm/tools"
)

type LLMRunner struct {
	Store       core.Store
	Registry    *llm.Registry
	Logger      *slog.Logger
	ConfigDir   string
	KBStores    map[string]core.KBStore
	KBConfigs   []config.KBConfig
}

func NewLLMRunner(store core.Store, registry *llm.Registry, configDir string) *LLMRunner {
	return &LLMRunner{
		Store:    store,
		Registry: registry,
		ConfigDir: configDir,
	}
}

func (r *LLMRunner) log() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}

func (r *LLMRunner) Run(ctx context.Context, spec core.ModuleSpec, target core.Target, chunk *core.Chunk, opts *RunOpts) (*core.ModuleResult, error) {
	provider, err := r.Registry.Get(spec.Provider)
	if err != nil {
		return nil, fmt.Errorf("get provider %q: %w", spec.Provider, err)
	}

	var code string
	if r.shouldIncludeCode(spec) {
		var err error
		code, err = r.loadCode(target, chunk)
		if err != nil {
			return nil, fmt.Errorf("load code: %w", err)
		}
	}

	var upstreamFindings []core.Finding
	if r.Store != nil {
		seen := make(map[string]bool)
		for _, inputName := range spec.Inputs {
			source := core.FormatSource(core.SourceModule, inputName)
			if seen[source] {
				continue
			}
			seen[source] = true
			findings, _ := r.Store.ListFindings(ctx, core.FindingQuery{Source: source})
			upstreamFindings = append(upstreamFindings, findings...)
		}
	}

	pctx := r.buildPromptContext(spec, target, chunk, code, upstreamFindings, opts)

	promptCfg := &llm.PromptConfig{
		System:     spec.Prompt.System,
		SystemFile: spec.Prompt.SystemFile,
		Focus:      spec.Prompt.Focus,
	}
	systemPrompt, err := llm.RenderSystemPrompt(promptCfg, r.ConfigDir, pctx)
	if err != nil {
		return nil, fmt.Errorf("render system prompt: %w", err)
	}

	if len(pctx.Findings) == 0 {
		systemPrompt += llm.BuildFocusSection(spec.Prompt.Focus)
		systemPrompt += llm.BuildFindingsContext(pctx.Findings)
	}

	agentTools, err := r.buildTools(spec, target, upstreamFindings)
	if err != nil {
		return nil, fmt.Errorf("build tools: %w", err)
	}

	allTools := []llm.ToolDef{llm.ReportFindingsTool()}
	for _, t := range agentTools {
		allTools = append(allTools, t.Definition())
	}

	userPromptCfg := &llm.PromptConfig{
		User:     spec.Prompt.User,
		UserFile: spec.Prompt.UserFile,
	}
	userMsg, err := llm.RenderUserPrompt(userPromptCfg, r.ConfigDir, pctx)
	if err != nil {
		return nil, fmt.Errorf("render user prompt: %w", err)
	}
	if userMsg == "" {
		if code != "" {
			userMsg = "Analyze the following source code:\n\n" + code
		} else {
			userMsg = "Begin your analysis. Report findings using report_findings when done."
		}
	}

	start := time.Now()

	var result *core.ModuleResult
	if len(agentTools) > 0 {
		result, err = r.runAgentMode(ctx, provider, spec, systemPrompt, userMsg, allTools, agentTools, target, chunk, opts)
	} else if spec.OutputFormat == "json" {
		result, err = r.runJSONMode(ctx, provider, spec, systemPrompt, userMsg, target, chunk, opts)
	} else {
		result, err = r.runSimpleMode(ctx, provider, spec, systemPrompt, userMsg, allTools, target, chunk, opts)
	}
	if err != nil {
		return nil, err
	}

	if spec.Rescan != nil && spec.Rescan.Mode == "coverage" && code != "" && result.Status == core.StatusSuccess {
		rescanResult := r.maybeRescan(ctx, provider, spec, systemPrompt, code, result, allTools, target, chunk, opts)
		if rescanResult != nil {
			result.Findings = append(result.Findings, rescanResult.Findings...)
			result.Usage.InputTokens += rescanResult.Usage.InputTokens
			result.Usage.OutputTokens += rescanResult.Usage.OutputTokens
			result.Usage.TotalTokens = result.Usage.InputTokens + result.Usage.OutputTokens
			if rescanResult.Log != "" {
				result.Log += "; " + rescanResult.Log
			}
		}
	}

	result.Duration = time.Since(start)
	return result, nil
}

func (r *LLMRunner) maybeRescan(ctx context.Context, provider llm.Provider, spec core.ModuleSpec, systemPrompt, code string, firstPass *core.ModuleResult, toolDefs []llm.ToolDef, target core.Target, chunk *core.Chunk, opts *RunOpts) *core.ModuleResult {
	codeFiles := countCodeLines(code)
	cov := computeLineCoverage(codeFiles, firstPass.Findings)

	threshold := spec.Rescan.MinUncovered
	if threshold <= 0 {
		threshold = 0.3
	}

	if cov.UncoveredRatio < threshold {
		r.log().Info("rescan skipped: coverage sufficient",
			"module", spec.Name,
			"uncovered_ratio", fmt.Sprintf("%.2f", cov.UncoveredRatio),
			"threshold", fmt.Sprintf("%.2f", threshold))
		return nil
	}

	r.log().Info("running coverage-guided rescan",
		"module", spec.Name,
		"uncovered_ratio", fmt.Sprintf("%.2f", cov.UncoveredRatio),
		"threshold", fmt.Sprintf("%.2f", threshold),
		"total_lines", cov.TotalLines,
		"covered_lines", cov.CoveredLines)

	rescanInstruction := buildRescanPrompt(cov, firstPass.Findings)
	userMsg := rescanInstruction + "\n\nAnalyze the following source code:\n\n" + code

	var result *core.ModuleResult
	var err error
	if spec.OutputFormat == "json" {
		result, err = r.runJSONMode(ctx, provider, spec, systemPrompt, userMsg, target, chunk, opts)
	} else {
		result, err = r.runSimpleMode(ctx, provider, spec, systemPrompt, userMsg, toolDefs, target, chunk, opts)
	}
	if err != nil {
		r.log().Warn("rescan failed", "module", spec.Name, "error", err)
		return nil
	}

	result.Log = fmt.Sprintf("rescan: uncovered=%.0f%% findings=%d", cov.UncoveredRatio*100, len(result.Findings))
	return result
}

func (r *LLMRunner) runSimpleMode(ctx context.Context, provider llm.Provider, spec core.ModuleSpec, systemPrompt, userMsg string, toolDefs []llm.ToolDef, target core.Target, chunk *core.Chunk, opts *RunOpts) (*core.ModuleResult, error) {
	r.log().Info("llm simple mode", "module", spec.Name, "provider", spec.Provider)

	timeoutCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	req := &llm.ChatRequest{
		System:    systemPrompt,
		Messages:  []llm.Message{llm.NewTextMessage(llm.RoleUser, userMsg)},
		Tools:     toolDefs,
		MaxTokens: maxOutputTokens(spec),
	}

	resp, err := provider.Chat(timeoutCtx, req)
	if err != nil {
		return &core.ModuleResult{
			ModuleName: spec.Name,
			Status:     core.StatusError,
			Error:      fmt.Sprintf("llm chat: %v", err),
			Usage:      tokenUsageToUsage(resp, spec.Provider),
		}, nil
	}

	findings, formatErrors := r.extractFindings(resp)
	r.applyFindingMetadata(findings, spec, target, chunk, opts)

	status := core.StatusSuccess
	if resp.StopReason == llm.StopMaxTokens {
		status = core.StatusFailure
	}
	if formatErrors > 0 && len(findings) == 0 {
		status = core.StatusFailure
	}

	result := &core.ModuleResult{
		ModuleName: spec.Name,
		Status:     status,
		Usage:      tokenUsageToUsage(resp, spec.Provider),
		Findings:   findings,
	}
	if resp.StopReason == llm.StopMaxTokens {
		result.Error = "output truncated at max_tokens"
	}
	if formatErrors > 0 {
		if result.Error != "" {
			result.Error += "; "
		}
		result.Error += fmt.Sprintf("%d tool-call format error(s)", formatErrors)
	}

	return result, nil
}

func (r *LLMRunner) runJSONMode(ctx context.Context, provider llm.Provider, spec core.ModuleSpec, systemPrompt, userMsg string, target core.Target, chunk *core.Chunk, opts *RunOpts) (*core.ModuleResult, error) {
	r.log().Info("llm json mode", "module", spec.Name, "provider", spec.Provider)

	timeoutCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	jsonInstruction := "\n\nRespond with a JSON object matching this schema:\n" +
		`{"findings": [{"rule_id": "...", "severity": "...", "title": "...", "file": "...", "start_line": 0, "end_line": 0, "description": "...", "confidence": "..."}]}` +
		"\nIf you find no issues, respond with {\"findings\": []}."

	req := &llm.ChatRequest{
		System:    systemPrompt,
		Messages:  []llm.Message{llm.NewTextMessage(llm.RoleUser, userMsg+jsonInstruction)},
		MaxTokens: maxOutputTokens(spec),
		ResponseFormat: &llm.ResponseFormat{
			Type:   "json_schema",
			Schema: llm.ReportFindingsSchema,
		},
	}

	resp, err := provider.Chat(timeoutCtx, req)
	if err != nil {
		return &core.ModuleResult{
			ModuleName: spec.Name,
			Status:     core.StatusError,
			Error:      fmt.Sprintf("llm chat: %v", err),
			Usage:      tokenUsageToUsage(resp, spec.Provider),
		}, nil
	}

	text := resp.Text()
	var findings []core.Finding
	var parseErr error
	if text != "" {
		findings, parseErr = llm.ExtractFindings(json.RawMessage(text))
	}

	status := core.StatusSuccess
	if resp.StopReason == llm.StopMaxTokens {
		status = core.StatusFailure
	}

	r.applyFindingMetadata(findings, spec, target, chunk, opts)

	result := &core.ModuleResult{
		ModuleName: spec.Name,
		Status:     status,
		Usage:      tokenUsageToUsage(resp, spec.Provider),
		Findings:   findings,
	}
	if resp.StopReason == llm.StopMaxTokens {
		result.Error = "output truncated at max_tokens"
	}
	if parseErr != nil {
		if result.Error != "" {
			result.Error += "; "
		}
		result.Error += fmt.Sprintf("json parse error: %v", parseErr)
		if len(findings) == 0 {
			result.Status = core.StatusFailure
		}
	}

	return result, nil
}

func (r *LLMRunner) runAgentMode(ctx context.Context, provider llm.Provider, spec core.ModuleSpec, systemPrompt, userMsg string, toolDefs []llm.ToolDef, agentTools []tools.Tool, target core.Target, chunk *core.Chunk, opts *RunOpts) (*core.ModuleResult, error) {
	maxTurns := 10
	if spec.Agent != nil && spec.Agent.MaxTurns > 0 {
		maxTurns = spec.Agent.MaxTurns
	}

	r.log().Info("llm agent mode", "module", spec.Name, "provider", spec.Provider, "max_turns", maxTurns)

	timeoutCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	toolMap := make(map[string]tools.Tool)
	for _, t := range agentTools {
		toolMap[t.Definition().Name] = t
	}

	messages := []llm.Message{llm.NewTextMessage(llm.RoleUser, userMsg)}
	var allFindings []core.Finding
	var totalUsage llm.TokenUsage
	var formatErrors int
	var reportCalled bool
	exitReason := "max_turns"

	for turn := 0; turn < maxTurns; turn++ {
		if spec.Budget != nil {
			totalTokens := totalUsage.InputTokens + totalUsage.OutputTokens
			if spec.Budget.MaxTokens > 0 && totalTokens >= spec.Budget.MaxTokens {
				r.log().Info("agent budget exceeded (tokens)", "module", spec.Name, "tokens", totalTokens)
				exitReason = "budget_exceeded"
				break
			}
		}

		lastTurn := turn == maxTurns-1
		reqTools := toolDefs
		turnPrompt := systemPrompt
		if lastTurn {
			turnPrompt += fmt.Sprintf("\n\nThis is your final turn (%d of %d). You MUST call report_findings now with your results.", turn+1, maxTurns)
		} else if turn >= maxTurns-3 {
			turnPrompt += fmt.Sprintf("\n\nYou are on turn %d of %d. Plan to call report_findings soon.", turn+1, maxTurns)
		}

		reqMessages := messages
		if spec.Agent != nil && spec.Agent.MaxContextTokens > 0 {
			systemTokens := len(turnPrompt) / charsPerToken
			reqMessages = truncateContext(messages, systemTokens, spec.Agent.MaxContextTokens)
		}

		req := &llm.ChatRequest{
			System:    turnPrompt,
			Messages:  reqMessages,
			Tools:     reqTools,
			MaxTokens: maxOutputTokens(spec),
		}

		resp, err := provider.Chat(timeoutCtx, req)
		if err != nil {
			return &core.ModuleResult{
				ModuleName: spec.Name,
				Status:     core.StatusError,
				Error:      fmt.Sprintf("llm chat turn %d: %v", turn, err),
				Usage:      aggregateUsage(totalUsage, spec.Provider),
				Findings:   allFindings,
			}, nil
		}

		totalUsage.InputTokens += resp.Usage.InputTokens
		totalUsage.OutputTokens += resp.Usage.OutputTokens
		totalUsage.CacheReadTokens += resp.Usage.CacheReadTokens
		totalUsage.CacheCreateTokens += resp.Usage.CacheCreateTokens

		messages = append(messages, llm.Message{
			Role:    llm.RoleAssistant,
			Content: resp.Content,
		})

		toolCalls := resp.ToolCalls()
		if len(toolCalls) == 0 {
			exitReason = "end_turn"
			break
		}

		var toolResults []llm.ToolResult
		for _, call := range toolCalls {
			if call.Name == "report_findings" {
				reportCalled = true
				findings, err := r.extractFindingsFromInput(call.Input)
				if err != nil {
					formatErrors++
					toolResults = append(toolResults, llm.ToolResult{
						ToolCallID: call.ID,
						Content:    fmt.Sprintf("Error parsing findings: %v. Send findings as a JSON array, not a string.", err),
						IsError:    true,
					})
					continue
				}
				r.applyFindingMetadata(findings, spec, target, chunk, opts)
				allFindings = append(allFindings, findings...)
				toolResults = append(toolResults, llm.ToolResult{
					ToolCallID: call.ID,
					Content:    fmt.Sprintf("Recorded %d findings.", len(findings)),
				})
				continue
			}

			tool, ok := toolMap[call.Name]
			if !ok {
				toolResults = append(toolResults, llm.ToolResult{
					ToolCallID: call.ID,
					Content:    fmt.Sprintf("Unknown tool: %s", call.Name),
					IsError:    true,
				})
				continue
			}

			r.log().Debug("executing tool", "tool", call.Name, "module", spec.Name, "turn", turn)
			output, err := tool.Execute(timeoutCtx, call.Input)
			if err != nil {
				toolResults = append(toolResults, llm.ToolResult{
					ToolCallID: call.ID,
					Content:    fmt.Sprintf("Tool error: %v", err),
					IsError:    true,
				})
				continue
			}
			toolResults = append(toolResults, llm.ToolResult{
				ToolCallID: call.ID,
				Content:    output,
			})
		}

		messages = append(messages, llm.NewToolResultMessage(toolResults))

		if resp.StopReason == llm.StopEndTurn {
			exitReason = "end_turn"
			break
		}
	}

	if !reportCalled {
		r.log().Debug("agent ended without report_findings, sending nudge", "module", spec.Name)
		messages = append(messages, llm.NewTextMessage(llm.RoleUser,
			"You have not yet called report_findings. Call it now with your findings, or with an empty array if you found no issues. Do not use any other tools."))

		// Send only report_findings as available tool — no investigation tools.
		reportOnlyTools := []llm.ToolDef{llm.ReportFindingsTool()}

		req := &llm.ChatRequest{
			System:    systemPrompt,
			Messages:  messages,
			Tools:     reportOnlyTools,
			MaxTokens: maxOutputTokens(spec),
			ToolChoice: &llm.ToolChoice{
				Type: "tool",
				Name: "report_findings",
			},
		}
		resp, err := provider.Chat(timeoutCtx, req)
		if err == nil {
			totalUsage.InputTokens += resp.Usage.InputTokens
			totalUsage.OutputTokens += resp.Usage.OutputTokens
			for _, call := range resp.ToolCalls() {
				if call.Name == "report_findings" {
					reportCalled = true
					findings, err := r.extractFindingsFromInput(call.Input)
					if err != nil {
						formatErrors++
						continue
					}
					r.applyFindingMetadata(findings, spec, target, chunk, opts)
					allFindings = append(allFindings, findings...)
				}
			}
		}
	}

	status := core.StatusSuccess
	if !reportCalled {
		status = core.StatusFailure
	} else if formatErrors > 0 && len(allFindings) == 0 {
		status = core.StatusFailure
	}

	if reportCalled {
		if len(allFindings) > 0 {
			exitReason = "reported"
		} else {
			exitReason = "reported_empty"
		}
	}

	result := &core.ModuleResult{
		ModuleName: spec.Name,
		Status:     status,
		Usage:      aggregateUsage(totalUsage, spec.Provider),
		Findings:   allFindings,
		Log:        fmt.Sprintf("exit_reason=%s", exitReason),
	}
	if !reportCalled {
		result.Error = "agent never called report_findings"
	} else if formatErrors > 0 {
		result.Error = fmt.Sprintf("%d tool-call format error(s)", formatErrors)
	}

	return result, nil
}

func (r *LLMRunner) shouldIncludeCode(spec core.ModuleSpec) bool {
	if spec.Prompt != nil && spec.Prompt.IncludeCode != nil {
		return *spec.Prompt.IncludeCode
	}
	// Default: include code in simple mode (no tools), skip in agent mode
	return spec.Tools == nil || (len(spec.Tools.Builtins) == 0 && len(spec.Tools.Custom) == 0)
}

func (r *LLMRunner) loadCode(target core.Target, chunk *core.Chunk) (string, error) {
	realTarget, err := filepath.EvalSymlinks(target.Path)
	if err != nil {
		realTarget = target.Path
	}
	realTarget, _ = filepath.Abs(realTarget)

	files := make(map[string][]byte)

	if chunk != nil && len(chunk.Files) > 0 {
		for _, f := range chunk.Files {
			absPath := filepath.Join(realTarget, f)
			realPath, err := filepath.EvalSymlinks(absPath)
			if err != nil {
				continue
			}
			if !strings.HasPrefix(realPath, realTarget+string(filepath.Separator)) && realPath != realTarget {
				continue
			}
			data, err := os.ReadFile(realPath)
			if err != nil {
				continue
			}
			files[f] = data
		}
	} else {
		err := filepath.Walk(realTarget, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			if info.Size() > 100*1024 {
				return nil
			}
			realPath, err := filepath.EvalSymlinks(path)
			if err != nil {
				return nil
			}
			if !strings.HasPrefix(realPath, realTarget+string(filepath.Separator)) && realPath != realTarget {
				return nil
			}
			relPath, _ := filepath.Rel(realTarget, path)
			if strings.HasPrefix(relPath, ".") || strings.HasPrefix(relPath, "vendor/") || strings.HasPrefix(relPath, "node_modules/") {
				return nil
			}
			data, err := os.ReadFile(realPath)
			if err != nil {
				return nil
			}
			files[relPath] = data
			return nil
		})
		if err != nil {
			return "", err
		}
	}

	return llm.BuildCodeBlock(files), nil
}

func (r *LLMRunner) buildPromptContext(spec core.ModuleSpec, target core.Target, chunk *core.Chunk, code string, upstreamFindings []core.Finding, opts *RunOpts) *llm.PromptContext {
	pctx := &llm.PromptContext{
		Target: llm.TargetInfo{
			Name: target.Name,
			Path: target.Path,
			Ref:  target.Ref,
		},
		Code:     code,
		Findings: llm.FormatUpstreamFindings(upstreamFindings),
		Labels:   make(map[string]string),
		Config:   spec.Config,
		Focus:    spec.Prompt.Focus,
	}

	if chunk != nil {
		pctx.Chunk = &llm.ChunkInfo{
			Name:  chunk.Name,
			Files: chunk.Files,
		}
	}

	if opts != nil {
		pctx.Labels = opts.EffectiveLabels
		if opts.RunContext != nil {
			pctx.RunContext = &llm.RunContextInfo{
				Mode:    string(opts.RunContext.Mode),
				Trigger: string(opts.RunContext.Trigger),
				BaseRef: opts.RunContext.BaseRef,
			}
		}
	}

	if r.KBStores != nil && r.KBConfigs != nil {
		pctx.KB = make(map[string]string)
		for _, kbCfg := range r.KBConfigs {
			store, ok := r.KBStores[kbCfg.Name]
			if !ok {
				continue
			}
			if kbCfg.Mode == "inline" {
				entry, err := store.Read(context.Background(), filepath.Base(kbCfg.Path))
				if err == nil {
					pctx.KB[kbCfg.Name] = entry.Content
				}
			} else {
				info, err := store.Info(context.Background())
				if err != nil {
					continue
				}
				pctx.KBManifest = append(pctx.KBManifest, llm.KBManifestEntry{
					Name:        info.Name,
					Description: info.Description,
					EntryCount:  info.EntryCount,
					Backend:     info.Backend,
				})
			}
		}
	}

	return pctx
}

func (r *LLMRunner) buildTools(spec core.ModuleSpec, target core.Target, upstreamFindings []core.Finding) ([]tools.Tool, error) {
	if spec.Tools == nil {
		return nil, nil
	}

	tctx := tools.ToolContext{
		TargetPath: target.Path,
		KBStores:   r.KBStores,
	}
	for _, f := range upstreamFindings {
		loc := ""
		line := 0
		if f.Location != nil {
			loc = f.Location.File
			line = f.Location.StartLine
		}
		tctx.Findings = append(tctx.Findings, tools.FindingRef{
			ID:          f.ID,
			Title:       f.Title,
			Severity:    string(f.Severity),
			Source:      f.Source,
			Description: f.Description,
			File:        loc,
			Line:        line,
		})
	}

	var result []tools.Tool
	for _, name := range spec.Tools.Builtins {
		t, err := tools.NewBuiltin(name, tctx)
		if err != nil {
			return nil, fmt.Errorf("builtin tool %q: %w", name, err)
		}
		result = append(result, t)
	}

	for _, custom := range spec.Tools.Custom {
		t, err := tools.NewExecTool(llm.CustomToolDef{
			Name:        custom.Name,
			Command:     custom.Command,
			Description: custom.Description,
			Parameters:  custom.Parameters,
		})
		if err != nil {
			return nil, fmt.Errorf("custom tool %q: %w", custom.Name, err)
		}
		result = append(result, t)
	}

	return result, nil
}

func (r *LLMRunner) extractFindings(resp *llm.ChatResponse) ([]core.Finding, int) {
	if resp == nil {
		return nil, 0
	}
	var findings []core.Finding
	var formatErrors int
	for _, call := range resp.ToolCalls() {
		if call.Name == "report_findings" {
			f, err := r.extractFindingsFromInput(call.Input)
			if err != nil {
				formatErrors++
				continue
			}
			findings = append(findings, f...)
		}
	}
	return findings, formatErrors
}

func (r *LLMRunner) extractFindingsFromInput(input json.RawMessage) ([]core.Finding, error) {
	findings, err := llm.ExtractFindings(input)
	if err != nil {
		r.log().Warn("failed to extract findings from tool call", "error", err)
		return nil, err
	}
	return findings, nil
}

func (r *LLMRunner) applyFindingMetadata(findings []core.Finding, spec core.ModuleSpec, target core.Target, chunk *core.Chunk, opts *RunOpts) {
	now := time.Now()
	for i := range findings {
		findings[i].Source = core.FormatSource(core.SourceModule, spec.Name)
		findings[i].Status = core.FindingOpen
		findings[i].FirstSeen = now
		findings[i].LastSeen = now
		findings[i].ID = llmFindingID(findings[i], target.Name, target.Path)

		if findings[i].Metadata == nil {
			findings[i].Metadata = map[string]any{}
		}
		findings[i].Metadata["target"] = target.Name
		if chunk != nil {
			findings[i].Metadata["chunk"] = chunk.Name
		}

		if opts != nil && opts.LabelPolicy != nil {
			baseLabels := config.MergeLabels(opts.EffectiveLabels, map[string]string{
				"thresher.source": core.FormatSource(core.SourceModule, spec.Name),
				"thresher.scope":  spec.Scope,
			})
			findings[i].Labels = opts.LabelPolicy.Merge(baseLabels, findings[i].Labels)
		}
	}
}

func tokenUsageToUsage(resp *llm.ChatResponse, providerName string) core.Usage {
	if resp == nil {
		return core.Usage{}
	}
	return core.Usage{
		InputTokens:  resp.Usage.InputTokens,
		OutputTokens: resp.Usage.OutputTokens,
		TotalTokens:  resp.Usage.InputTokens + resp.Usage.OutputTokens,
		Model:        providerName,
	}
}

func aggregateUsage(usage llm.TokenUsage, providerName string) core.Usage {
	return core.Usage{
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		TotalTokens:  usage.InputTokens + usage.OutputTokens,
		Model:        providerName,
	}
}

func maxOutputTokens(spec core.ModuleSpec) int {
	if spec.Budget != nil && spec.Budget.MaxOutputTokens > 0 {
		return spec.Budget.MaxOutputTokens
	}
	return 0
}

func llmFindingID(f core.Finding, targetName, targetPath string) string {
	file := ""
	anchor := ""
	if f.Location != nil {
		file = f.Location.File
		anchor = lineAnchor(targetPath, f.Location.File, f.Location.StartLine)
	}
	raw := fmt.Sprintf("%s:%s:%s:%s", f.RuleID, file, anchor, targetName)
	h := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", h[:16])
}

func lineAnchor(targetPath, file string, line int) string {
	if file == "" || line <= 0 {
		return "0"
	}
	full := filepath.Join(targetPath, file)
	data, err := os.ReadFile(full)
	if err != nil {
		return fmt.Sprintf("%d", line)
	}
	lines := bytes.Split(data, []byte("\n"))
	if line > len(lines) {
		return fmt.Sprintf("%d", line)
	}
	text := normalizeWhitespace(string(lines[line-1]))
	if text == "" {
		return fmt.Sprintf("%d", line)
	}
	h := sha256.Sum256([]byte(text))
	return fmt.Sprintf("%x", h[:8])
}

func normalizeWhitespace(s string) string {
	fields := strings.Fields(s)
	return strings.Join(fields, " ")
}

const charsPerToken = 4

func estimateMessageTokens(msgs []llm.Message) int {
	total := 0
	for _, m := range msgs {
		for _, b := range m.Content {
			total += len(b.Text) + len(b.Content) + len(b.Input)
		}
	}
	return total / charsPerToken
}

func truncateContext(messages []llm.Message, systemTokens, maxContextTokens int) []llm.Message {
	if maxContextTokens <= 0 || len(messages) <= 2 {
		return messages
	}
	budget := maxContextTokens - systemTokens
	if budget <= 0 {
		return messages
	}

	msgTokens := estimateMessageTokens(messages)
	if msgTokens <= budget {
		return messages
	}

	// Keep first message (initial user prompt) and trim from second message onward,
	// preserving most recent messages.
	first := messages[0]
	rest := messages[1:]

	firstTokens := estimateMessageTokens([]llm.Message{first})
	remaining := budget - firstTokens
	if remaining <= 0 {
		return []llm.Message{first, rest[len(rest)-1]}
	}

	// Walk backwards, keeping messages until we run out of budget.
	var kept []llm.Message
	for i := len(rest) - 1; i >= 0; i-- {
		mt := estimateMessageTokens([]llm.Message{rest[i]})
		if remaining-mt < 0 && len(kept) > 0 {
			break
		}
		remaining -= mt
		kept = append(kept, rest[i])
	}

	// Reverse kept to restore order.
	for i, j := 0, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}

	result := make([]llm.Message, 0, 1+len(kept))
	result = append(result, first)
	result = append(result, kept...)
	return result
}
