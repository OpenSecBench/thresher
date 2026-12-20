package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/executor"
	"github.com/opensecbench/thresher/internal/git"
	"github.com/opensecbench/thresher/internal/hook"
)

type Engine struct {
	Config      *config.Config
	Store       core.Store
	Registry    core.Registry
	Runner      *Runner
	LLMRunner   *LLMRunner
	Chunker     *Chunker
	HookBus     *hook.Bus
	Logger      *slog.Logger
	RunContext  *core.RunContext
	Force       bool
	DryRun      bool
}

func New(cfg *config.Config, store core.Store) *Engine {
	return &Engine{
		Config:  cfg,
		Store:   store,
		Runner:  NewRunner(store),
		Chunker: NewChunker(cfg.Chunking),
	}
}

func (e *Engine) log() *slog.Logger {
	if e.Logger != nil {
		return e.Logger
	}
	return slog.Default()
}

func (e *Engine) chunkConcurrency() int {
	if e.Config.Defaults.Concurrency > 0 {
		return e.Config.Defaults.Concurrency
	}
	return 1
}

func (e *Engine) RunModule(ctx context.Context, moduleName string) (*core.ModuleResult, error) {
	return e.runModuleWithInputs(ctx, moduleName, nil)
}

func (e *Engine) runModuleWithInputs(ctx context.Context, moduleName string, inputArtifacts map[string][]core.Artifact) (*core.ModuleResult, error) {
	spec := e.Config.FindModule(moduleName)
	if spec == nil {
		return nil, fmt.Errorf("unknown module: %s", moduleName)
	}

	if e.HookBus != nil && spec.Sensitivity == "high" {
		e.HookBus.SetSensitivity(moduleName, true)
	}

	target := e.Config.ResolveTarget()

	myInputArtifacts := e.resolveInputs(ctx, spec, inputArtifacts)

	cacheEnabled := spec.Cache == nil || *spec.Cache
	if !e.Force && cacheEnabled && spec.Scope != "chunk" && e.Registry != nil && e.Config.Cache.IsEnabled() {
		changed, _, err := e.Registry.HasChanged(ctx, target, e.Config.Cache.FilePatterns)
		if err == nil && !changed {
			lastRun, runErr := e.Registry.GetLastRun(ctx, target.Name, moduleName, target.Ref)
			if runErr == nil && !lastRun.IsZero() {
				if !e.inputsChanged(ctx, target, moduleName, myInputArtifacts) {
					return &core.ModuleResult{
						ModuleName: moduleName,
						Status:     core.StatusSkipped,
					}, nil
				}
				e.log().Info("upstream inputs changed, invalidating cache", "module", moduleName)
			}
		}
	}

	if e.DryRun {
		what := spec.Command
		if spec.IsLLM() {
			what = "llm:" + spec.Provider
		}
		e.log().Info("dry-run, skipping execution", "module", moduleName, "type", spec.Type, "command", what)
		return &core.ModuleResult{
			ModuleName: moduleName,
			Status:     core.StatusSkipped,
			Log:        "dry-run: would execute " + what,
		}, nil
	}

	e.log().Info("module starting", "module", moduleName, "scope", spec.Scope)

	chunks, err := e.Chunker.Chunk(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("chunker: %w", err)
	}

	if spec.IsLLM() && e.LLMRunner == nil {
		return nil, fmt.Errorf("module %q is type 'llm' but no LLM providers are configured", moduleName)
	}

	labelPolicy := e.Config.LabelPolicy()
	baseTags := config.MergeLabels(target.Labels, spec.Labels)

	absStoreDir, _ := filepath.Abs(e.Config.Store.Path)
	opts := &RunOpts{
		InputArtifacts: myInputArtifacts,
		AllChanged:     true,
		ArtifactsDir:   absStoreDir,
		LabelPolicy:    labelPolicy,
		RunContext:     e.RunContext,
	}

	var combined core.ModuleResult
	combined.ModuleName = moduleName
	combined.Status = core.StatusSuccess

	if spec.Scope == "chunk" {
		prevChunks := e.loadPreviousChunkState(ctx, target, moduleName)

		var chunkTasks []executor.Task
		for _, ch := range chunks {
			ch := ch
			if !e.Force && cacheEnabled {
				if prev, ok := prevChunks[ch.Name]; ok && prev.ContentHash == ch.Hash {
					cached := e.carryForwardChunkResults(ctx, target, moduleName, ch.Name, prev)
					cached.Usage.BytesSkipped = ch.ByteSize
					cached.Usage.ChunksSkipped = 1
					e.log().Info("chunk unchanged, carried forward",
						"chunk", ch.Name,
						"findings", len(cached.Findings),
						"module", moduleName,
					)
					mergeResult(&combined, cached)
					continue
				}
			}
			chunkTasks = append(chunkTasks, executor.Task{
				ID: ch.Name,
				Fn: func(ctx context.Context) (any, error) {
					e.log().Info("chunk changed, executing",
						"chunk", ch.Name,
						"module", moduleName,
					)
					chunkOpts := *opts
					chunkOpts.EffectiveLabels = config.MergeLabels(baseTags, ch.Labels)
					var result *core.ModuleResult
					var err error
					if spec.IsLLM() {
						result, err = e.LLMRunner.Run(ctx, *spec, target, &ch, &chunkOpts)
					} else {
						result, err = e.Runner.Run(ctx, *spec, target, &ch, &chunkOpts)
					}
					if err != nil {
						return nil, err
					}
					result.Usage.BytesIn += ch.ByteSize
					result.Usage.ChunksRun++
					return result, nil
				},
			})
		}

		if len(chunkTasks) > 0 {
			chunkResults := executor.Run(ctx, chunkTasks, executor.Config{
				Concurrency: e.chunkConcurrency(),
			})
			for _, cr := range chunkResults {
				if cr.Err != nil {
					return nil, fmt.Errorf("run module %s on chunk %s: %w", moduleName, cr.ID, cr.Err)
				}
				mergeResult(&combined, cr.Value.(*core.ModuleResult))
			}
		}
	} else {
		opts.EffectiveLabels = baseTags
		var result *core.ModuleResult
		var err error
		if spec.IsLLM() {
			result, err = e.LLMRunner.Run(ctx, *spec, target, nil, opts)
		} else {
			result, err = e.Runner.Run(ctx, *spec, target, nil, opts)
		}
		if err != nil {
			return nil, fmt.Errorf("run module %s: %w", moduleName, err)
		}
		mergeResult(&combined, result)
	}

	e.log().Info("module completed",
		"module", moduleName,
		"status", string(combined.Status),
		"findings", len(combined.Findings),
		"artifacts", len(combined.Artifacts),
		"duration", combined.Duration,
	)

	if e.Store != nil {
		if combined.Status == core.StatusSuccess {
			e.reconcileFindings(ctx, target, moduleName, spec.Scope == "chunk", spec.IsLLM(), chunks, &combined)
		}
		if len(combined.Findings) > 0 {
			if digest, err := e.storeFindingsDigest(ctx, target, moduleName, combined.Findings); err == nil {
				combined.Artifacts = append(combined.Artifacts, digest)
			}
		}
	}

	snap := e.buildSnapshot(target, chunks, moduleName, &combined, myInputArtifacts)

	if e.Store != nil {
		if err := e.Store.WriteSnapshot(ctx, snap); err != nil {
			return nil, fmt.Errorf("write snapshot: %w", err)
		}
		existingFindings := make(map[string]core.Finding)
		if stored, err := e.Store.ListFindings(ctx, core.FindingQuery{Source: moduleName, Target: target.Name}); err == nil {
			for _, sf := range stored {
				existingFindings[sf.ID] = sf
			}
		}
		for _, f := range combined.Findings {
			isNew := true
			if existing, ok := existingFindings[f.ID]; ok {
				f.FirstSeen = existing.FirstSeen
				isNew = false
			}
			if err := e.Store.WriteFinding(ctx, f); err != nil {
				return nil, fmt.Errorf("write finding: %w", err)
			}
			if isNew {
				e.fireHook(ctx, core.Event{
					ID:        eventID(target.Name, "finding.new"),
					Kind:      core.EventFindingNew,
					Target:    target.Name,
					Ref:       target.Ref,
					Module:    moduleName,
					Timestamp: time.Now(),
					Data: map[string]any{
						"finding_id": f.ID,
						"severity":   string(f.Severity),
						"title":      f.Title,
					},
				}, f.Labels)
			}
		}
		eventData := map[string]any{
			"findings":  len(combined.Findings),
			"artifacts": len(combined.Artifacts),
			"status":    string(combined.Status),
		}
		if u := combined.Usage; u.TotalTokens > 0 || u.BytesIn > 0 {
			eventData["usage"] = map[string]any{
				"input_tokens":   u.InputTokens,
				"output_tokens":  u.OutputTokens,
				"total_tokens":   u.TotalTokens,
				"cost":           u.Cost,
				"model":          u.Model,
				"bytes_in":       u.BytesIn,
				"bytes_skipped":  u.BytesSkipped,
				"chunks_run":     u.ChunksRun,
				"chunks_skipped": u.ChunksSkipped,
			}
		}
		scanEvent := core.Event{
			ID:        eventID(target.Name, moduleName),
			Kind:      core.EventScanCompleted,
			Target:    target.Name,
			Ref:       target.Ref,
			Module:    moduleName,
			Timestamp: time.Now(),
			Data:      eventData,
		}
		if err := e.Store.WriteEvent(ctx, scanEvent); err != nil {
			return nil, fmt.Errorf("write event: %w", err)
		}
		e.fireHook(ctx, scanEvent, baseTags)
	}

	if e.Registry != nil && combined.Status != core.StatusError {
		e.Registry.SetLastRun(ctx, target.Name, moduleName, target.Ref, time.Now())
	}

	return &combined, nil
}

func (e *Engine) RunAll(ctx context.Context) ([]core.ModuleResult, error) {
	return e.runModules(ctx, e.Config.Modules, e.Config.Defaults.Concurrency)
}


func (e *Engine) RunPipeline(ctx context.Context, pipelineName string) ([]core.ModuleResult, error) {
	pipeline := e.Config.FindPipeline(pipelineName)
	if pipeline == nil {
		return nil, fmt.Errorf("unknown pipeline: %s", pipelineName)
	}

	var pipelineModules []core.ModuleSpec
	for _, name := range pipeline.Modules {
		spec := e.Config.FindModule(name)
		if spec == nil {
			return nil, fmt.Errorf("pipeline %q references unknown module %q", pipelineName, name)
		}
		pipelineModules = append(pipelineModules, *spec)
	}

	return e.runModules(ctx, pipelineModules, pipeline.Concurrency)
}

func (e *Engine) runModules(ctx context.Context, modules []core.ModuleSpec, concurrency int) ([]core.ModuleResult, error) {
	if _, err := topoSort(modules); err != nil {
		return nil, fmt.Errorf("resolve module dependencies: %w", err)
	}

	var mu sync.Mutex
	artifactsByModule := make(map[string][]core.Artifact)

	var tasks []executor.Task
	for _, mod := range modules {
		mod := mod
		var deps []string
		for _, input := range mod.Inputs {
			ref := core.ParseInputRef(input)
			if ref.Qualifier != core.QualifierNone {
				continue
			}
			deps = append(deps, ref.Module)
		}

		tasks = append(tasks, executor.Task{
			ID:   mod.Name,
			Deps: deps,
			Fn: func(ctx context.Context) (any, error) {
				mu.Lock()
				arts := make(map[string][]core.Artifact, len(artifactsByModule))
				for k, v := range artifactsByModule {
					arts[k] = v
				}
				mu.Unlock()

				return e.runModuleWithInputs(ctx, mod.Name, arts)
			},
		})
	}

	if concurrency <= 0 {
		concurrency = 1
	}

	execResults := executor.Run(ctx, tasks, executor.Config{
		Concurrency: concurrency,
		OnComplete: func(r executor.Result) {
			if r.Err != nil || r.Value == nil {
				return
			}
			result := r.Value.(*core.ModuleResult)
			mu.Lock()
			artifactsByModule[r.ID] = result.Artifacts
			mu.Unlock()
		},
	})

	// Collect results in module order.
	resultMap := make(map[string]*executor.Result, len(execResults))
	for i := range execResults {
		resultMap[execResults[i].ID] = &execResults[i]
	}
	var results []core.ModuleResult
	for _, mod := range modules {
		er, ok := resultMap[mod.Name]
		if !ok {
			continue
		}
		if er.Err != nil {
			return results, fmt.Errorf("module %s: %w", mod.Name, er.Err)
		}
		results = append(results, *er.Value.(*core.ModuleResult))
	}
	return results, nil
}

func hashFindings(findings []core.Finding) string {
	if len(findings) == 0 {
		return ""
	}
	h := sha256.New()
	for _, f := range findings {
		file := ""
		line := 0
		if f.Location != nil {
			file = f.Location.File
			line = f.Location.StartLine
		}
		fmt.Fprintf(h, "%s:%s:%s:%d\n", f.RuleID, file, f.Severity, line)
	}
	return fmt.Sprintf("%x", h.Sum(nil))[:32]
}

type findingDigestEntry struct {
	RuleID   string        `json:"rule_id"`
	Severity core.Severity `json:"severity"`
	Title    string        `json:"title"`
	File     string        `json:"file,omitempty"`
	Line     int           `json:"line,omitempty"`
}

func (e *Engine) storeFindingsDigest(ctx context.Context, target core.Target, moduleName string, findings []core.Finding) (core.Artifact, error) {
	entries := make([]findingDigestEntry, len(findings))
	for i, f := range findings {
		entries[i] = findingDigestEntry{
			RuleID:   f.RuleID,
			Severity: f.Severity,
			Title:    f.Title,
		}
		if f.Location != nil {
			entries[i].File = f.Location.File
			entries[i].Line = f.Location.StartLine
		}
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return core.Artifact{}, err
	}
	meta := core.Artifact{
		Kind:      "findings-digest",
		Source:    core.FormatSource(core.SourceModule, moduleName),
		Target:    target.Name,
		Ref:       target.Ref,
		CreatedAt: time.Now(),
	}
	return e.Store.WriteArtifact(ctx, meta, io.NopCloser(strings.NewReader(string(data))))
}

func hashInputArtifacts(arts []core.Artifact) string {
	if len(arts) == 0 {
		return ""
	}
	sorted := make([]core.Artifact, len(arts))
	copy(sorted, arts)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	h := sha256.New()
	for _, a := range sorted {
		fmt.Fprintf(h, "%s:%s\n", a.ID, a.Hash)
	}
	return fmt.Sprintf("%x", h.Sum(nil))[:32]
}

func (e *Engine) buildSnapshot(target core.Target, chunks []core.Chunk, moduleName string, result *core.ModuleResult, inputArtifacts []core.Artifact) core.Snapshot {
	chunkStates := make(map[string]core.ChunkState)
	for _, ch := range chunks {
		chunkStates[ch.Name] = core.ChunkState{
			ContentHash: ch.Hash,
			FileCount:   len(ch.Files),
			ByteSize:    ch.ByteSize,
		}
	}

	artifacts := make(map[string][]string)
	for _, a := range result.Artifacts {
		key := a.Chunk + ":" + moduleName
		if a.Chunk == "" {
			key = target.Name + ":" + moduleName
		}
		artifacts[key] = append(artifacts[key], a.ID)
	}

	treeHash := computeTreeHash(chunks)
	chunkerCfgHash := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%v", e.Config.Chunking))))
	now := time.Now()
	snapID := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%d", target.Name, chunkerCfgHash, treeHash, now.UnixNano()))))

	var commitSHA string
	if git.IsRepo(target.Path) {
		commitSHA, _ = git.ResolveRef(target.Path)
	}

	var baseRef string
	if e.RunContext != nil {
		baseRef = e.RunContext.BaseRef
	}

	var usage *core.Usage
	if result.Usage.TotalTokens > 0 || result.Usage.InputTokens > 0 {
		u := result.Usage
		usage = &u
	}

	return core.Snapshot{
		ID:            snapID[:32],
		Target:        target.Name,
		Ref:           target.Ref,
		BaseRef:       baseRef,
		CommitSHA:     commitSHA,
		TreeHash:      treeHash,
		ChunkerConfig: chunkerCfgHash[:32],
		Chunks:        chunkStates,
		Artifacts:     artifacts,
		CreatedAt:     now,
		Complete:      result.Status != core.StatusError,
		RunContext:    e.RunContext,
		Provenance: map[string]core.ModuleProvenance{
			moduleName: {
				Command:           result.ModuleName,
				Timestamp:         now,
				Status:            result.Status,
				FindingsCount:     len(result.Findings),
				FindingsHash:      hashFindings(result.Findings),
				InputFindingsHash: hashInputArtifacts(inputArtifacts),
				Duration:          result.Duration,
				Usage:             usage,
			},
		},
	}
}

func computeTreeHash(chunks []core.Chunk) string {
	sorted := make([]core.Chunk, len(chunks))
	copy(sorted, chunks)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	h := sha256.New()
	for _, ch := range sorted {
		fmt.Fprintf(h, "%s:%s\n", ch.Name, ch.Hash)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func mergeResult(combined, result *core.ModuleResult) {
	combined.Findings = append(combined.Findings, result.Findings...)
	combined.Artifacts = append(combined.Artifacts, result.Artifacts...)
	combined.Duration += result.Duration
	if combined.Log != "" && result.Log != "" {
		combined.Log += "\n"
	}
	combined.Log += result.Log

	combined.Usage.InputTokens += result.Usage.InputTokens
	combined.Usage.OutputTokens += result.Usage.OutputTokens
	combined.Usage.TotalTokens += result.Usage.TotalTokens
	combined.Usage.Cost += result.Usage.Cost
	combined.Usage.BytesIn += result.Usage.BytesIn
	combined.Usage.BytesSkipped += result.Usage.BytesSkipped
	combined.Usage.ChunksRun += result.Usage.ChunksRun
	combined.Usage.ChunksSkipped += result.Usage.ChunksSkipped
	if result.Usage.Model != "" {
		combined.Usage.Model = result.Usage.Model
	}

	if result.Status == core.StatusError {
		combined.Status = core.StatusError
		combined.Error = result.Error
	} else if result.Status == core.StatusFailure && combined.Status != core.StatusError {
		combined.Status = core.StatusFailure
	}
}

func (e *Engine) inputsChanged(ctx context.Context, target core.Target, moduleName string, currentInputs []core.Artifact) bool {
	if len(currentInputs) == 0 {
		return false
	}
	if e.Store == nil {
		return true
	}
	snaps, err := e.Store.ListSnapshots(ctx, core.SnapshotQuery{
		Target: target.Name, Ref: target.Ref, Limit: 10,
	})
	if err != nil {
		return true
	}
	for _, snap := range snaps {
		prev, ok := snap.Provenance[moduleName]
		if !ok {
			continue
		}
		currentHash := hashInputArtifacts(currentInputs)
		return currentHash != prev.InputFindingsHash
	}
	return true
}

func (e *Engine) fireHook(ctx context.Context, event core.Event, eventLabels map[string]string) {
	if e.HookBus != nil {
		target := e.Config.ResolveTarget()
		e.HookBus.SetTarget(target)
		e.HookBus.SetEventLabels(eventLabels)
		hookFindings := e.HookBus.Fire(ctx, event)
		for _, f := range hookFindings {
			if f.ID == "" {
				f.ID = findingID(f, target.Name)
			}
			e.Store.WriteFinding(ctx, f)
		}
	}
}

func eventID(target, module string) string {
	raw := fmt.Sprintf("%s:%s:%d", target, module, time.Now().UnixNano())
	h := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", h)[:32]
}

func (e *Engine) loadPreviousChunkState(ctx context.Context, target core.Target, moduleName string) map[string]core.ChunkState {
	if e.Store == nil {
		return nil
	}
	cfgHash := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%v", e.Config.Chunking))))[:32]

	findMatchingSnapshot := func(snaps []core.Snapshot) *core.Snapshot {
		for i := range snaps {
			if snaps[i].ChunkerConfig == cfgHash {
				return &snaps[i]
			}
		}
		return nil
	}

	if target.Ref != "" {
		snaps, err := e.Store.ListSnapshots(ctx, core.SnapshotQuery{
			Target: target.Name,
			Ref:    target.Ref,
			Module: moduleName,
		})
		if err == nil {
			if s := findMatchingSnapshot(snaps); s != nil {
				return s.Chunks
			}
		}
	}
	snaps, err := e.Store.ListSnapshots(ctx, core.SnapshotQuery{
		Target: target.Name,
		Module: moduleName,
	})
	if err != nil {
		return nil
	}
	if s := findMatchingSnapshot(snaps); s != nil {
		return s.Chunks
	}
	return nil
}

func (e *Engine) reconcileFindings(ctx context.Context, target core.Target, moduleName string, chunkScoped, isLLM bool, chunks []core.Chunk, combined *core.ModuleResult) {
	currentChunks := make(map[string]bool, len(chunks))
	for _, ch := range chunks {
		currentChunks[ch.Name] = true
	}

	currentFindingIDs := make(map[string]bool, len(combined.Findings))
	for _, f := range combined.Findings {
		currentFindingIDs[f.ID] = true
	}

	// For LLM modules, compute diff line ranges to gate the fixed transition.
	var diffRanges map[string][]git.LineRange
	if isLLM {
		baseRef := ""
		if e.RunContext != nil {
			baseRef = e.RunContext.BaseRef
		}
		if ranges, err := git.DiffLineRanges(target.Path, baseRef); err == nil {
			diffRanges = ranges
		}
	}

	stored, _ := e.Store.ListFindings(ctx, core.FindingQuery{Source: moduleName, Target: target.Name})
	now := time.Now()
	for _, f := range stored {
		if f.Status != core.FindingOpen && f.Status != core.FindingAbsent && f.Status != core.FindingNotReproduced {
			continue
		}
		gone := false
		if chunkScoped {
			chunk, hasChunk := f.Metadata["chunk"].(string)
			if !hasChunk {
				continue
			}
			if !currentChunks[chunk] {
				gone = true
			} else if !currentFindingIDs[f.ID] {
				gone = true
			}
		} else {
			if !currentFindingIDs[f.ID] {
				gone = true
			}
		}
		if gone {
			status := core.FindingFixed
			eventKind := core.EventFindingFixed

			if isLLM && !diffOverlapsFinding(diffRanges, f) {
				status = core.FindingNotReproduced
				eventKind = core.EventFindingNotReproduced
			}

			f.Status = status
			f.LastSeen = now
			e.Store.WriteFinding(ctx, f)
			e.fireHook(ctx, core.Event{
				ID:        eventID(target.Name, string(eventKind)),
				Kind:      eventKind,
				Target:    target.Name,
				Ref:       target.Ref,
				Module:    moduleName,
				Timestamp: now,
				Data: map[string]any{
					"finding_id": f.ID,
					"severity":   string(f.Severity),
					"title":      f.Title,
					"rule_id":    f.RuleID,
				},
			}, f.Labels)
		}
	}
}

// diffOverlapsFinding checks whether any changed line range overlaps
// the finding's [start_line, end_line] span.
func diffOverlapsFinding(diffRanges map[string][]git.LineRange, f core.Finding) bool {
	if diffRanges == nil {
		return false
	}
	if f.Location == nil || f.Location.File == "" {
		return false
	}
	ranges, ok := diffRanges[f.Location.File]
	if !ok {
		return false
	}
	start := f.Location.StartLine
	end := f.Location.EndLine
	if end <= 0 {
		end = start
	}
	if start <= 0 {
		return false
	}
	for _, r := range ranges {
		rEnd := r.Start + r.Count - 1
		if r.Count == 0 {
			// A deletion hunk (count=0) means lines were removed at this position.
			// Treat it as touching the line at Start.
			rEnd = r.Start
		}
		if start <= rEnd && end >= r.Start {
			return true
		}
	}
	return false
}

func (e *Engine) carryForwardChunkResults(ctx context.Context, target core.Target, moduleName, chunkName string, prev core.ChunkState) *core.ModuleResult {
	result := &core.ModuleResult{
		ModuleName: moduleName,
		Status:     core.StatusSkipped,
		Log:        fmt.Sprintf("chunk %s unchanged (hash %s), carried forward", chunkName, prev.ContentHash[:12]),
	}

	if e.Store == nil {
		return result
	}

	arts, _ := e.Store.ListArtifacts(ctx, core.ArtifactQuery{
		Target: target.Name,
		Source: moduleName,
	})
	for _, a := range arts {
		if a.Chunk == chunkName {
			result.Artifacts = append(result.Artifacts, a)
		}
	}

	findings, _ := e.Store.ListFindings(ctx, core.FindingQuery{
		Source: moduleName,
		Chunk:  chunkName,
		Status: core.FindingOpen,
	})
	result.Findings = append(result.Findings, findings...)

	return result
}
