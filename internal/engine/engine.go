package engine

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sort"
	"time"

	"github.com/opensecbench/scanner/internal/config"
	"github.com/opensecbench/scanner/internal/core"
	"github.com/opensecbench/scanner/internal/hook"
)

type Engine struct {
	Config   *config.Config
	Store    core.Store
	Registry core.Registry
	Runner   *Runner
	Chunker  *Chunker
	HookBus  *hook.Bus
	Force    bool
	DryRun   bool
}

func New(cfg *config.Config, store core.Store) *Engine {
	return &Engine{
		Config:  cfg,
		Store:   store,
		Runner:  NewRunner(store),
		Chunker: NewChunker(cfg.Chunking),
	}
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

	if !e.Force && e.Registry != nil && e.Config.Cache.IsEnabled() {
		changed, _, err := e.Registry.HasChanged(ctx, target, e.Config.Cache.FilePatterns)
		if err == nil && !changed {
			lastRun, runErr := e.Registry.GetLastRun(ctx, target.Name, moduleName, target.Ref)
			if runErr == nil && !lastRun.IsZero() {
				return &core.ModuleResult{
					ModuleName: moduleName,
					Status:     core.StatusSkipped,
				}, nil
			}
		}
	}

	if e.DryRun {
		return &core.ModuleResult{
			ModuleName: moduleName,
			Status:     core.StatusSkipped,
			Log:        "dry-run: would execute " + spec.Command,
		}, nil
	}

	chunks, err := e.Chunker.Chunk(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("chunker: %w", err)
	}

	var myInputArtifacts []core.Artifact
	for _, depName := range spec.Inputs {
		if arts, ok := inputArtifacts[depName]; ok {
			myInputArtifacts = append(myInputArtifacts, arts...)
		}
	}

	opts := &RunOpts{
		InputArtifacts: myInputArtifacts,
		AllChanged:     true,
		ArtifactsDir:   e.Config.Store.Path,
	}

	var combined core.ModuleResult
	combined.ModuleName = moduleName
	combined.Status = core.StatusSuccess

	if spec.Scope == "chunk" {
		for _, ch := range chunks {
			ch := ch
			result, err := e.Runner.Run(ctx, *spec, target, &ch, opts)
			if err != nil {
				return nil, fmt.Errorf("run module %s on chunk %s: %w", moduleName, ch.Name, err)
			}
			mergeResult(&combined, result)
		}
	} else {
		result, err := e.Runner.Run(ctx, *spec, target, nil, opts)
		if err != nil {
			return nil, fmt.Errorf("run module %s: %w", moduleName, err)
		}
		mergeResult(&combined, result)
	}

	snap := e.buildSnapshot(target, chunks, moduleName, &combined)

	if e.Store != nil {
		if err := e.Store.WriteSnapshot(ctx, snap); err != nil {
			return nil, fmt.Errorf("write snapshot: %w", err)
		}
		for _, f := range combined.Findings {
			if err := e.Store.WriteFinding(ctx, f); err != nil {
				return nil, fmt.Errorf("write finding: %w", err)
			}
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
			})
		}
		scanEvent := core.Event{
			ID:        eventID(target.Name, moduleName),
			Kind:      core.EventScanCompleted,
			Target:    target.Name,
			Ref:       target.Ref,
			Module:    moduleName,
			Timestamp: time.Now(),
			Data: map[string]any{
				"findings":  len(combined.Findings),
				"artifacts": len(combined.Artifacts),
				"status":    string(combined.Status),
			},
		}
		if err := e.Store.WriteEvent(ctx, scanEvent); err != nil {
			return nil, fmt.Errorf("write event: %w", err)
		}
		e.fireHook(ctx, scanEvent)
	}

	if e.Registry != nil {
		e.Registry.SetLastRun(ctx, target.Name, moduleName, target.Ref, time.Now())
	}

	return &combined, nil
}

func (e *Engine) RunAll(ctx context.Context) ([]core.ModuleResult, error) {
	sorted, err := topoSort(e.Config.Modules)
	if err != nil {
		return nil, fmt.Errorf("resolve module dependencies: %w", err)
	}

	artifactsByModule := make(map[string][]core.Artifact)
	var results []core.ModuleResult

	for _, mod := range sorted {
		result, err := e.runModuleWithInputs(ctx, mod.Name, artifactsByModule)
		if err != nil {
			return results, err
		}
		artifactsByModule[mod.Name] = result.Artifacts
		results = append(results, *result)
	}
	return results, nil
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

	sorted, err := topoSort(pipelineModules)
	if err != nil {
		return nil, fmt.Errorf("resolve module dependencies: %w", err)
	}

	artifactsByModule := make(map[string][]core.Artifact)
	var results []core.ModuleResult

	for _, mod := range sorted {
		result, err := e.runModuleWithInputs(ctx, mod.Name, artifactsByModule)
		if err != nil {
			return results, err
		}
		artifactsByModule[mod.Name] = result.Artifacts
		results = append(results, *result)
	}
	return results, nil
}

func (e *Engine) buildSnapshot(target core.Target, chunks []core.Chunk, moduleName string, result *core.ModuleResult) core.Snapshot {
	chunkStates := make(map[string]core.ChunkState)
	for _, ch := range chunks {
		chunkStates[ch.Name] = core.ChunkState{
			ContentHash: ch.Hash,
			FileCount:   len(ch.Files),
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
	snapID := fmt.Sprintf("%x", sha256.Sum256([]byte(target.Name+":"+chunkerCfgHash+":"+treeHash)))

	return core.Snapshot{
		ID:            snapID[:32],
		Target:        target.Name,
		Ref:           target.Ref,
		TreeHash:      treeHash,
		ChunkerConfig: chunkerCfgHash[:32],
		Chunks:        chunkStates,
		Artifacts:     artifacts,
		CreatedAt:     time.Now(),
		Complete:      result.Status != core.StatusError,
		Provenance: map[string]core.Provenance{
			moduleName: {
				Command:   result.ModuleName,
				Timestamp: time.Now(),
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

	if result.Status == core.StatusError {
		combined.Status = core.StatusError
		combined.Error = result.Error
	} else if result.Status == core.StatusFailure && combined.Status != core.StatusError {
		combined.Status = core.StatusFailure
	}
}

func (e *Engine) fireHook(ctx context.Context, event core.Event) {
	if e.HookBus != nil {
		e.HookBus.Fire(ctx, event)
	}
}

func eventID(target, module string) string {
	raw := fmt.Sprintf("%s:%s:%d", target, module, time.Now().UnixNano())
	h := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", h)[:32]
}
