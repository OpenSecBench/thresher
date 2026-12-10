package engine

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sort"
	"time"

	"github.com/opensecbench/scanner/internal/config"
	"github.com/opensecbench/scanner/internal/core"
)

type Engine struct {
	Config  *config.Config
	Store   core.Store
	Runner  *Runner
	Chunker *Chunker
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
	spec := e.Config.FindModule(moduleName)
	if spec == nil {
		return nil, fmt.Errorf("unknown module: %s", moduleName)
	}

	target := e.Config.ResolveTarget()

	chunks, err := e.Chunker.Chunk(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("chunker: %w", err)
	}

	var combined core.ModuleResult
	combined.ModuleName = moduleName
	combined.Status = core.StatusSuccess

	if spec.Scope == "chunk" {
		for _, ch := range chunks {
			ch := ch
			result, err := e.Runner.Run(ctx, *spec, target, &ch)
			if err != nil {
				return nil, fmt.Errorf("run module %s on chunk %s: %w", moduleName, ch.Name, err)
			}
			mergeResult(&combined, result)
		}
	} else {
		result, err := e.Runner.Run(ctx, *spec, target, nil)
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
		}
		e.Store.WriteEvent(ctx, core.Event{
			ID:        fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d", target.Name, moduleName, time.Now().UnixNano()))))[:32],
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
		})
	}

	return &combined, nil
}

func (e *Engine) RunAll(ctx context.Context) ([]core.ModuleResult, error) {
	var results []core.ModuleResult
	for _, mod := range e.Config.Modules {
		result, err := e.RunModule(ctx, mod.Name)
		if err != nil {
			return results, err
		}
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
