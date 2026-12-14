package engine

import (
	"context"
	"log/slog"

	"github.com/opensecbench/thresher/internal/core"
)

func (e *Engine) resolveInputs(ctx context.Context, spec *core.ModuleSpec, currentArtifacts map[string][]core.Artifact) []core.Artifact {
	if len(spec.Inputs) == 0 {
		return nil
	}

	target := e.Config.ResolveTarget()
	refs := core.ParseInputRefs(spec.Inputs)
	var result []core.Artifact

	for _, ref := range refs {
		switch ref.Qualifier {
		case core.QualifierNone:
			if arts, ok := currentArtifacts[ref.Module]; ok {
				result = append(result, arts...)
			}
		case core.QualifierPrevious:
			arts := e.resolveHistorical(ctx, target, ref.Module, "")
			result = append(result, arts...)
		case core.QualifierBase:
			baseRef := ""
			if e.RunContext != nil {
				baseRef = e.RunContext.BaseRef
			}
			if baseRef == "" {
				slog.Warn("@base qualifier used but no base ref configured", "module", spec.Name, "input", ref.Module)
				continue
			}
			arts := e.resolveBaseWithAncestry(ctx, target, ref.Module, baseRef)
			result = append(result, arts...)
		case core.QualifierBaseline:
			arts := e.resolveBaseline(ctx, target, ref.Module)
			result = append(result, arts...)
		case core.QualifierRef:
			arts := e.resolveHistorical(ctx, target, ref.Module, ref.Value)
			result = append(result, arts...)
		}
	}
	return result
}

const maxAncestryDepth = 5

func (e *Engine) resolveBaseWithAncestry(ctx context.Context, target core.Target, moduleName string, startRef string) []core.Artifact {
	if e.Store == nil {
		return nil
	}

	visited := make(map[string]bool)
	ref := startRef

	for depth := 0; depth < maxAncestryDepth && ref != ""; depth++ {
		if visited[ref] {
			break
		}
		visited[ref] = true

		arts := e.resolveHistorical(ctx, target, moduleName, ref)
		if len(arts) > 0 {
			return arts
		}

		ref = e.findBaseRefForRef(ctx, target.Name, ref)
	}

	slog.Debug("no successful snapshot found in base ancestry", "module", moduleName, "start_ref", startRef, "target", target.Name)
	return nil
}

func (e *Engine) findBaseRefForRef(ctx context.Context, targetName string, ref string) string {
	snaps, err := e.Store.ListSnapshots(ctx, core.SnapshotQuery{Target: targetName, Ref: ref, Limit: 1})
	if err != nil || len(snaps) == 0 {
		return ""
	}
	return snaps[0].BaseRef
}

func (e *Engine) resolveBaseline(ctx context.Context, target core.Target, moduleName string) []core.Artifact {
	if e.Store == nil {
		return nil
	}
	snapID, err := e.Store.GetBaseline(ctx, target.Name)
	if err != nil || snapID == "" {
		slog.Debug("no baseline set", "module", moduleName, "target", target.Name)
		return nil
	}
	snap, err := e.Store.GetSnapshot(ctx, snapID)
	if err != nil {
		slog.Warn("baseline snapshot not found", "id", snapID, "error", err)
		return nil
	}
	prov, ok := snap.Provenance[moduleName]
	if !ok || prov.Status != core.StatusSuccess {
		slog.Debug("baseline snapshot has no successful run for module", "module", moduleName, "snapshot", snapID)
		return nil
	}
	return e.artifactsFromSnapshot(ctx, snap, moduleName)
}

func (e *Engine) resolveHistorical(ctx context.Context, target core.Target, moduleName string, ref string) []core.Artifact {
	if e.Store == nil {
		return nil
	}

	q := core.SnapshotQuery{Target: target.Name, Limit: 20}
	if ref != "" {
		q.Ref = ref
	}

	snaps, err := e.Store.ListSnapshots(ctx, q)
	if err != nil {
		slog.Warn("failed to list snapshots for historical input", "error", err)
		return nil
	}

	for _, snap := range snaps {
		prov, ok := snap.Provenance[moduleName]
		if !ok {
			continue
		}
		if prov.Status != core.StatusSuccess {
			continue
		}
		return e.artifactsFromSnapshot(ctx, snap, moduleName)
	}

	slog.Debug("no successful historical snapshot found", "module", moduleName, "ref", ref, "target", target.Name)
	return nil
}

func (e *Engine) artifactsFromSnapshot(ctx context.Context, snap core.Snapshot, moduleName string) []core.Artifact {
	var result []core.Artifact
	for _, ids := range snap.Artifacts {
		for _, id := range ids {
			art, err := e.Store.GetArtifact(ctx, id)
			if err != nil {
				continue
			}
			if art.Source == core.FormatSource(core.SourceModule, moduleName) {
				art.Labels = mergeLabelsSafe(art.Labels, map[string]string{
					"thresher.input.snapshot": snap.ID,
					"thresher.input.ref":     snap.Ref,
				})
				result = append(result, art)
			}
		}
	}
	return result
}

func mergeLabelsSafe(base, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}
