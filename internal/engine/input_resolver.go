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
			arts := e.resolveHistorical(ctx, target, ref.Module, baseRef)
			result = append(result, arts...)
		}
	}
	return result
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
