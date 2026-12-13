package engine

import (
	"context"

	"github.com/opensecbench/thresher/internal/core"
)

type FindingDiff struct {
	New       []core.Finding `json:"new"`
	Fixed     []core.Finding `json:"fixed"`
	Unchanged []core.Finding `json:"unchanged"`
}

func (e *Engine) DiffSnapshots(ctx context.Context, beforeID, afterID string) (*FindingDiff, error) {
	before, err := e.Store.GetSnapshot(ctx, beforeID)
	if err != nil {
		return nil, err
	}
	after, err := e.Store.GetSnapshot(ctx, afterID)
	if err != nil {
		return nil, err
	}

	beforeFindings := e.findingsForSnapshot(ctx, before)
	afterFindings := e.findingsForSnapshot(ctx, after)

	beforeIDs := make(map[string]core.Finding, len(beforeFindings))
	for _, f := range beforeFindings {
		beforeIDs[f.ID] = f
	}
	afterIDs := make(map[string]core.Finding, len(afterFindings))
	for _, f := range afterFindings {
		afterIDs[f.ID] = f
	}

	diff := &FindingDiff{}
	for _, f := range afterFindings {
		if _, existed := beforeIDs[f.ID]; existed {
			diff.Unchanged = append(diff.Unchanged, f)
		} else {
			diff.New = append(diff.New, f)
		}
	}
	for _, f := range beforeFindings {
		if _, stillExists := afterIDs[f.ID]; !stillExists {
			diff.Fixed = append(diff.Fixed, f)
		}
	}

	return diff, nil
}

func (e *Engine) DiffLatest(ctx context.Context) (*FindingDiff, string, string, error) {
	target := e.Config.ResolveTarget()
	snaps, err := e.Store.ListSnapshots(ctx, core.SnapshotQuery{Target: target.Name, Limit: 2})
	if err != nil {
		return nil, "", "", err
	}
	if len(snaps) < 2 {
		return nil, "", "", nil
	}
	diff, err := e.DiffSnapshots(ctx, snaps[1].ID, snaps[0].ID)
	return diff, snaps[1].ID, snaps[0].ID, err
}

func (e *Engine) findingsForSnapshot(ctx context.Context, snap core.Snapshot) []core.Finding {
	var all []core.Finding
	for key := range snap.Provenance {
		findings, _ := e.Store.ListFindings(ctx, core.FindingQuery{Source: key})
		for _, f := range findings {
			alive := !f.FirstSeen.After(snap.CreatedAt) &&
				(f.Status == core.FindingOpen || !f.LastSeen.Before(snap.CreatedAt))
			if alive {
				all = append(all, f)
			}
		}
	}
	return all
}
