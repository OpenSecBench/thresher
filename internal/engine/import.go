package engine

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/format"
)

type ImportResult struct {
	Artifacts       []core.Artifact
	Findings        []core.Finding
	NewFindings     int
	AbsentFindings  int
	Unchanged       bool
	SkippedArtifact bool
}

func (e *Engine) Import(ctx context.Context, filePaths []string, source string, kind string) (*ImportResult, error) {
	result := &ImportResult{}
	target := e.Config.ResolveTarget()
	now := time.Now()

	if e.HookBus != nil {
		for _, mod := range e.Config.Modules {
			if mod.Sensitivity == "high" {
				e.HookBus.SetSensitivity(mod.Name, true)
			}
		}
	}

	for _, fp := range filePaths {
		absPath, err := filepath.Abs(fp)
		if err != nil {
			return nil, fmt.Errorf("resolve path %s: %w", fp, err)
		}

		fileSource := source
		if fileSource == "" {
			fileSource = filepath.Base(fp)
		}

		fileKind := kind
		if fileKind == "" {
			fileKind = detectKind(fp)
		}

		f, err := os.Open(absPath)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", fp, err)
		}

		art := core.Artifact{
			Kind:      fileKind,
			Source:    core.FormatSource(core.SourceImport, fileSource),
			Target:   target.Name,
			Ref:      target.Ref,
			CreatedAt: now,
			Provenance: core.Provenance{
				Command:   "import",
				Timestamp: now,
			},
		}

		stored, err := e.Store.WriteArtifact(ctx, art, f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("store artifact %s: %w", fp, err)
		}

		existing, err := e.Store.GetArtifact(ctx, stored.Hash)
		if err == nil && existing.Hash == stored.Hash && existing.CreatedAt.Before(now) {
			result.SkippedArtifact = true
			result.Artifacts = append(result.Artifacts, existing)
		} else {
			result.Artifacts = append(result.Artifacts, stored)
		}

		var findings []core.Finding
		switch fileKind {
		case "sarif":
			sf, err := os.Open(absPath)
			if err != nil {
				return nil, fmt.Errorf("reopen %s for parse: %w", fp, err)
			}
			findings, err = format.ParseSARIF(sf)
			sf.Close()
			if err != nil {
				return nil, fmt.Errorf("parse SARIF %s: %w", fp, err)
			}
		case "json":
			jf, err := os.Open(absPath)
			if err != nil {
				return nil, fmt.Errorf("reopen %s for parse: %w", fp, err)
			}
			findings, err = format.ParseJSONFindings(jf)
			jf.Close()
			if err != nil {
				findings = nil
			}
		}

		importSource := core.FormatSource(core.SourceImport, fileSource)

		if e.HookBus != nil && fileSource != "" {
			for _, f := range findings {
				if f.Source != "" && f.Source != fileSource && f.Source != importSource {
					for _, mod := range e.Config.Modules {
						if mod.Sensitivity == "high" && mod.Name == f.Source {
							e.HookBus.SetSensitivity(fileSource, true)
							break
						}
					}
					break
				}
			}
		}

		existingFindings := make(map[string]core.Finding)
		if stored, err := e.Store.ListFindings(ctx, core.FindingQuery{Source: fileSource}); err == nil {
			for _, sf := range stored {
				existingFindings[sf.ID] = sf
			}
		}

		currentFindingIDs := make(map[string]bool)
		for i := range findings {
			findings[i].LastSeen = now
			findings[i].Status = core.FindingOpen
			if source != "" || findings[i].Source == "" {
				findings[i].Source = importSource
			}
			if findings[i].ID == "" {
				findings[i].ID = importFindingID(findings[i], target.Name)
			}
			currentFindingIDs[findings[i].ID] = true

			if existing, ok := existingFindings[findings[i].ID]; ok {
				findings[i].FirstSeen = existing.FirstSeen
			} else {
				findings[i].FirstSeen = now
				result.NewFindings++
				e.fireHook(ctx, core.Event{
					ID:        eventID(target.Name, "finding.new"),
					Kind:      core.EventFindingNew,
					Target:    target.Name,
					Ref:       target.Ref,
					Module:    fileSource,
					Timestamp: now,
					Data: map[string]any{
						"finding_id": findings[i].ID,
						"severity":   string(findings[i].Severity),
						"title":      findings[i].Title,
					},
				}, findings[i].Labels)
			}

			if err := e.Store.WriteFinding(ctx, findings[i]); err != nil {
				return nil, fmt.Errorf("write finding from %s: %w", fp, err)
			}
		}
		result.Findings = append(result.Findings, findings...)

		for _, ef := range existingFindings {
			if ef.Status != core.FindingOpen {
				continue
			}
			if !currentFindingIDs[ef.ID] {
				ef.Status = core.FindingAbsent
				ef.LastSeen = now
				if err := e.Store.WriteFinding(ctx, ef); err != nil {
					return nil, fmt.Errorf("mark finding absent: %w", err)
				}
				result.AbsentFindings++
				e.fireHook(ctx, core.Event{
					ID:        eventID(target.Name, "finding.absent"),
					Kind:      core.EventFindingAbsent,
					Target:    target.Name,
					Ref:       target.Ref,
					Module:    fileSource,
					Timestamp: now,
					Data: map[string]any{
						"finding_id": ef.ID,
						"severity":   string(ef.Severity),
						"title":      ef.Title,
						"rule_id":    ef.RuleID,
					},
				}, ef.Labels)
			}
		}
	}

	result.Unchanged = result.NewFindings == 0 && result.AbsentFindings == 0

	if !result.Unchanged {
		e.Store.WriteEvent(ctx, core.Event{
			ID:        eventID(target.Name, "import"),
			Kind:      core.EventImport,
			Target:    target.Name,
			Ref:       target.Ref,
			Timestamp: now,
			Data: map[string]any{
				"artifacts":      len(result.Artifacts),
				"findings":       len(result.Findings),
				"new_findings":   result.NewFindings,
				"absent_findings": result.AbsentFindings,
			},
		})
	}

	return result, nil
}

func detectKind(path string) string {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".sarif") || strings.HasSuffix(lower, ".sarif.json") {
		return "sarif"
	}
	if strings.HasSuffix(lower, ".json") {
		return "json"
	}
	if strings.HasSuffix(lower, ".csv") {
		return "csv"
	}
	return "text"
}

func importFindingID(f core.Finding, targetName string) string {
	file := ""
	startLine := 0
	if f.Location != nil {
		file = f.Location.File
		startLine = f.Location.StartLine
	}
	raw := fmt.Sprintf("import:%s:%s:%d:%s", f.RuleID, file, startLine, targetName)
	h := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", h[:16])
}
