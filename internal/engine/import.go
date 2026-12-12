package engine

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/opensecbench/scanner/internal/core"
	"github.com/opensecbench/scanner/internal/format"
)

func (e *Engine) Import(ctx context.Context, filePaths []string, source string, kind string) ([]core.Artifact, []core.Finding, error) {
	var allArtifacts []core.Artifact
	var allFindings []core.Finding

	target := e.Config.ResolveTarget()
	now := time.Now()

	for _, fp := range filePaths {
		absPath, err := filepath.Abs(fp)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve path %s: %w", fp, err)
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
			return nil, nil, fmt.Errorf("open %s: %w", fp, err)
		}

		art := core.Artifact{
			Kind:      fileKind,
			Source:    "import:" + fileSource,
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
			return nil, nil, fmt.Errorf("store artifact %s: %w", fp, err)
		}
		allArtifacts = append(allArtifacts, stored)

		var findings []core.Finding
		switch fileKind {
		case "sarif":
			sf, err := os.Open(absPath)
			if err != nil {
				return nil, nil, fmt.Errorf("reopen %s for parse: %w", fp, err)
			}
			findings, err = format.ParseSARIF(sf)
			sf.Close()
			if err != nil {
				return nil, nil, fmt.Errorf("parse SARIF %s: %w", fp, err)
			}
		case "json":
			jf, err := os.Open(absPath)
			if err != nil {
				return nil, nil, fmt.Errorf("reopen %s for parse: %w", fp, err)
			}
			findings, err = format.ParseJSONFindings(jf)
			jf.Close()
			if err != nil {
				findings = nil
			}
		}
		for i := range findings {
			findings[i].FirstSeen = now
			findings[i].LastSeen = now
			findings[i].Status = core.FindingOpen
			if findings[i].Source == "" {
				findings[i].Source = fileSource
			}
			if findings[i].ID == "" {
				findings[i].ID = importFindingID(findings[i], target.Name)
			}
			if err := e.Store.WriteFinding(ctx, findings[i]); err != nil {
				return nil, nil, fmt.Errorf("write finding from %s: %w", fp, err)
			}
		}
		allFindings = append(allFindings, findings...)

		e.Store.WriteEvent(ctx, core.Event{
			ID:        eventID(target.Name, "import"),
			Kind:      core.EventImport,
			Target:    target.Name,
			Ref:       target.Ref,
			Module:    fileSource,
			Timestamp: now,
			Data: map[string]any{
				"file":     fp,
				"kind":     fileKind,
				"artifact": stored.ID,
				"findings": len(allFindings),
			},
		})
	}

	return allArtifacts, allFindings, nil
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
