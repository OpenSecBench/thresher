package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/protocol"
)

type Runner struct {
	Store core.Store
}

func NewRunner(store core.Store) *Runner {
	return &Runner{Store: store}
}

type RunOpts struct {
	InputArtifacts []core.Artifact
	ChangedFiles   []string
	AllChanged     bool
	ArtifactsDir   string
	EffectiveLabels map[string]string
	LabelPolicy     *config.LabelPolicy
	RunContext     *core.RunContext
}

func (r *Runner) Run(ctx context.Context, spec core.ModuleSpec, target core.Target, chunk *core.Chunk, opts *RunOpts) (*core.ModuleResult, error) {
	cacheInfo := &protocol.CacheInfo{AllChanged: true}
	var inputArtifacts []core.Artifact
	artifactsDir := ""

	if opts != nil {
		inputArtifacts = opts.InputArtifacts
		artifactsDir = opts.ArtifactsDir
		cacheInfo = &protocol.CacheInfo{
			ChangedFiles: opts.ChangedFiles,
			AllChanged:   opts.AllChanged,
		}
	}

	var effectiveLabels map[string]string
	var labelPolicy *config.LabelPolicy
	var runContext *core.RunContext
	if opts != nil {
		effectiveLabels = opts.EffectiveLabels
		labelPolicy = opts.LabelPolicy
		runContext = opts.RunContext
	}

	input := protocol.ExecInput{
		Version:        "1",
		Context:        protocol.ContextModule,
		Target:         target,
		Chunk:          chunk,
		Config:         spec.Config,
		Labels:         effectiveLabels,
		RunContext:     runContext,
		ArtifactsDir:   artifactsDir,
		InputArtifacts: inputArtifacts,
		Cache:          cacheInfo,
	}

	inputJSON, err := json.Marshal(input)
	if err != nil {
		return nil, fmt.Errorf("marshal module input: %w", err)
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	argv := append([]string{}, spec.Args...)
	cmd := exec.CommandContext(timeoutCtx, spec.Command, argv...)
	cmd.Stdin = bytes.NewReader(inputJSON)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	for k, v := range spec.Env {
		cmd.Env = append(cmd.Environ(), k+"="+v)
	}

	start := time.Now()
	runErr := cmd.Run()
	duration := time.Since(start)

	result := &core.ModuleResult{
		ModuleName: spec.Name,
		Duration:   duration,
		Log:        stderr.String(),
	}

	exitCode := 0
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			result.Status = core.StatusError
			result.Error = runErr.Error()
			return result, nil
		}
	}

	switch exitCode {
	case 0:
		result.Status = core.StatusSuccess
	case 1:
		result.Status = core.StatusFailure
	default:
		result.Status = core.StatusError
		result.Error = fmt.Sprintf("module exited with code %d", exitCode)
		return result, nil
	}

	scope := spec.Scope
	if scope == "" {
		scope = "target"
	}
	engineTags := map[string]string{
		"thresher.source": core.FormatSource(core.SourceModule, spec.Name),
		"thresher.scope":  scope,
	}
	if chunk != nil {
		engineTags["thresher.chunk"] = chunk.Name
	}
	baseTags := config.MergeLabels(effectiveLabels, engineTags)

	now := time.Now()
	parseErr := protocol.ParseNDJSON(&stdout, protocol.FilteredHandler(protocol.ContextModule, func(msg protocol.OutputMessage) error {
		switch msg.Type {
		case protocol.MsgFinding:
			if msg.Finding != nil {
				f := *msg.Finding
				f.Source = core.FormatSource(core.SourceModule, spec.Name)
				if f.Status == "" {
					f.Status = core.FindingOpen
				}
				f.FirstSeen = now
				f.LastSeen = now
				f.ID = findingID(f, target.Name)
				if f.Metadata == nil {
					f.Metadata = map[string]any{}
				}
				f.Metadata["target"] = target.Name
				if chunk != nil {
					f.Metadata["chunk"] = chunk.Name
				}
				if labelPolicy != nil {
					f.Labels = labelPolicy.Merge(baseTags, f.Labels)
				} else {
					f.Labels = config.MergeLabels(baseTags, f.Labels)
				}
				result.Findings = append(result.Findings, f)
			}
		case protocol.MsgArtifact:
			if msg.Artifact != nil {
				if labelPolicy != nil {
					msg.Artifact.Labels = labelPolicy.Merge(baseTags, msg.Artifact.Labels)
				} else {
					msg.Artifact.Labels = config.MergeLabels(baseTags, msg.Artifact.Labels)
				}
				art, err := r.storeArtifact(ctx, spec, target, chunk, msg.Artifact, now)
				if err != nil {
					return fmt.Errorf("store artifact: %w", err)
				}
				result.Artifacts = append(result.Artifacts, art)
			}
		case protocol.MsgUsage:
			if msg.Usage != nil {
				result.Usage.InputTokens += msg.Usage.InputTokens
				result.Usage.OutputTokens += msg.Usage.OutputTokens
				result.Usage.TotalTokens += msg.Usage.TotalTokens
				result.Usage.Cost += msg.Usage.Cost
				if msg.Usage.Model != "" {
					result.Usage.Model = msg.Usage.Model
				}
			}
		}
		return nil
	}))
	if parseErr != nil {
		result.Status = core.StatusError
		result.Error = fmt.Sprintf("parse output: %v", parseErr)
	}

	return result, nil
}

func (r *Runner) storeArtifact(ctx context.Context, spec core.ModuleSpec, target core.Target, chunk *core.Chunk, out *protocol.ArtifactOutput, now time.Time) (core.Artifact, error) {
	meta := core.Artifact{
		Kind:      out.Kind,
		Source:    core.FormatSource(core.SourceModule, spec.Name),
		Target:    target.Name,
		Ref:       target.Ref,
		CreatedAt: now,
		Labels:    out.Labels,
		Provenance: core.Provenance{
			Command:   spec.Command,
			Args:      spec.Args,
			Timestamp: now,
		},
		Sensitivity: spec.Sensitivity,
	}
	if chunk != nil {
		meta.Chunk = chunk.Name
	}

	var content io.Reader
	if out.Inline {
		content = strings.NewReader(out.Content)
	} else {
		absPath, err := filepath.Abs(out.Path)
		if err != nil {
			return core.Artifact{}, fmt.Errorf("resolve artifact path %s: %w", out.Path, err)
		}
		realPath, err := filepath.EvalSymlinks(absPath)
		if err != nil {
			return core.Artifact{}, fmt.Errorf("resolve symlinks for artifact %s: %w", out.Path, err)
		}
		targetAbs, _ := filepath.Abs(target.Path)
		targetReal, err := filepath.EvalSymlinks(targetAbs)
		if err != nil {
			targetReal = targetAbs
		}
		if !strings.HasPrefix(realPath, targetReal+string(filepath.Separator)) && realPath != targetReal {
			return core.Artifact{}, fmt.Errorf("artifact path %s escapes target directory %s", out.Path, target.Path)
		}
		f, err := os.Open(realPath)
		if err != nil {
			return core.Artifact{}, fmt.Errorf("open artifact file %s: %w", out.Path, err)
		}
		defer f.Close()
		content = f
	}

	if r.Store == nil {
		return meta, nil
	}

	return r.Store.WriteArtifact(ctx, meta, content)
}

func findingID(f core.Finding, targetName string) string {
	file := ""
	startLine := 0
	if f.Location != nil {
		file = f.Location.File
		startLine = f.Location.StartLine
	}
	raw := fmt.Sprintf("%s:%s:%d:%s", f.RuleID, file, startLine, targetName)
	h := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", h[:16])
}
