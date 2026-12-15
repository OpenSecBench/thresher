package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/llm"
	"github.com/opensecbench/thresher/internal/protocol"
)

var defaultIgnores = map[string]bool{
	".git":         true,
	".thresher":    true,
	"node_modules": true,
	"vendor":       true,
	"__pycache__":  true,
	".venv":        true,
}

type Chunker struct {
	Spec        core.ChunkerSpec
	LLMRegistry *llm.Registry
	StorePath   string
	LastUsage   core.Usage
}

func NewChunker(spec core.ChunkerSpec) *Chunker {
	return &Chunker{Spec: spec}
}

func (c *Chunker) Chunk(ctx context.Context, target core.Target) ([]core.Chunk, error) {
	if c.Spec.Command != "" {
		return c.chunkExec(ctx, target)
	}

	switch c.Spec.Strategy {
	case "whole", "":
		return c.chunkWhole(target)
	case "by-directory":
		return c.chunkByDirectory(target)
	case "llm":
		return c.chunkLLM(ctx, target)
	default:
		return nil, fmt.Errorf("unknown chunking strategy: %s", c.Spec.Strategy)
	}
}

func (c *Chunker) chunkWhole(target core.Target) ([]core.Chunk, error) {
	files, err := collectFiles(target.Path)
	if err != nil {
		return nil, err
	}

	hash, byteSize, err := hashFilesAbs(target.Path, files)
	if err != nil {
		return nil, err
	}

	return []core.Chunk{{
		Name:     target.Name,
		Files:    files,
		Hash:     hash,
		ByteSize: byteSize,
	}}, nil
}

func (c *Chunker) chunkByDirectory(target core.Target) ([]core.Chunk, error) {
	entries, err := os.ReadDir(target.Path)
	if err != nil {
		return nil, fmt.Errorf("read target dir: %w", err)
	}

	var rootFiles []string
	var chunks []core.Chunk

	for _, entry := range entries {
		if shouldIgnore(entry.Name()) {
			continue
		}
		if !entry.IsDir() {
			rootFiles = append(rootFiles, entry.Name())
			continue
		}

		subdir := filepath.Join(target.Path, entry.Name())
		files, err := collectFiles(subdir)
		if err != nil {
			return nil, err
		}
		for i, f := range files {
			files[i] = filepath.Join(entry.Name(), f)
		}

		hash, byteSize, err := hashFilesAbs(target.Path, files)
		if err != nil {
			return nil, err
		}

		chunks = append(chunks, core.Chunk{
			Name:     entry.Name(),
			Files:    files,
			Hash:     hash,
			ByteSize: byteSize,
		})
	}

	if len(rootFiles) > 0 {
		hash, byteSize, err := hashFilesAbs(target.Path, rootFiles)
		if err != nil {
			return nil, err
		}
		chunks = append([]core.Chunk{{
			Name:     ".",
			Files:    rootFiles,
			Hash:     hash,
			ByteSize: byteSize,
		}}, chunks...)
	}

	return chunks, nil
}

func (c *Chunker) chunkExec(ctx context.Context, target core.Target) ([]core.Chunk, error) {
	input := protocol.ExecInput{
		Version: "1",
		Context: protocol.ContextChunker,
		Target:  target,
		Config:  c.Spec.Config,
	}

	inputJSON, err := json.Marshal(input)
	if err != nil {
		return nil, fmt.Errorf("marshal chunker input: %w", err)
	}

	cmd := exec.CommandContext(ctx, c.Spec.Command)
	cmd.Stdin = bytes.NewReader(inputJSON)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("chunker command failed: %w\nstderr: %s", err, stderr.String())
	}

	rootAbs, err := filepath.Abs(target.Path)
	if err != nil {
		return nil, fmt.Errorf("resolve target path: %w", err)
	}

	var chunks []core.Chunk
	var usage core.Usage
	parseErr := protocol.ParseNDJSON(&stdout, protocol.FilteredHandler(protocol.ContextChunker, func(msg protocol.OutputMessage) error {
		switch msg.Type {
		case protocol.MsgChunk:
			if msg.Chunk != nil {
				ch := *msg.Chunk
				for _, rel := range ch.Files {
					absClean, err := filepath.Abs(filepath.Join(target.Path, rel))
					if err != nil {
						return fmt.Errorf("resolve chunk file path %s: %w", rel, err)
					}
					if !strings.HasPrefix(absClean, rootAbs+string(filepath.Separator)) && absClean != rootAbs {
						return fmt.Errorf("chunk file path %q escapes target directory %s", rel, target.Path)
					}
				}
				if ch.Hash == "" || ch.ByteSize == 0 {
					hash, byteSize, err := hashFilesAbs(target.Path, ch.Files)
					if err != nil {
						return err
					}
					if ch.Hash == "" {
						ch.Hash = hash
					}
					ch.ByteSize = byteSize
				}
				chunks = append(chunks, ch)
			}
		case protocol.MsgUsage:
			if msg.Usage != nil {
				usage.InputTokens += msg.Usage.InputTokens
				usage.OutputTokens += msg.Usage.OutputTokens
				usage.TotalTokens += msg.Usage.TotalTokens
				usage.Cost += msg.Usage.Cost
				if msg.Usage.Model != "" {
					usage.Model = msg.Usage.Model
				}
			}
		}
		return nil
	}))
	if parseErr != nil {
		return nil, fmt.Errorf("parse chunker output: %w", parseErr)
	}

	c.LastUsage = usage
	return chunks, nil
}

func collectFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() && shouldIgnore(d.Name()) && path != root {
			return filepath.SkipDir
		}
		if !d.IsDir() {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			files = append(files, rel)
		}
		return nil
	})
	return files, err
}

func shouldIgnore(name string) bool {
	return defaultIgnores[name]
}

func hashFilesAbs(root string, relPaths []string) (string, int64, error) {
	if len(relPaths) == 0 {
		h := sha256.Sum256([]byte("empty:" + root))
		return fmt.Sprintf("%x", h), 0, nil
	}

	sorted := make([]string, len(relPaths))
	copy(sorted, relPaths)
	sort.Strings(sorted)

	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", 0, fmt.Errorf("resolve root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		realRoot = rootAbs
	}

	var totalBytes int64
	h := sha256.New()
	for _, rel := range sorted {
		abs := filepath.Join(rootAbs, rel)
		realPath, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return "", 0, fmt.Errorf("resolve path %s: %w", rel, err)
		}
		if !strings.HasPrefix(realPath, realRoot+string(filepath.Separator)) && realPath != realRoot {
			return "", 0, fmt.Errorf("path %q escapes root directory via symlink", rel)
		}
		data, err := os.ReadFile(realPath)
		if err != nil {
			return "", 0, fmt.Errorf("hash file %s: %w", rel, err)
		}
		totalBytes += int64(len(data))
		fh := sha256.Sum256(data)
		fmt.Fprintf(h, "%s:%x\n", rel, fh)
	}
	return fmt.Sprintf("%x", h.Sum(nil)), totalBytes, nil
}
