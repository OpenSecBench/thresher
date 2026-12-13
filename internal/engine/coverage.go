package engine

import (
	"context"
	"sort"

	"github.com/opensecbench/thresher/internal/core"
)

type ChunkCoverage struct {
	Chunks    []core.Chunk
	AllFiles  []string
	Covered   []string
	Uncovered []string
	Overlaps  map[string][]string // file -> chunk names it appears in
}

func (e *Engine) CheckCoverage(ctx context.Context) (*ChunkCoverage, error) {
	target := e.Config.ResolveTarget()

	allFiles, err := collectFiles(target.Path)
	if err != nil {
		return nil, err
	}

	chunks, err := e.Chunker.Chunk(ctx, target)
	if err != nil {
		return nil, err
	}

	fileChunks := map[string][]string{}
	for _, ch := range chunks {
		for _, f := range ch.Files {
			fileChunks[f] = append(fileChunks[f], ch.Name)
		}
	}

	cov := &ChunkCoverage{
		Chunks:   chunks,
		AllFiles: allFiles,
		Overlaps: map[string][]string{},
	}

	for _, f := range allFiles {
		if names, ok := fileChunks[f]; ok {
			cov.Covered = append(cov.Covered, f)
			if len(names) > 1 {
				cov.Overlaps[f] = names
			}
		} else {
			cov.Uncovered = append(cov.Uncovered, f)
		}
	}

	sort.Strings(cov.Covered)
	sort.Strings(cov.Uncovered)

	return cov, nil
}
