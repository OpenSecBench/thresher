package fs

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

type FileRegistry struct {
	path string
	mu   sync.Mutex
	data *registryData
}

type registryData struct {
	FileHashes map[string]map[string]string `json:"file_hashes"`
	LastRuns   map[string]string            `json:"last_runs"`
}

var _ core.Registry = (*FileRegistry)(nil)

func NewFileRegistry(rootPath string) *FileRegistry {
	return &FileRegistry{
		path: filepath.Join(rootPath, "registry.json"),
	}
}

func (r *FileRegistry) load() error {
	if r.data != nil {
		return nil
	}
	r.data = &registryData{
		FileHashes: make(map[string]map[string]string),
		LastRuns:   make(map[string]string),
	}
	f, err := os.Open(r.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("open registry: %w", err)
	}
	defer f.Close()
	if err := json.NewDecoder(f).Decode(r.data); err != nil {
		return fmt.Errorf("decode registry: %w", err)
	}
	if r.data.FileHashes == nil {
		r.data.FileHashes = make(map[string]map[string]string)
	}
	if r.data.LastRuns == nil {
		r.data.LastRuns = make(map[string]string)
	}
	return nil
}

func (r *FileRegistry) save() error {
	if err := os.MkdirAll(filepath.Dir(r.path), 0755); err != nil {
		return fmt.Errorf("create registry dir: %w", err)
	}
	data, err := json.MarshalIndent(r.data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal registry: %w", err)
	}
	return writeAtomic(r.path, data)
}

func (r *FileRegistry) GetFileHash(_ context.Context, target, path string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.load(); err != nil {
		return ""
	}
	if m, ok := r.data.FileHashes[target]; ok {
		return m[path]
	}
	return ""
}

func (r *FileRegistry) SetFileHash(_ context.Context, target, path, hash string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.load(); err != nil {
		return err
	}
	if _, ok := r.data.FileHashes[target]; !ok {
		r.data.FileHashes[target] = make(map[string]string)
	}
	r.data.FileHashes[target][path] = hash
	return r.save()
}

func (r *FileRegistry) GetLastRun(_ context.Context, target, module, ref string) (time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.load(); err != nil {
		return time.Time{}, err
	}
	key := target + ":" + module + ":" + ref
	ts, ok := r.data.LastRuns[key]
	if !ok {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse last run time: %w", err)
	}
	return t, nil
}

func (r *FileRegistry) SetLastRun(_ context.Context, target, module, ref string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.load(); err != nil {
		return err
	}
	key := target + ":" + module + ":" + ref
	r.data.LastRuns[key] = at.Format(time.RFC3339)
	return r.save()
}

func (r *FileRegistry) HasChanged(_ context.Context, target core.Target, patterns []string) (bool, []string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.load(); err != nil {
		return false, nil, err
	}

	oldHashes := r.data.FileHashes[target.Name]
	if oldHashes == nil {
		oldHashes = make(map[string]string)
	}

	newHashes := make(map[string]string)
	err := filepath.Walk(target.Path, func(abs string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() {
			base := info.Name()
			if base == ".git" || base == ".thresher" || base == "node_modules" || base == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(target.Path, abs)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)

		if len(patterns) > 0 {
			matched := false
			for _, p := range patterns {
				if matchGlob(p, rel) {
					matched = true
					break
				}
			}
			if !matched {
				return nil
			}
		}

		h, err := hashFile(abs)
		if err != nil {
			return fmt.Errorf("hash %s: %w", rel, err)
		}
		newHashes[rel] = h
		return nil
	})
	if err != nil {
		return false, nil, fmt.Errorf("walk target: %w", err)
	}

	var changed []string
	for path, newHash := range newHashes {
		if oldHash, ok := oldHashes[path]; !ok || oldHash != newHash {
			changed = append(changed, path)
		}
	}
	for path := range oldHashes {
		if _, ok := newHashes[path]; !ok {
			changed = append(changed, path)
		}
	}

	if _, ok := r.data.FileHashes[target.Name]; !ok {
		r.data.FileHashes[target.Name] = make(map[string]string)
	}
	r.data.FileHashes[target.Name] = newHashes
	if err := r.save(); err != nil {
		return false, nil, fmt.Errorf("save registry: %w", err)
	}

	return len(changed) > 0, changed, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// matchGlob matches a path against a pattern supporting ** (any number of directories).
func matchGlob(pattern, path string) bool {
	patParts := strings.Split(pattern, "/")
	pathParts := strings.Split(path, "/")
	return matchParts(patParts, pathParts)
}

func matchParts(pat, path []string) bool {
	for len(pat) > 0 && len(path) > 0 {
		if pat[0] == "**" {
			// ** can match zero or more path segments
			rest := pat[1:]
			for i := 0; i <= len(path); i++ {
				if matchParts(rest, path[i:]) {
					return true
				}
			}
			return false
		}

		matched, err := filepath.Match(pat[0], path[0])
		if err != nil || !matched {
			return false
		}
		pat = pat[1:]
		path = path[1:]
	}

	// Handle trailing **
	for len(pat) > 0 && pat[0] == "**" {
		pat = pat[1:]
	}

	return len(pat) == 0 && len(path) == 0
}
