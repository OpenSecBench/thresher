package fs

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/opensecbench/thresher/internal/core"
)

const maxReadBytes = 32 * 1024

type FSKB struct {
	root        string
	name        string
	description string
}

func New(name, root, description string) *FSKB {
	return &FSKB{name: name, root: root, description: description}
}

func (k *FSKB) Name() string { return k.name }

func (k *FSKB) Info(_ context.Context) (core.KBInfo, error) {
	count := 0
	filepath.WalkDir(k.root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() && isContentFile(d.Name()) {
			count++
		}
		return nil
	})
	return core.KBInfo{
		Name:        k.name,
		Description: k.description,
		EntryCount:  count,
		Backend:     "fs",
	}, nil
}

func (k *FSKB) List(_ context.Context, q core.KBQuery) ([]core.KBEntryMeta, error) {
	var results []core.KBEntryMeta

	searchRoot := k.root
	if q.Prefix != "" {
		searchRoot = filepath.Join(k.root, filepath.Clean(q.Prefix))
		if !strings.HasPrefix(searchRoot, k.root) {
			return nil, fmt.Errorf("prefix escapes KB root")
		}
	}

	err := filepath.WalkDir(searchRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !isContentFile(d.Name()) {
			return nil
		}
		if q.Limit > 0 && len(results) >= q.Limit {
			return filepath.SkipAll
		}

		rel, _ := filepath.Rel(k.root, path)
		info, _ := d.Info()
		meta := core.KBEntryMeta{
			ID:    rel,
			Title: entryTitle(rel),
			Size:  info.Size(),
		}
		if !info.ModTime().IsZero() {
			meta.ModifiedAt = info.ModTime()
		}
		results = append(results, meta)
		return nil
	})
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return results, nil
}

func (k *FSKB) Read(_ context.Context, id string) (core.KBEntry, error) {
	absPath, err := k.securePath(id)
	if err != nil {
		return core.KBEntry{}, err
	}

	info, err := os.Stat(absPath)
	if err != nil {
		return core.KBEntry{}, fmt.Errorf("entry not found: %s", id)
	}

	data, err := os.ReadFile(absPath)
	if err != nil {
		return core.KBEntry{}, err
	}

	content := string(data)
	if len(data) > maxReadBytes {
		content = string(data[:maxReadBytes]) + "\n... (truncated)"
	}

	return core.KBEntry{
		KBEntryMeta: core.KBEntryMeta{
			ID:         id,
			Title:      entryTitle(id),
			Size:       info.Size(),
			ModifiedAt: info.ModTime(),
		},
		Content: content,
	}, nil
}

func (k *FSKB) Search(_ context.Context, query string, opts core.KBSearchOpts) ([]core.KBEntry, error) {
	maxResults := opts.MaxResults
	if maxResults <= 0 {
		maxResults = 10
	}

	var results []core.KBEntry
	queryLower := strings.ToLower(query)

	err := filepath.WalkDir(k.root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !isContentFile(d.Name()) {
			return nil
		}
		if opts.FileGlob != "" {
			if matched, _ := filepath.Match(opts.FileGlob, d.Name()); !matched {
				return nil
			}
		}
		if len(results) >= maxResults {
			return filepath.SkipAll
		}

		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 64*1024)
		found := false
		var matchLines []string
		lineNum := 0
		for scanner.Scan() {
			lineNum++
			line := scanner.Text()
			if strings.Contains(strings.ToLower(line), queryLower) {
				found = true
				matchLines = append(matchLines, fmt.Sprintf("L%d: %s", lineNum, line))
				if len(matchLines) >= 5 {
					break
				}
			}
		}

		if found {
			rel, _ := filepath.Rel(k.root, path)
			info, _ := d.Info()
			results = append(results, core.KBEntry{
				KBEntryMeta: core.KBEntryMeta{
					ID:         rel,
					Title:      entryTitle(rel),
					Size:       info.Size(),
					ModifiedAt: info.ModTime(),
				},
				Content: strings.Join(matchLines, "\n"),
			})
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return results, nil
}

func (k *FSKB) securePath(id string) (string, error) {
	if filepath.IsAbs(id) {
		return "", fmt.Errorf("absolute paths not allowed")
	}
	cleaned := filepath.Clean(id)
	if strings.HasPrefix(cleaned, "..") {
		return "", fmt.Errorf("path traversal not allowed")
	}
	absPath := filepath.Join(k.root, cleaned)

	realRoot, err := filepath.EvalSymlinks(k.root)
	if err != nil {
		realRoot = k.root
	}
	realPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		realPath = absPath
	}
	if !strings.HasPrefix(realPath, realRoot+string(filepath.Separator)) && realPath != realRoot {
		return "", fmt.Errorf("path escapes KB directory")
	}
	return realPath, nil
}

func entryTitle(relPath string) string {
	base := filepath.Base(relPath)
	ext := filepath.Ext(base)
	name := strings.TrimSuffix(base, ext)
	name = strings.ReplaceAll(name, "-", " ")
	name = strings.ReplaceAll(name, "_", " ")
	return name
}

func isContentFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".md", ".txt", ".yaml", ".yml", ".json", ".csv", ".xml", ".html", ".rst":
		return true
	}
	return false
}
