package fs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

type FSStore struct {
	root string
}

var _ core.Store = (*FSStore)(nil)

func New(rootPath string) *FSStore {
	return &FSStore{root: rootPath}
}

func (s *FSStore) Init(target string) error {
	dirs := []string{
		s.artifactsDir(target),
		s.findingsDir(target),
		s.eventsDir(target),
		s.snapshotsDir(target),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0755); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
	}
	return nil
}

// --- paths ---

func sanitizeDirName(name string) string {
	name = filepath.Base(name)
	name = strings.ReplaceAll(name, "..", "_")
	if name == "." || name == "/" || name == "" {
		name = "_default"
	}
	return name
}

func (s *FSStore) artifactsDir(target string) string {
	return filepath.Join(s.root, "artifacts", sanitizeDirName(target))
}

func (s *FSStore) findingsDir(target string) string {
	return filepath.Join(s.root, "findings", sanitizeDirName(target))
}

func (s *FSStore) eventsDir(target string) string {
	return filepath.Join(s.root, "events", sanitizeDirName(target))
}

func (s *FSStore) snapshotsDir(target string) string {
	return filepath.Join(s.root, "snapshots", sanitizeDirName(target))
}

// --- Artifacts ---

func (s *FSStore) WriteArtifact(_ context.Context, meta core.Artifact, content io.Reader) (core.Artifact, error) {
	if strings.ContainsAny(meta.ID, "/\\") || strings.Contains(meta.ID, "..") {
		return meta, fmt.Errorf("invalid artifact ID %q: contains path separator or traversal", meta.ID)
	}

	dir := s.artifactsDir(meta.Target)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return meta, fmt.Errorf("create artifacts dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return meta, fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { os.Remove(tmpPath) }()

	h := sha256.New()
	w := io.MultiWriter(tmp, h)
	n, err := io.Copy(w, content)
	tmp.Close()
	if err != nil {
		return meta, fmt.Errorf("write artifact content: %w", err)
	}

	hash := hex.EncodeToString(h.Sum(nil))

	if meta.ID == "" {
		meta.ID = hash
	}
	meta.Hash = hash
	meta.Size = n
	absPath, _ := filepath.Abs(filepath.Join(dir, meta.ID+".data"))
	meta.Path = absPath

	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = time.Now().UTC()
	}

	if err := os.Rename(tmpPath, meta.Path); err != nil {
		return meta, fmt.Errorf("rename artifact data: %w", err)
	}

	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return meta, fmt.Errorf("marshal artifact meta: %w", err)
	}
	metaPath := filepath.Join(dir, meta.ID+".meta.json")
	if err := writeAtomic(metaPath, metaBytes); err != nil {
		return meta, fmt.Errorf("write artifact meta: %w", err)
	}

	return meta, nil
}

func (s *FSStore) ReadArtifact(_ context.Context, id string) (io.ReadCloser, error) {
	a, err := s.findArtifactMeta(id)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(a.Path)
	if err != nil {
		return nil, fmt.Errorf("open artifact data: %w", err)
	}
	return f, nil
}

func (s *FSStore) GetArtifact(_ context.Context, id string) (core.Artifact, error) {
	return s.findArtifactMeta(id)
}

func (s *FSStore) ListArtifacts(_ context.Context, q core.ArtifactQuery) ([]core.Artifact, error) {
	baseDir := filepath.Join(s.root, "artifacts")
	targets, err := listSubdirs(baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	if q.Target != "" {
		targets = []string{q.Target}
	}

	var results []core.Artifact
	for _, t := range targets {
		dir := filepath.Join(baseDir, t)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".meta.json") {
				continue
			}
			a, err := readJSON[core.Artifact](filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			if !core.MatchSource(a.Source, q.Source) {
				continue
			}
			if q.Kind != "" && a.Kind != q.Kind {
				continue
			}
			if !matchLabels(a.Labels, q.Labels) {
				continue
			}
			results = append(results, a)
			if q.Limit > 0 && len(results) >= q.Limit {
				return results, nil
			}
		}
	}
	return results, nil
}

// findArtifactMeta searches all target subdirs for an artifact by ID.
func (s *FSStore) findArtifactMeta(id string) (core.Artifact, error) {
	baseDir := filepath.Join(s.root, "artifacts")
	targets, err := listSubdirs(baseDir)
	if err != nil {
		return core.Artifact{}, fmt.Errorf("artifact %s not found: %w", id, err)
	}
	for _, t := range targets {
		p := filepath.Join(baseDir, t, id+".meta.json")
		a, err := readJSON[core.Artifact](p)
		if err == nil {
			return a, nil
		}
	}
	return core.Artifact{}, fmt.Errorf("artifact %s not found", id)
}

// --- Findings ---

func (s *FSStore) WriteFinding(_ context.Context, f core.Finding) error {
	if strings.ContainsAny(f.ID, "/\\") || strings.Contains(f.ID, "..") {
		return fmt.Errorf("finding ID %q contains path separator or traversal sequence", f.ID)
	}
	target := f.Source
	if target == "" {
		target = "_global"
	}
	dir := s.findingsDir(target)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create findings dir: %w", err)
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal finding: %w", err)
	}
	return writeAtomic(filepath.Join(dir, f.ID+".json"), data)
}

func (s *FSStore) ListFindings(_ context.Context, q core.FindingQuery) ([]core.Finding, error) {
	baseDir := filepath.Join(s.root, "findings")
	targets, err := listSubdirs(baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var results []core.Finding
	for _, t := range targets {
		dir := filepath.Join(baseDir, t)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			f, err := readJSON[core.Finding](filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			if !core.MatchSource(f.Source, q.Source) {
				continue
			}
			if q.Target != "" {
				if target, ok := f.Metadata["target"].(string); !ok || target != q.Target {
					continue
				}
			}
			if q.Chunk != "" {
				if chunk, ok := f.Metadata["chunk"].(string); !ok || chunk != q.Chunk {
					continue
				}
			}
			if q.Severity != "" && f.Severity != q.Severity {
				continue
			}
			if q.Status != "" && f.Status != q.Status {
				continue
			}
			if q.ParentID != "" && f.ParentID != q.ParentID {
				continue
			}
			if q.TopLevel && f.ParentID != "" {
				continue
			}
			if q.RelatedTo != "" {
				found := false
				for _, rel := range f.Relations {
					if rel.FindingID == q.RelatedTo {
						found = true
						break
					}
				}
				if !found {
					continue
				}
			}
			if q.RelationKind != "" {
				found := false
				for _, rel := range f.Relations {
					if rel.Kind == q.RelationKind {
						found = true
						break
					}
				}
				if !found {
					continue
				}
			}
			if !matchLabels(f.Labels, q.Labels) {
				continue
			}
			if !matchTags(f.Tags, q.Tags) {
				continue
			}
			results = append(results, f)
			if q.Limit > 0 && len(results) >= q.Limit {
				return results, nil
			}
		}
	}
	return results, nil
}

// --- Events ---

func (s *FSStore) WriteEvent(_ context.Context, e core.Event) error {
	dir := s.eventsDir(e.Target)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create events dir: %w", err)
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}
	filename := fmt.Sprintf("%s-%s.json", e.Timestamp.Format("20060102T150405Z"), e.ID)
	return writeAtomic(filepath.Join(dir, filename), data)
}

func (s *FSStore) ListEvents(_ context.Context, q core.EventQuery) ([]core.Event, error) {
	baseDir := filepath.Join(s.root, "events")
	targets, err := listSubdirs(baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	if q.Target != "" {
		targets = []string{q.Target}
	}

	var results []core.Event
	for _, t := range targets {
		dir := filepath.Join(baseDir, t)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			ev, err := readJSON[core.Event](filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			if q.Kind != "" && ev.Kind != q.Kind {
				continue
			}
			results = append(results, ev)
			if q.Limit > 0 && len(results) >= q.Limit {
				return results, nil
			}
		}
	}
	return results, nil
}

// --- Snapshots ---

func (s *FSStore) WriteSnapshot(_ context.Context, snap core.Snapshot) error {
	dir := s.snapshotsDir(snap.Target)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create snapshots dir: %w", err)
	}
	if snap.CreatedAt.IsZero() {
		snap.CreatedAt = time.Now().UTC()
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal snapshot: %w", err)
	}
	return writeAtomic(filepath.Join(dir, snap.ID+".json"), data)
}

func (s *FSStore) GetSnapshot(_ context.Context, id string) (core.Snapshot, error) {
	baseDir := filepath.Join(s.root, "snapshots")
	targets, err := listSubdirs(baseDir)
	if err != nil {
		return core.Snapshot{}, fmt.Errorf("snapshot %s not found: %w", id, err)
	}
	for _, t := range targets {
		p := filepath.Join(baseDir, t, id+".json")
		snap, err := readJSON[core.Snapshot](p)
		if err == nil {
			return snap, nil
		}
	}
	return core.Snapshot{}, fmt.Errorf("snapshot %s not found", id)
}

func (s *FSStore) GetLatestSnapshot(_ context.Context, target string) (core.Snapshot, error) {
	dir := s.snapshotsDir(target)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return core.Snapshot{}, fmt.Errorf("no snapshots for target %s", target)
		}
		return core.Snapshot{}, err
	}

	var latest core.Snapshot
	var latestTime time.Time
	found := false

	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		snap, err := readJSON[core.Snapshot](filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		if !found || snap.CreatedAt.After(latestTime) {
			latest = snap
			latestTime = snap.CreatedAt
			found = true
		}
	}

	if !found {
		return core.Snapshot{}, fmt.Errorf("no snapshots for target %s", target)
	}
	return latest, nil
}

func (s *FSStore) ListSnapshots(_ context.Context, q core.SnapshotQuery) ([]core.Snapshot, error) {
	baseDir := filepath.Join(s.root, "snapshots")
	targets, err := listSubdirs(baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	if q.Target != "" {
		targets = []string{q.Target}
	}

	var results []core.Snapshot
	for _, t := range targets {
		dir := filepath.Join(baseDir, t)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			snap, err := readJSON[core.Snapshot](filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			if q.Ref != "" && snap.Ref != q.Ref {
				continue
			}
			if q.Module != "" {
				if _, ok := snap.Provenance[q.Module]; !ok {
					continue
				}
			}
			results = append(results, snap)
		}
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].CreatedAt.After(results[j].CreatedAt)
	})

	if q.Limit > 0 && len(results) > q.Limit {
		results = results[:q.Limit]
	}
	return results, nil
}

func (s *FSStore) DeleteSnapshot(_ context.Context, id string) error {
	baseDir := filepath.Join(s.root, "snapshots")
	targets, err := listSubdirs(baseDir)
	if err != nil {
		return fmt.Errorf("list snapshot dirs: %w", err)
	}
	for _, t := range targets {
		path := filepath.Join(baseDir, t, id+".json")
		if _, err := os.Stat(path); err == nil {
			return os.Remove(path)
		}
	}
	return fmt.Errorf("snapshot not found: %s", id)
}

func sanitizeTargetName(name string) string {
	return filepath.Base(filepath.Clean(name))
}

func (s *FSStore) SetBaseline(_ context.Context, target string, snapshotID string) error {
	dir := filepath.Join(s.root, "baselines")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, sanitizeTargetName(target)+".txt"), []byte(snapshotID))
}

func (s *FSStore) GetBaseline(_ context.Context, target string) (string, error) {
	data, err := os.ReadFile(filepath.Join(s.root, "baselines", sanitizeTargetName(target)+".txt"))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func (s *FSStore) ClearBaseline(_ context.Context, target string) error {
	path := filepath.Join(s.root, "baselines", sanitizeTargetName(target)+".txt")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// --- helpers ---

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

func readJSON[T any](path string) (T, error) {
	var v T
	data, err := os.ReadFile(path)
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return v, err
	}
	return v, nil
}

func matchTags(actual, required []string) bool {
	for _, r := range required {
		found := false
		for _, a := range actual {
			if a == r {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func matchLabels(actual, required map[string]string) bool {
	for k, v := range required {
		av, ok := actual[k]
		if !ok {
			return false
		}
		if v != "" && av != v {
			return false
		}
	}
	return true
}

func listSubdirs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	return dirs, nil
}
