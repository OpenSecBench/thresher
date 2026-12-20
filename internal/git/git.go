package git

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/opensecbench/thresher/internal/core"
)

func IsRepo(path string) bool {
	cmd := exec.Command("git", "-C", path, "rev-parse", "--git-dir")
	err := cmd.Run()
	return err == nil
}

func ResolveRef(path string) (string, error) {
	out, err := runGit(path, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func CurrentBranch(path string) (string, error) {
	out, err := runGit(path, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return "", err
	}
	branch := strings.TrimSpace(out)
	if branch == "HEAD" {
		return "", nil
	}
	return branch, nil
}

func TrackedFiles(path string) ([]string, error) {
	out, err := runGit(path, "ls-files")
	if err != nil {
		return nil, err
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return nil, nil
	}
	return strings.Split(out, "\n"), nil
}

func ChangedFilesSince(path string, ref string) ([]string, error) {
	if ref == "" {
		return TrackedFiles(path)
	}
	out, err := runGit(path, "diff", "--name-only", ref)
	if err != nil {
		return nil, err
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return nil, nil
	}
	return strings.Split(out, "\n"), nil
}

func Remote(path string) (string, error) {
	out, err := runGit(path, "remote", "get-url", "origin")
	if err != nil {
		return "", nil
	}
	return strings.TrimSpace(out), nil
}

func DetectTarget(path string) core.Target {
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	name := filepath.Base(absPath)

	if !IsRepo(path) {
		return core.Target{
			Kind: core.TargetDirectory,
			Name: name,
			Path: absPath,
		}
	}

	t := core.Target{
		Kind: core.TargetRepo,
		Name: name,
		Path: absPath,
	}

	if ref, err := ResolveRef(path); err == nil {
		t.Ref = ref
	}
	if remote, err := Remote(path); err == nil {
		t.Remote = remote
	}
	if branch, err := CurrentBranch(path); err == nil && branch != "" {
		if t.Labels == nil {
			t.Labels = map[string]string{}
		}
		t.Labels["branch"] = branch
	}

	return t
}

// LineRange represents a range of changed lines in a file.
type LineRange struct {
	Start int
	Count int
}

// DiffLineRanges returns the changed line ranges per file between baseRef and HEAD.
// Each map key is a file path relative to the repo root.
func DiffLineRanges(path, baseRef string) (map[string][]LineRange, error) {
	if baseRef == "" {
		return nil, nil
	}
	out, err := runGit(path, "diff", "-U0", baseRef, "HEAD")
	if err != nil {
		return nil, err
	}
	return parseDiffLineRanges(out), nil
}

func parseDiffLineRanges(diff string) map[string][]LineRange {
	result := make(map[string][]LineRange)
	var currentFile string
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "+++ b/") {
			currentFile = line[6:]
		} else if strings.HasPrefix(line, "@@ ") {
			if currentFile == "" {
				continue
			}
			lr := parseHunkHeader(line)
			if lr.Start > 0 {
				result[currentFile] = append(result[currentFile], lr)
			}
		}
	}
	return result
}

func parseHunkHeader(line string) LineRange {
	// Format: @@ -old,count +new,count @@
	plusIdx := strings.Index(line, "+")
	if plusIdx < 0 {
		return LineRange{}
	}
	rest := line[plusIdx+1:]
	spaceIdx := strings.Index(rest, " ")
	if spaceIdx < 0 {
		return LineRange{}
	}
	spec := rest[:spaceIdx]
	parts := strings.SplitN(spec, ",", 2)
	start := 0
	count := 1
	fmt.Sscanf(parts[0], "%d", &start)
	if len(parts) == 2 {
		fmt.Sscanf(parts[1], "%d", &count)
	}
	return LineRange{Start: start, Count: count}
}

func runGit(path string, args ...string) (string, error) {
	full := append([]string{"-C", path}, args...)
	cmd := exec.Command("git", full...)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}
