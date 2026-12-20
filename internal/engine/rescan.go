package engine

import (
	"fmt"
	"sort"
	"strings"

	"github.com/opensecbench/thresher/internal/core"
)

type fileCoverage struct {
	TotalLines   int
	CoveredLines int
	Uncovered    []lineSpan
}

type lineSpan struct {
	Start int
	End   int
}

type lineCoverage struct {
	Files          map[string]*fileCoverage
	TotalLines     int
	CoveredLines   int
	UncoveredRatio float64
}

func computeLineCoverage(codeFiles map[string]int, findings []core.Finding) *lineCoverage {
	result := &lineCoverage{
		Files: make(map[string]*fileCoverage),
	}

	for file, lineCount := range codeFiles {
		result.Files[file] = &fileCoverage{TotalLines: lineCount}
		result.TotalLines += lineCount
	}

	for file, fc := range result.Files {
		covered := markCoveredLines(fc.TotalLines, findings, file)
		for i := 1; i <= fc.TotalLines; i++ {
			if covered[i] {
				fc.CoveredLines++
			}
		}
		result.CoveredLines += fc.CoveredLines
		fc.Uncovered = uncoveredSpans(covered, fc.TotalLines)
	}

	if result.TotalLines > 0 {
		result.UncoveredRatio = 1.0 - float64(result.CoveredLines)/float64(result.TotalLines)
	}

	return result
}

func markCoveredLines(totalLines int, findings []core.Finding, file string) []bool {
	covered := make([]bool, totalLines+1)
	for _, f := range findings {
		if f.Location == nil || f.Location.File != file {
			continue
		}
		start := f.Location.StartLine
		end := f.Location.EndLine
		if start <= 0 {
			continue
		}
		if end <= 0 || end < start {
			end = start
		}
		if end > totalLines {
			end = totalLines
		}
		for i := start; i <= end; i++ {
			covered[i] = true
		}
	}
	return covered
}

func uncoveredSpans(covered []bool, totalLines int) []lineSpan {
	var spans []lineSpan
	var current *lineSpan
	for i := 1; i <= totalLines; i++ {
		if !covered[i] {
			if current == nil {
				current = &lineSpan{Start: i, End: i}
			} else {
				current.End = i
			}
		} else if current != nil {
			spans = append(spans, *current)
			current = nil
		}
	}
	if current != nil {
		spans = append(spans, *current)
	}
	return spans
}

func countCodeLines(code string) map[string]int {
	files := make(map[string]int)
	lines := strings.Split(code, "\n")

	var currentFile string
	for _, line := range lines {
		if strings.HasPrefix(line, "--- ") && strings.HasSuffix(line, " ---") {
			currentFile = strings.TrimSuffix(strings.TrimPrefix(line, "--- "), " ---")
			continue
		}
		if currentFile != "" && line != "" {
			files[currentFile]++
		}
	}

	return files
}

func buildRescanPrompt(cov *lineCoverage, findings []core.Finding) string {
	var b strings.Builder

	b.WriteString("COVERAGE-GUIDED RESCAN: A prior analysis pass already reviewed this code. ")
	b.WriteString("The following regions had findings reported — they have already been reviewed:\n\n")

	fileFindings := make(map[string][]core.Finding)
	for _, f := range findings {
		if f.Location != nil && f.Location.File != "" {
			fileFindings[f.Location.File] = append(fileFindings[f.Location.File], f)
		}
	}

	files := make([]string, 0, len(fileFindings))
	for f := range fileFindings {
		files = append(files, f)
	}
	sort.Strings(files)

	for _, file := range files {
		for _, f := range fileFindings[file] {
			end := f.Location.EndLine
			if end <= 0 {
				end = f.Location.StartLine
			}
			fmt.Fprintf(&b, "- %s:%d-%d [%s] %s\n", f.Location.File, f.Location.StartLine, end, f.RuleID, f.Title)
		}
	}

	b.WriteString("\nFocus your analysis on the UNCOVERED regions below. These lines were not addressed by the prior pass:\n\n")

	uncovFiles := make([]string, 0)
	for file, fc := range cov.Files {
		if len(fc.Uncovered) > 0 {
			uncovFiles = append(uncovFiles, file)
		}
	}
	sort.Strings(uncovFiles)

	for _, file := range uncovFiles {
		fc := cov.Files[file]
		fmt.Fprintf(&b, "%s: ", file)
		spans := make([]string, 0, len(fc.Uncovered))
		for _, s := range fc.Uncovered {
			if s.Start == s.End {
				spans = append(spans, fmt.Sprintf("line %d", s.Start))
			} else {
				spans = append(spans, fmt.Sprintf("lines %d-%d", s.Start, s.End))
			}
		}
		b.WriteString(strings.Join(spans, ", "))
		b.WriteByte('\n')
	}

	b.WriteString("\nLook for vulnerabilities the first pass missed. Report only NEW findings in uncovered regions.")

	return b.String()
}
