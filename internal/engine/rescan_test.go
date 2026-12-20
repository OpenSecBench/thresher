package engine

import (
	"strings"
	"testing"

	"github.com/opensecbench/thresher/internal/core"
)

func TestCountCodeLines(t *testing.T) {
	code := `--- handlers/auth.go ---
   1| package handlers
   2|
   3| func Login(w http.ResponseWriter, r *http.Request) {
   4|     user := r.FormValue("user")
   5|     pass := r.FormValue("pass")
   6| }

--- handlers/admin.go ---
   1| package handlers
   2|
   3| func Admin(w http.ResponseWriter, r *http.Request) {
   4| }
`
	files := countCodeLines(code)
	if files["handlers/auth.go"] != 6 {
		t.Errorf("auth.go: got %d lines, want 6", files["handlers/auth.go"])
	}
	if files["handlers/admin.go"] != 4 {
		t.Errorf("admin.go: got %d lines, want 4", files["handlers/admin.go"])
	}
}

func TestComputeLineCoverage_NoFindings(t *testing.T) {
	codeFiles := map[string]int{"a.go": 100, "b.go": 50}
	cov := computeLineCoverage(codeFiles, nil)

	if cov.TotalLines != 150 {
		t.Errorf("TotalLines = %d, want 150", cov.TotalLines)
	}
	if cov.CoveredLines != 0 {
		t.Errorf("CoveredLines = %d, want 0", cov.CoveredLines)
	}
	if cov.UncoveredRatio != 1.0 {
		t.Errorf("UncoveredRatio = %f, want 1.0", cov.UncoveredRatio)
	}
}

func TestComputeLineCoverage_PartialCoverage(t *testing.T) {
	codeFiles := map[string]int{"a.go": 100}
	findings := []core.Finding{
		{Location: &core.Location{File: "a.go", StartLine: 10, EndLine: 29}},
		{Location: &core.Location{File: "a.go", StartLine: 50, EndLine: 59}},
	}
	cov := computeLineCoverage(codeFiles, findings)

	if cov.CoveredLines != 30 {
		t.Errorf("CoveredLines = %d, want 30", cov.CoveredLines)
	}
	if cov.UncoveredRatio != 0.7 {
		t.Errorf("UncoveredRatio = %f, want 0.7", cov.UncoveredRatio)
	}

	fc := cov.Files["a.go"]
	if len(fc.Uncovered) != 3 {
		t.Fatalf("Uncovered spans = %d, want 3", len(fc.Uncovered))
	}
	// 1-9, 30-49, 60-100
	want := []lineSpan{{1, 9}, {30, 49}, {60, 100}}
	for i, s := range fc.Uncovered {
		if s != want[i] {
			t.Errorf("span %d = %v, want %v", i, s, want[i])
		}
	}
}

func TestComputeLineCoverage_OverlappingFindings(t *testing.T) {
	codeFiles := map[string]int{"a.go": 20}
	findings := []core.Finding{
		{Location: &core.Location{File: "a.go", StartLine: 5, EndLine: 10}},
		{Location: &core.Location{File: "a.go", StartLine: 8, EndLine: 15}},
	}
	cov := computeLineCoverage(codeFiles, findings)

	// Lines 5-15 covered = 11 lines
	if cov.CoveredLines != 11 {
		t.Errorf("CoveredLines = %d, want 11", cov.CoveredLines)
	}
}

func TestComputeLineCoverage_FindingNoLocation(t *testing.T) {
	codeFiles := map[string]int{"a.go": 10}
	findings := []core.Finding{
		{Location: nil},
		{Location: &core.Location{File: "a.go", StartLine: 0}},
		{Location: &core.Location{File: "unknown.go", StartLine: 1, EndLine: 5}},
	}
	cov := computeLineCoverage(codeFiles, findings)

	if cov.CoveredLines != 0 {
		t.Errorf("CoveredLines = %d, want 0", cov.CoveredLines)
	}
}

func TestComputeLineCoverage_FindingEndOnly(t *testing.T) {
	codeFiles := map[string]int{"a.go": 10}
	findings := []core.Finding{
		{Location: &core.Location{File: "a.go", StartLine: 5, EndLine: 0}},
	}
	cov := computeLineCoverage(codeFiles, findings)

	// EndLine 0 -> treated as start_line only
	if cov.CoveredLines != 1 {
		t.Errorf("CoveredLines = %d, want 1", cov.CoveredLines)
	}
}

func TestComputeLineCoverage_FullCoverage(t *testing.T) {
	codeFiles := map[string]int{"a.go": 10}
	findings := []core.Finding{
		{Location: &core.Location{File: "a.go", StartLine: 1, EndLine: 10}},
	}
	cov := computeLineCoverage(codeFiles, findings)

	if cov.UncoveredRatio != 0.0 {
		t.Errorf("UncoveredRatio = %f, want 0.0", cov.UncoveredRatio)
	}
	if len(cov.Files["a.go"].Uncovered) != 0 {
		t.Errorf("Uncovered spans = %d, want 0", len(cov.Files["a.go"].Uncovered))
	}
}

func TestBuildRescanPrompt(t *testing.T) {
	codeFiles := map[string]int{"auth.go": 100}
	findings := []core.Finding{
		{
			RuleID:   "sql-injection",
			Title:    "SQL injection in login",
			Location: &core.Location{File: "auth.go", StartLine: 10, EndLine: 20},
		},
	}
	cov := computeLineCoverage(codeFiles, findings)
	prompt := buildRescanPrompt(cov, findings)

	if !strings.Contains(prompt, "COVERAGE-GUIDED RESCAN") {
		t.Error("prompt missing rescan header")
	}
	if !strings.Contains(prompt, "auth.go:10-20 [sql-injection]") {
		t.Error("prompt missing existing finding reference")
	}
	if !strings.Contains(prompt, "lines 1-9") {
		t.Error("prompt missing uncovered span 1-9")
	}
	if !strings.Contains(prompt, "lines 21-100") {
		t.Error("prompt missing uncovered span 21-100")
	}
	if !strings.Contains(prompt, "Report only NEW findings") {
		t.Error("prompt missing new-findings instruction")
	}
}

func TestBuildRescanPrompt_MultipleFiles(t *testing.T) {
	codeFiles := map[string]int{"a.go": 50, "b.go": 30}
	findings := []core.Finding{
		{
			RuleID:   "xss",
			Title:    "XSS in template",
			Location: &core.Location{File: "a.go", StartLine: 20, EndLine: 25},
		},
	}
	cov := computeLineCoverage(codeFiles, findings)
	prompt := buildRescanPrompt(cov, findings)

	if !strings.Contains(prompt, "b.go: lines 1-30") {
		t.Error("prompt missing fully uncovered file b.go")
	}
}
