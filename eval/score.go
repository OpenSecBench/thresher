// Command score compares thresher findings against a ground-truth file
// and computes precision, recall, and F1 metrics.
//
// Usage:
//
//	go run eval/score.go -truth eval/truth/testapp.json -findings .thresher/findings.json
//	go run eval/score.go -truth eval/truth/testapp.json -findings .thresher/findings.json -overlap-lines 3
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
)

type TruthFinding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	File        string `json:"file"`
	StartLine   int    `json:"start_line"`
	EndLine     int    `json:"end_line"`
	Description string `json:"description,omitempty"`
	CrossesTB   bool   `json:"crosses_trust_boundary"`
}

type TruthFile struct {
	Target   string         `json:"target"`
	Version  string         `json:"version"`
	Findings []TruthFinding `json:"findings"`
}

type ScanFinding struct {
	ID        string `json:"id"`
	RuleID    string `json:"rule_id"`
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	File      string `json:"file,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Location  *struct {
		File      string `json:"file"`
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
	} `json:"location,omitempty"`
	Status string `json:"status"`
}

func (f *ScanFinding) file() string {
	if f.Location != nil {
		return f.Location.File
	}
	return f.File
}

func (f *ScanFinding) startLine() int {
	if f.Location != nil {
		return f.Location.StartLine
	}
	return f.StartLine
}

func (f *ScanFinding) endLine() int {
	if f.Location != nil {
		return f.Location.EndLine
	}
	return f.EndLine
}

type matchResult struct {
	TruthIdx int
	ScanIdx  int
	Kind     string // "exact", "rule+file", "file+overlap"
}

func main() {
	truthPath := flag.String("truth", "", "Ground-truth JSON file")
	findingsPath := flag.String("findings", "", "Thresher findings JSON (export format)")
	overlapLines := flag.Int("overlap-lines", 5, "Line overlap tolerance for location matching")
	showFP := flag.Bool("show-fp", false, "Print false positives")
	showFN := flag.Bool("show-fn", false, "Print false negatives")
	jsonOut := flag.Bool("json", false, "Output metrics as JSON")
	flag.Parse()

	if *truthPath == "" || *findingsPath == "" {
		fmt.Fprintln(os.Stderr, "usage: score -truth FILE -findings FILE")
		os.Exit(1)
	}

	truth, err := loadTruth(*truthPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load truth: %v\n", err)
		os.Exit(1)
	}

	scan, err := loadFindings(*findingsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load findings: %v\n", err)
		os.Exit(1)
	}

	// Filter to open findings only
	var active []ScanFinding
	for _, f := range scan {
		if f.Status == "" || f.Status == "open" {
			active = append(active, f)
		}
	}

	matches := matchFindings(truth.Findings, active, *overlapLines)
	metrics := computeMetrics(truth.Findings, active, matches)

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(metrics)
		return
	}

	printReport(truth, active, matches, metrics, *showFP, *showFN)
}

func loadTruth(path string) (*TruthFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var t TruthFile
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func loadFindings(path string) ([]ScanFinding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var findings []ScanFinding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil, err
	}
	return findings, nil
}

func matchFindings(truth []TruthFinding, scan []ScanFinding, overlapTolerance int) []matchResult {
	truthMatched := make([]bool, len(truth))
	scanMatched := make([]bool, len(scan))
	var matches []matchResult

	// Pass 1: exact match (same rule_id, same file, overlapping lines)
	for ti, tf := range truth {
		for si, sf := range scan {
			if scanMatched[si] || truthMatched[ti] {
				continue
			}
			if normalizeFile(tf.File) != normalizeFile(sf.file()) {
				continue
			}
			if !sameRuleCategory(tf.RuleID, sf.RuleID) {
				continue
			}
			if !linesOverlap(tf.StartLine, tf.EndLine, sf.startLine(), sf.endLine(), overlapTolerance) {
				continue
			}
			matches = append(matches, matchResult{TruthIdx: ti, ScanIdx: si, Kind: "exact"})
			truthMatched[ti] = true
			scanMatched[si] = true
		}
	}

	// Pass 2: same rule_id + same file (location off, but right category in right file)
	for ti, tf := range truth {
		if truthMatched[ti] {
			continue
		}
		for si, sf := range scan {
			if scanMatched[si] {
				continue
			}
			if normalizeFile(tf.File) != normalizeFile(sf.file()) {
				continue
			}
			if !sameRuleCategory(tf.RuleID, sf.RuleID) {
				continue
			}
			matches = append(matches, matchResult{TruthIdx: ti, ScanIdx: si, Kind: "rule+file"})
			truthMatched[ti] = true
			scanMatched[si] = true
		}
	}

	return matches
}

func normalizeFile(f string) string {
	f = strings.TrimPrefix(f, "./")
	f = strings.TrimPrefix(f, "/")
	return f
}

func sameRuleCategory(a, b string) bool {
	return strings.EqualFold(a, b)
}

func linesOverlap(aStart, aEnd, bStart, bEnd, tolerance int) bool {
	if aStart <= 0 || bStart <= 0 {
		return true // can't compare, treat as match if rule+file matched
	}
	if aEnd <= 0 {
		aEnd = aStart
	}
	if bEnd <= 0 {
		bEnd = bStart
	}
	// Expand both ranges by tolerance
	aStart -= tolerance
	aEnd += tolerance
	if aStart < 1 {
		aStart = 1
	}
	return aStart <= bEnd && bStart <= aEnd
}

type Metrics struct {
	Total       int                `json:"total_truth"`
	Detected    int                `json:"detected"`
	FP          int                `json:"false_positives"`
	FN          int                `json:"false_negatives"`
	Precision   float64            `json:"precision"`
	Recall      float64            `json:"recall"`
	F1          float64            `json:"f1"`
	ByCategory  map[string]CatStat `json:"by_category"`
	BySeverity  map[string]CatStat `json:"by_severity"`
	MatchTypes  map[string]int     `json:"match_types"`
}

type CatStat struct {
	Truth    int     `json:"truth"`
	Detected int     `json:"detected"`
	FP       int     `json:"false_positives"`
	Recall   float64 `json:"recall"`
}

func computeMetrics(truth []TruthFinding, scan []ScanFinding, matches []matchResult) *Metrics {
	detected := len(matches)
	fp := len(scan) - detected
	fn := len(truth) - detected

	m := &Metrics{
		Total:      len(truth),
		Detected:   detected,
		FP:         fp,
		FN:         fn,
		ByCategory: make(map[string]CatStat),
		BySeverity: make(map[string]CatStat),
		MatchTypes: make(map[string]int),
	}

	if detected+fp > 0 {
		m.Precision = float64(detected) / float64(detected+fp)
	}
	if len(truth) > 0 {
		m.Recall = float64(detected) / float64(len(truth))
	}
	if m.Precision+m.Recall > 0 {
		m.F1 = 2 * m.Precision * m.Recall / (m.Precision + m.Recall)
	}

	for _, mt := range matches {
		m.MatchTypes[mt.Kind]++
	}

	// Per-category stats
	truthByCategory := make(map[string]int)
	for _, tf := range truth {
		truthByCategory[tf.RuleID]++
	}
	matchedByCategory := make(map[string]int)
	for _, mt := range matches {
		matchedByCategory[truth[mt.TruthIdx].RuleID]++
	}
	scanByCategory := make(map[string]int)
	for _, sf := range scan {
		scanByCategory[sf.RuleID]++
	}

	allCats := make(map[string]bool)
	for c := range truthByCategory {
		allCats[c] = true
	}
	for c := range scanByCategory {
		allCats[c] = true
	}
	for cat := range allCats {
		cs := CatStat{
			Truth:    truthByCategory[cat],
			Detected: matchedByCategory[cat],
		}
		scanCount := scanByCategory[cat]
		cs.FP = scanCount - cs.Detected
		if cs.FP < 0 {
			cs.FP = 0
		}
		if cs.Truth > 0 {
			cs.Recall = float64(cs.Detected) / float64(cs.Truth)
		}
		m.ByCategory[cat] = cs
	}

	// Per-severity stats
	truthBySev := make(map[string]int)
	for _, tf := range truth {
		truthBySev[tf.Severity]++
	}
	matchedBySev := make(map[string]int)
	for _, mt := range matches {
		matchedBySev[truth[mt.TruthIdx].Severity]++
	}
	for sev := range truthBySev {
		cs := CatStat{
			Truth:    truthBySev[sev],
			Detected: matchedBySev[sev],
		}
		if cs.Truth > 0 {
			cs.Recall = float64(cs.Detected) / float64(cs.Truth)
		}
		m.BySeverity[sev] = cs
	}

	return m
}

func printReport(truth *TruthFile, scan []ScanFinding, matches []matchResult, metrics *Metrics, showFP, showFN bool) {
	fmt.Printf("Evaluation: %s\n", truth.Target)
	fmt.Printf("Ground truth: %d findings | Scan: %d findings\n\n", metrics.Total, metrics.Detected+metrics.FP)

	fmt.Printf("  Precision:  %.3f\n", metrics.Precision)
	fmt.Printf("  Recall:     %.3f\n", metrics.Recall)
	fmt.Printf("  F1:         %.3f\n\n", metrics.F1)

	fmt.Printf("  TP: %d  FP: %d  FN: %d\n", metrics.Detected, metrics.FP, metrics.FN)
	for kind, count := range metrics.MatchTypes {
		fmt.Printf("  Match type %s: %d\n", kind, count)
	}

	// By category
	fmt.Println("\nBy Category:")
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "  Category\tTruth\tDetected\tFP\tRecall\n")
	fmt.Fprintf(w, "  --------\t-----\t--------\t--\t------\n")

	cats := sortedKeys(metrics.ByCategory)
	for _, cat := range cats {
		cs := metrics.ByCategory[cat]
		fmt.Fprintf(w, "  %s\t%d\t%d\t%d\t%.3f\n", cat, cs.Truth, cs.Detected, cs.FP, cs.Recall)
	}
	w.Flush()

	// By severity
	fmt.Println("\nBy Severity:")
	w = tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "  Severity\tTruth\tDetected\tRecall\n")
	fmt.Fprintf(w, "  --------\t-----\t--------\t------\n")

	sevOrder := []string{"critical", "high", "medium", "low"}
	for _, sev := range sevOrder {
		if cs, ok := metrics.BySeverity[sev]; ok {
			fmt.Fprintf(w, "  %s\t%d\t%d\t%.3f\n", sev, cs.Truth, cs.Detected, cs.Recall)
		}
	}
	w.Flush()

	if showFN {
		truthMatched := make([]bool, len(truth.Findings))
		for _, m := range matches {
			truthMatched[m.TruthIdx] = true
		}
		fmt.Println("\nFalse Negatives (missed):")
		for i, tf := range truth.Findings {
			if !truthMatched[i] {
				fmt.Printf("  - [%s] %s at %s:%d-%d\n", tf.RuleID, tf.Title, tf.File, tf.StartLine, tf.EndLine)
			}
		}
	}

	if showFP {
		scanMatched := make([]bool, len(scan))
		for _, m := range matches {
			scanMatched[m.ScanIdx] = true
		}
		fmt.Println("\nFalse Positives:")
		for i, sf := range scan {
			if !scanMatched[i] {
				fmt.Printf("  - [%s] %s at %s:%d-%d\n", sf.RuleID, sf.Title, sf.file(), sf.startLine(), sf.endLine())
			}
		}
	}
}

func sortedKeys(m map[string]CatStat) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
