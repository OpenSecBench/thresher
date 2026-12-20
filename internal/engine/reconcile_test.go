package engine

import (
	"testing"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/git"
)

func TestDiffOverlapsFinding(t *testing.T) {
	ranges := map[string][]git.LineRange{
		"auth.go": {
			{Start: 10, Count: 3}, // lines 10-12
			{Start: 50, Count: 1}, // line 50
		},
		"main.go": {
			{Start: 5, Count: 0}, // deletion at line 5
		},
	}

	tests := []struct {
		name    string
		finding core.Finding
		want    bool
	}{
		{
			name: "exact overlap",
			finding: core.Finding{
				Location: &core.Location{File: "auth.go", StartLine: 10, EndLine: 12},
			},
			want: true,
		},
		{
			name: "partial overlap start",
			finding: core.Finding{
				Location: &core.Location{File: "auth.go", StartLine: 8, EndLine: 11},
			},
			want: true,
		},
		{
			name: "partial overlap end",
			finding: core.Finding{
				Location: &core.Location{File: "auth.go", StartLine: 12, EndLine: 15},
			},
			want: true,
		},
		{
			name: "no overlap before",
			finding: core.Finding{
				Location: &core.Location{File: "auth.go", StartLine: 5, EndLine: 9},
			},
			want: false,
		},
		{
			name: "no overlap after",
			finding: core.Finding{
				Location: &core.Location{File: "auth.go", StartLine: 13, EndLine: 20},
			},
			want: false,
		},
		{
			name: "single line overlap",
			finding: core.Finding{
				Location: &core.Location{File: "auth.go", StartLine: 50, EndLine: 50},
			},
			want: true,
		},
		{
			name: "finding with no end_line uses start_line",
			finding: core.Finding{
				Location: &core.Location{File: "auth.go", StartLine: 50},
			},
			want: true,
		},
		{
			name: "different file no overlap",
			finding: core.Finding{
				Location: &core.Location{File: "other.go", StartLine: 10, EndLine: 12},
			},
			want: false,
		},
		{
			name: "nil location",
			finding: core.Finding{},
			want:    false,
		},
		{
			name: "empty file",
			finding: core.Finding{
				Location: &core.Location{File: "", StartLine: 10},
			},
			want: false,
		},
		{
			name: "zero start line",
			finding: core.Finding{
				Location: &core.Location{File: "auth.go", StartLine: 0},
			},
			want: false,
		},
		{
			name: "deletion hunk overlap",
			finding: core.Finding{
				Location: &core.Location{File: "main.go", StartLine: 5, EndLine: 5},
			},
			want: true,
		},
		{
			name: "nil diff ranges",
			finding: core.Finding{
				Location: &core.Location{File: "auth.go", StartLine: 10, EndLine: 12},
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dr := ranges
			if tt.name == "nil diff ranges" {
				dr = nil
			}
			got := diffOverlapsFinding(dr, tt.finding)
			if got != tt.want {
				t.Errorf("diffOverlapsFinding() = %v, want %v", got, tt.want)
			}
		})
	}
}
