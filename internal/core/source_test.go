package core

import "testing"

func TestFormatSource(t *testing.T) {
	tests := []struct {
		kind, name, want string
	}{
		{"module", "gosec", "module:gosec"},
		{"hook", "notify", "hook:notify"},
		{"import", "scan.sarif", "import:scan.sarif"},
	}
	for _, tt := range tests {
		got := FormatSource(tt.kind, tt.name)
		if got != tt.want {
			t.Errorf("FormatSource(%q, %q) = %q, want %q", tt.kind, tt.name, got, tt.want)
		}
	}
}

func TestParseSource(t *testing.T) {
	tests := []struct {
		source, wantKind, wantName string
	}{
		{"module:gosec", "module", "gosec"},
		{"hook:notify", "hook", "notify"},
		{"import:scan.sarif", "import", "scan.sarif"},
		{"bare-name", "", "bare-name"},
		{"", "", ""},
	}
	for _, tt := range tests {
		kind, name := ParseSource(tt.source)
		if kind != tt.wantKind || name != tt.wantName {
			t.Errorf("ParseSource(%q) = (%q, %q), want (%q, %q)", tt.source, kind, name, tt.wantKind, tt.wantName)
		}
	}
}

func TestMatchSource(t *testing.T) {
	tests := []struct {
		source, query string
		want          bool
	}{
		{"module:gosec", "gosec", true},
		{"module:gosec", "module:gosec", true},
		{"module:gosec", "semgrep", false},
		{"hook:notify", "notify", true},
		{"hook:notify", "hook:notify", true},
		{"import:scan.sarif", "scan.sarif", true},
		{"bare-name", "bare-name", true},
		{"bare-name", "other", false},
		{"module:gosec", "", true},
		{"", "", true},
	}
	for _, tt := range tests {
		got := MatchSource(tt.source, tt.query)
		if got != tt.want {
			t.Errorf("MatchSource(%q, %q) = %v, want %v", tt.source, tt.query, got, tt.want)
		}
	}
}
