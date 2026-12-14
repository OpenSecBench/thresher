package core

import "testing"

func TestParseInputRef(t *testing.T) {
	tests := []struct {
		input string
		mod   string
		qual  InputQualifier
		val   string
	}{
		{"sca", "sca", QualifierNone, ""},
		{"sca@previous", "sca", QualifierPrevious, ""},
		{"sca@base", "sca", QualifierBase, ""},
		{"sca@baseline", "sca", QualifierBaseline, ""},
		{"sca@ref:main", "sca", QualifierRef, "main"},
		{"sca@ref:v2.0", "sca", QualifierRef, "v2.0"},
		{"sca@ref:feature/auth", "sca", QualifierRef, "feature/auth"},
		{"sca@ref:", "sca@ref:", QualifierNone, ""},
		{"sca@unknown", "sca@unknown", QualifierNone, ""},
		{"@previous", "@previous", QualifierNone, ""},
		{"deep-review@previous", "deep-review", QualifierPrevious, ""},
		{"mod@with@ref:main", "mod@with", QualifierRef, "main"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			ref := ParseInputRef(tt.input)
			if ref.Module != tt.mod {
				t.Errorf("module: got %q, want %q", ref.Module, tt.mod)
			}
			if ref.Qualifier != tt.qual {
				t.Errorf("qualifier: got %q, want %q", ref.Qualifier, tt.qual)
			}
			if ref.Value != tt.val {
				t.Errorf("value: got %q, want %q", ref.Value, tt.val)
			}
		})
	}
}

func TestParseInputRefs(t *testing.T) {
	refs := ParseInputRefs([]string{"sca", "sca@previous", "lint@base"})
	if len(refs) != 3 {
		t.Fatalf("got %d refs, want 3", len(refs))
	}
	if refs[0].Qualifier != QualifierNone {
		t.Errorf("refs[0]: got %q", refs[0].Qualifier)
	}
	if refs[1].Qualifier != QualifierPrevious {
		t.Errorf("refs[1]: got %q", refs[1].Qualifier)
	}
	if refs[2].Qualifier != QualifierBase {
		t.Errorf("refs[2]: got %q", refs[2].Qualifier)
	}
}
