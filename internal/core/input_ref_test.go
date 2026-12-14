package core

import "testing"

func TestParseInputRef(t *testing.T) {
	tests := []struct {
		input string
		mod   string
		qual  InputQualifier
	}{
		{"sca", "sca", QualifierNone},
		{"sca@previous", "sca", QualifierPrevious},
		{"sca@base", "sca", QualifierBase},
		{"sca@baseline", "sca", QualifierBaseline},
		{"sca@unknown", "sca@unknown", QualifierNone},
		{"@previous", "@previous", QualifierNone},
		{"deep-review@previous", "deep-review", QualifierPrevious},
		{"mod@with@previous", "mod@with", QualifierPrevious},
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
