package core

import "strings"

type InputQualifier string

const (
	QualifierNone     InputQualifier = ""
	QualifierPrevious InputQualifier = "previous"
	QualifierBase     InputQualifier = "base"
	QualifierBaseline InputQualifier = "baseline"
)

type InputRef struct {
	Module    string
	Qualifier InputQualifier
}

func ParseInputRef(s string) InputRef {
	if idx := strings.LastIndex(s, "@"); idx > 0 {
		mod := s[:idx]
		qual := InputQualifier(s[idx+1:])
		switch qual {
		case QualifierPrevious, QualifierBase, QualifierBaseline:
			return InputRef{Module: mod, Qualifier: qual}
		}
	}
	return InputRef{Module: s, Qualifier: QualifierNone}
}

func ParseInputRefs(inputs []string) []InputRef {
	refs := make([]InputRef, len(inputs))
	for i, s := range inputs {
		refs[i] = ParseInputRef(s)
	}
	return refs
}
