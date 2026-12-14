package core

import "strings"

const (
	SourceModule = "module"
	SourceHook   = "hook"
	SourceImport = "import"
)

func FormatSource(kind, name string) string {
	return kind + ":" + name
}

func ParseSource(source string) (kind, name string) {
	if i := strings.IndexByte(source, ':'); i >= 0 {
		return source[:i], source[i+1:]
	}
	return "", source
}

func MatchSource(source, query string) bool {
	if query == "" {
		return true
	}
	if source == query {
		return true
	}
	_, name := ParseSource(source)
	return name == query
}
