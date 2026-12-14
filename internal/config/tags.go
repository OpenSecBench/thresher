package config

import (
	"log/slog"
	"strings"
)

type TagPolicy struct {
	frozen map[string]bool
}

func NewTagPolicy(frozenKeys []string) *TagPolicy {
	frozen := make(map[string]bool, len(frozenKeys))
	for _, k := range frozenKeys {
		frozen[k] = true
	}
	return &TagPolicy{frozen: frozen}
}

func (p *TagPolicy) IsFrozen(key string) bool {
	if p.frozen[key] {
		return true
	}
	return strings.HasPrefix(key, "thresher.")
}

func (p *TagPolicy) Merge(base, overlay map[string]string) map[string]string {
	result := make(map[string]string, len(base)+len(overlay))
	for k, v := range base {
		result[k] = v
	}
	for k, v := range overlay {
		if p.IsFrozen(k) {
			if existing, ok := result[k]; ok && existing != v {
				slog.Debug("frozen tag override dropped", "key", k, "attempted", v, "kept", existing)
			}
			continue
		}
		result[k] = v
	}
	return result
}

func MergeTags(layers ...map[string]string) map[string]string {
	size := 0
	for _, l := range layers {
		size += len(l)
	}
	result := make(map[string]string, size)
	for _, layer := range layers {
		for k, v := range layer {
			result[k] = v
		}
	}
	return result
}
