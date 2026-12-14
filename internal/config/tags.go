package config

import (
	"log/slog"
	"strings"
)

type LabelPolicy struct {
	frozen map[string]bool
}

func NewLabelPolicy(frozenKeys []string) *LabelPolicy {
	frozen := make(map[string]bool, len(frozenKeys))
	for _, k := range frozenKeys {
		frozen[k] = true
	}
	return &LabelPolicy{frozen: frozen}
}

func (p *LabelPolicy) IsFrozen(key string) bool {
	if p.frozen[key] {
		return true
	}
	return strings.HasPrefix(key, "thresher.")
}

func (p *LabelPolicy) Merge(base, overlay map[string]string) map[string]string {
	result := make(map[string]string, len(base)+len(overlay))
	for k, v := range base {
		result[k] = v
	}
	for k, v := range overlay {
		if p.IsFrozen(k) {
			if existing, ok := result[k]; ok && existing != v {
				slog.Debug("frozen label override dropped", "key", k, "attempted", v, "kept", existing)
			}
			continue
		}
		result[k] = v
	}
	return result
}

func MergeLabels(layers ...map[string]string) map[string]string {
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

func MergeTags(lists ...[]string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, list := range lists {
		for _, t := range list {
			if !seen[t] {
				seen[t] = true
				result = append(result, t)
			}
		}
	}
	return result
}
