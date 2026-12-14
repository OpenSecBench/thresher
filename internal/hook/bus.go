package hook

import (
	"context"
	"log/slog"
	"sync"

	"github.com/opensecbench/thresher/internal/core"
)

type Bus struct {
	hooks       []core.HookSpec
	sensitivity map[string]bool
	target      core.Target
	eventLabels map[string]string
	logger      *slog.Logger
	mu          sync.Mutex
	results     []Result
}

func NewBus(hooks []core.HookSpec, logger *slog.Logger) *Bus {
	return &Bus{
		hooks:       hooks,
		sensitivity: make(map[string]bool),
		logger:      logger,
	}
}

func (b *Bus) SetTarget(target core.Target) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.target = target
}

func (b *Bus) SetEventLabels(labels map[string]string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.eventLabels = labels
}

func (b *Bus) SetSensitivity(module string, sensitive bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sensitivity[module] = sensitive
}

func (b *Bus) IsSensitive(module string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sensitivity[module]
}

func (b *Bus) Fire(ctx context.Context, event core.Event) []core.Finding {
	var allFindings []core.Finding

	for _, h := range b.hooks {
		if !matchesEvent(h, event.Kind) {
			continue
		}

		b.mu.Lock()
		sens := make(map[string]bool, len(b.sensitivity))
		for k, v := range b.sensitivity {
			sens[k] = v
		}
		target := b.target
		eventLabels := b.eventLabels
		b.mu.Unlock()

		if !matchesLabels(h.MatchLabels, eventLabels) {
			continue
		}

		result, err := Run(ctx, h, event, target, sens)
		if err != nil {
			if b.logger != nil {
				b.logger.Error("hook execution error", "hook", h.Name, "error", err)
			}
		}
		if !result.Success && result.Error != "" {
			if b.logger != nil {
				b.logger.Warn("hook failed", "hook", result.Hook, "error", result.Error)
			}
		}

		allFindings = append(allFindings, result.Findings...)

		b.mu.Lock()
		b.results = append(b.results, result)
		b.mu.Unlock()
	}

	return allFindings
}

func (b *Bus) Results() []Result {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := make([]Result, len(b.results))
	copy(r, b.results)
	return r
}

func matchesEvent(h core.HookSpec, kind core.EventKind) bool {
	if len(h.On) == 0 {
		return true
	}
	for _, k := range h.On {
		if k == kind {
			return true
		}
	}
	return false
}

func matchesLabels(required, actual map[string]string) bool {
	if len(required) == 0 {
		return true
	}
	for k, v := range required {
		av, ok := actual[k]
		if !ok {
			return false
		}
		if v != "" && av != v {
			return false
		}
	}
	return true
}
