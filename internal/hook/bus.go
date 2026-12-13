package hook

import (
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/opensecbench/thresher/internal/core"
)

type Bus struct {
	hooks       []core.HookSpec
	sensitivity map[string]bool
	logW        io.Writer
	mu          sync.Mutex
	results     []Result
}

func NewBus(hooks []core.HookSpec, logW io.Writer) *Bus {
	return &Bus{
		hooks:       hooks,
		sensitivity: make(map[string]bool),
		logW:        logW,
	}
}

func (b *Bus) SetSensitivity(module string, sensitive bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sensitivity[module] = sensitive
}

func (b *Bus) Fire(ctx context.Context, event core.Event) {
	for _, h := range b.hooks {
		if !matchesEvent(h, event.Kind) {
			continue
		}

		b.mu.Lock()
		sens := make(map[string]bool, len(b.sensitivity))
		for k, v := range b.sensitivity {
			sens[k] = v
		}
		b.mu.Unlock()

		result, err := Run(ctx, h, event, sens)
		if err != nil && b.logW != nil {
			fmt.Fprintf(b.logW, "hook %q error: %v\n", h.Name, err)
		}
		if !result.Success && result.Error != "" && b.logW != nil {
			fmt.Fprintf(b.logW, "hook %q failed: %s\n", result.Hook, result.Error)
		}

		b.mu.Lock()
		b.results = append(b.results, result)
		b.mu.Unlock()
	}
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
