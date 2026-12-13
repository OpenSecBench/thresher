package hook

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

var testLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestBusFireMatchingEvent(t *testing.T) {
	bus := NewBus([]core.HookSpec{
		{
			Name:    "echo-hook",
			On:      []core.EventKind{core.EventScanCompleted},
			Command: "cat > /dev/null",
			Timeout: 5 * time.Second,
		},
	}, testLogger)

	bus.Fire(context.Background(), core.Event{
		Kind:      core.EventScanCompleted,
		Target:    "test",
		Timestamp: time.Now(),
	})

	results := bus.Results()
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if !results[0].Success {
		t.Fatalf("expected success: %s", results[0].Error)
	}
}

func TestBusFilterNonMatchingEvent(t *testing.T) {
	bus := NewBus([]core.HookSpec{
		{
			Name:    "findings-only",
			On:      []core.EventKind{core.EventFindingNew},
			Command: "cat > /dev/null",
		},
	}, testLogger)

	bus.Fire(context.Background(), core.Event{
		Kind:      core.EventScanCompleted,
		Target:    "test",
		Timestamp: time.Now(),
	})

	results := bus.Results()
	if len(results) != 0 {
		t.Fatalf("expected 0 results for non-matching event, got %d", len(results))
	}
}

func TestBusCatchAllHook(t *testing.T) {
	bus := NewBus([]core.HookSpec{
		{
			Name:    "catch-all",
			On:      nil,
			Command: "cat > /dev/null",
		},
	}, testLogger)

	bus.Fire(context.Background(), core.Event{
		Kind:      core.EventScanCompleted,
		Target:    "test",
		Timestamp: time.Now(),
	})

	results := bus.Results()
	if len(results) != 1 {
		t.Fatalf("expected 1 result for catch-all, got %d", len(results))
	}
}

func TestBusSensitiveModuleFiltering(t *testing.T) {
	bus := NewBus([]core.HookSpec{
		{
			Name:    "logger",
			On:      []core.EventKind{core.EventScanCompleted},
			Command: "cat > /dev/null",
		},
	}, testLogger)

	bus.SetSensitivity("secret-scanner", true)

	bus.Fire(context.Background(), core.Event{
		Kind:   core.EventScanCompleted,
		Target: "test",
		Module: "secret-scanner",
		Data: map[string]any{
			"finding": "password in config",
		},
		Timestamp: time.Now(),
	})

	results := bus.Results()
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if !results[0].Success {
		t.Fatalf("expected success: %s", results[0].Error)
	}
}
