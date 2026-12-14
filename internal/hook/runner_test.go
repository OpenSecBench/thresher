package hook

import (
	"context"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

func TestRunExecHook(t *testing.T) {
	spec := core.HookSpec{
		Name:    "test-hook",
		Command: "cat",
		Timeout: 5 * time.Second,
	}

	event := core.Event{
		Kind:      core.EventScanCompleted,
		Target:    "test",
		Module:    "grep-todo",
		Timestamp: time.Now(),
	}

	result, err := Run(context.Background(), spec, event, core.Target{Name: "test"}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success, got error: %s", result.Error)
	}
}

func TestRunExecHookFailure(t *testing.T) {
	spec := core.HookSpec{
		Name:    "fail-hook",
		Command: "exit 1",
		Timeout: 5 * time.Second,
	}

	event := core.Event{
		Kind:   core.EventScanCompleted,
		Target: "test",
	}

	result, err := Run(context.Background(), spec, event, core.Target{Name: "test"}, nil)
	if err != nil {
		t.Fatalf("unexpected error (should be in result): %v", err)
	}
	if result.Success {
		t.Fatal("expected failure")
	}
}

func TestSensitiveDataFiltering(t *testing.T) {
	sensitive := map[string]bool{"secret-scanner": true}

	event := core.Event{
		Kind:   core.EventScanCompleted,
		Target: "test",
		Module: "secret-scanner",
		Data: map[string]any{
			"finding": "password in config.yaml",
		},
	}

	filtered := filterEvent(event, sensitive)
	if _, ok := filtered.Data["finding"]; ok {
		t.Fatal("sensitive data should be redacted")
	}
	if _, ok := filtered.Data["_redacted"]; !ok {
		t.Fatal("redacted marker should be present")
	}
}

func TestNonSensitiveDataPassthrough(t *testing.T) {
	sensitive := map[string]bool{"secret-scanner": true}

	event := core.Event{
		Kind:   core.EventScanCompleted,
		Target: "test",
		Module: "grep-todo",
		Data: map[string]any{
			"findings": 3,
		},
	}

	filtered := filterEvent(event, sensitive)
	if filtered.Data["findings"] != 3 {
		t.Fatal("non-sensitive data should pass through")
	}
}
