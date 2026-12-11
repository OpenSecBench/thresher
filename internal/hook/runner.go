package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"time"

	"github.com/opensecbench/scanner/internal/core"
)

const defaultHookTimeout = 30 * time.Second

type Result struct {
	Hook    string
	Success bool
	Error   string
	Elapsed time.Duration
}

func Run(ctx context.Context, spec core.HookSpec, event core.Event, sensitive map[string]bool) (Result, error) {
	filtered := filterEvent(event, sensitive)

	payload, err := json.Marshal(filtered)
	if err != nil {
		return Result{Hook: spec.Name}, fmt.Errorf("marshal event: %w", err)
	}

	timeout := spec.Timeout
	if timeout == 0 {
		timeout = defaultHookTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if spec.Command != "" {
		return runExec(ctx, spec, payload)
	}
	if spec.URL != "" {
		return runWebhook(ctx, spec, payload)
	}
	return Result{Hook: spec.Name}, fmt.Errorf("hook %q: no command or URL", spec.Name)
}

func runExec(ctx context.Context, spec core.HookSpec, payload []byte) (Result, error) {
	start := time.Now()

	cmd := exec.CommandContext(ctx, "sh", "-c", spec.Command)
	cmd.Stdin = bytes.NewReader(payload)

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	err := cmd.Run()
	elapsed := time.Since(start)

	if err != nil {
		return Result{
			Hook:    spec.Name,
			Success: false,
			Error:   fmt.Sprintf("%v: %s", err, stderr.String()),
			Elapsed: elapsed,
		}, nil
	}

	return Result{
		Hook:    spec.Name,
		Success: true,
		Elapsed: elapsed,
	}, nil
}

func runWebhook(ctx context.Context, spec core.HookSpec, payload []byte) (Result, error) {
	start := time.Now()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, spec.URL, bytes.NewReader(payload))
	if err != nil {
		return Result{Hook: spec.Name}, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "scanner-hook/1.0")

	resp, err := http.DefaultClient.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return Result{
			Hook:    spec.Name,
			Success: false,
			Error:   err.Error(),
			Elapsed: elapsed,
		}, nil
	}
	resp.Body.Close()

	success := resp.StatusCode >= 200 && resp.StatusCode < 300
	result := Result{
		Hook:    spec.Name,
		Success: success,
		Elapsed: elapsed,
	}
	if !success {
		result.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return result, nil
}

func filterEvent(event core.Event, sensitive map[string]bool) core.Event {
	if len(sensitive) == 0 {
		return event
	}

	if sensitive[event.Module] {
		filtered := event
		filtered.Data = map[string]any{
			"_redacted": true,
			"module":    event.Module,
		}
		return filtered
	}

	return event
}
