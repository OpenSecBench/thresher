package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"github.com/opensecbench/thresher/internal/core"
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

var webhookClient = &http.Client{
	Timeout: 30 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func validateWebhookURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("webhook URL must use http or https scheme, got %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("webhook URL has no host")
	}
	if strings.EqualFold(host, "localhost") {
		return fmt.Errorf("webhook URL must not target localhost")
	}

	ips, err := net.LookupHost(host)
	if err != nil {
		return fmt.Errorf("webhook URL: cannot resolve host %q: %w", host, err)
	}
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if err := checkIP(ip); err != nil {
			return fmt.Errorf("webhook URL resolves to blocked address %s: %w", ipStr, err)
		}
	}
	return nil
}

func checkIP(ip net.IP) error {
	if ip.IsLoopback() {
		return fmt.Errorf("loopback address")
	}
	if ip.IsPrivate() {
		return fmt.Errorf("private/internal IP")
	}
	if ip.IsLinkLocalUnicast() {
		return fmt.Errorf("link-local address")
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("unspecified address (0.0.0.0)")
	}
	if ip.Equal(net.IPv4(169, 254, 169, 254)) {
		return fmt.Errorf("cloud metadata endpoint")
	}
	return nil
}

func runWebhook(ctx context.Context, spec core.HookSpec, payload []byte) (Result, error) {
	if err := validateWebhookURL(spec.URL); err != nil {
		return Result{Hook: spec.Name, Error: err.Error()}, nil
	}

	maxRetries := spec.Retries
	if maxRetries <= 0 {
		maxRetries = 2
	}

	start := time.Now()
	var lastErr string

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			delay := time.Duration(attempt) * time.Second
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return Result{Hook: spec.Name, Error: ctx.Err().Error(), Elapsed: time.Since(start)}, nil
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, spec.URL, bytes.NewReader(payload))
		if err != nil {
			return Result{Hook: spec.Name}, fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "thresher-hook/1.0")

		resp, err := webhookClient.Do(req)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return Result{Hook: spec.Name, Success: true, Elapsed: time.Since(start)}, nil
		}
		if resp.StatusCode >= 500 || resp.StatusCode == 429 {
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
			continue
		}
		return Result{
			Hook:    spec.Name,
			Success: false,
			Error:   fmt.Sprintf("HTTP %d", resp.StatusCode),
			Elapsed: time.Since(start),
		}, nil
	}

	return Result{
		Hook:    spec.Name,
		Success: false,
		Error:   fmt.Sprintf("failed after %d retries: %s", maxRetries, lastErr),
		Elapsed: time.Since(start),
	}, nil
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
