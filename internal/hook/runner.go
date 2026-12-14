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
	"github.com/opensecbench/thresher/internal/protocol"
)

const defaultHookTimeout = 30 * time.Second

type Result struct {
	Hook     string
	Success  bool
	Error    string
	Elapsed  time.Duration
	Findings []core.Finding
	Usage    core.Usage
}

func Run(ctx context.Context, spec core.HookSpec, event core.Event, target core.Target, sensitive map[string]bool) (Result, error) {
	input := protocol.ExecInput{
		Version: "1",
		Context: protocol.ContextHook,
		Target:  target,
		Config:  spec.Config,
		Event:   &event,
	}

	filtered := filterEvent(event, sensitive)
	input.Event = &filtered

	payload, err := json.Marshal(input)
	if err != nil {
		return Result{Hook: spec.Name}, fmt.Errorf("marshal hook input: %w", err)
	}

	timeout := spec.Timeout
	if timeout == 0 {
		timeout = defaultHookTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if spec.Command != "" {
		return runExec(ctx, spec, event, payload, sensitive)
	}
	if spec.URL != "" {
		return runWebhook(ctx, spec, payload)
	}
	return Result{Hook: spec.Name}, fmt.Errorf("hook %q: no command or URL", spec.Name)
}

func runExec(ctx context.Context, spec core.HookSpec, event core.Event, payload []byte, sensitive map[string]bool) (Result, error) {
	start := time.Now()

	cmd := exec.CommandContext(ctx, "sh", "-c", spec.Command)
	cmd.Stdin = bytes.NewReader(payload)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	elapsed := time.Since(start)

	exitCode := 0
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			return Result{
				Hook:    spec.Name,
				Success: false,
				Error:   fmt.Sprintf("%v: %s", runErr, stderr.String()),
				Elapsed: elapsed,
			}, nil
		}
	}

	result := Result{
		Hook:    spec.Name,
		Elapsed: elapsed,
	}

	switch {
	case exitCode == 0:
		result.Success = true
	case exitCode == 1:
		result.Success = false
		result.Error = stderr.String()
	default:
		result.Success = false
		result.Error = fmt.Sprintf("hook exited with code %d: %s", exitCode, stderr.String())
		return result, nil
	}

	// Parse stdout for findings and usage (exit ≥2 discards output above)
	now := time.Now()
	hookSource := core.FormatSource(core.SourceHook, spec.Name)
	moduleSensitive := sensitive[event.Module]

	parseErr := protocol.ParseNDJSON(&stdout, protocol.FilteredHandler(protocol.ContextHook, func(msg protocol.OutputMessage) error {
		switch msg.Type {
		case protocol.MsgFinding:
			if msg.Finding != nil {
				f := *msg.Finding
				f.Source = hookSource
				if f.Status == "" {
					f.Status = core.FindingOpen
				}
				f.FirstSeen = now
				f.LastSeen = now
				if f.Metadata == nil {
					f.Metadata = map[string]any{}
				}
				f.Metadata["hook"] = spec.Name
				f.Metadata["trigger_event"] = string(event.Kind)
				if moduleSensitive {
					f.Metadata["sensitivity"] = "high"
				}
				result.Findings = append(result.Findings, f)
			}
		case protocol.MsgUsage:
			if msg.Usage != nil {
				result.Usage.InputTokens += msg.Usage.InputTokens
				result.Usage.OutputTokens += msg.Usage.OutputTokens
				result.Usage.TotalTokens += msg.Usage.TotalTokens
				result.Usage.Cost += msg.Usage.Cost
				if msg.Usage.Model != "" {
					result.Usage.Model = msg.Usage.Model
				}
			}
		}
		return nil
	}))
	if parseErr != nil {
		result.Findings = nil
		result.Error = fmt.Sprintf("parse hook output: %v", parseErr)
		result.Success = false
	}

	return result, nil
}

var webhookClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		DialContext: safeDialContext,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip != nil {
			if err := checkIP(ip); err != nil {
				return nil, fmt.Errorf("webhook blocked: %s resolves to %s: %w", host, ipStr, err)
			}
		}
	}
	var dialer net.Dialer
	for _, ipStr := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ipStr, port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, fmt.Errorf("webhook: all addresses for %s failed", host)
}

func validateWebhookURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("webhook URL must use http or https scheme, got %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("webhook URL has no host")
	}
	if strings.EqualFold(host, "localhost") {
		return "", fmt.Errorf("webhook URL must not target localhost")
	}

	ips, err := net.LookupHost(host)
	if err != nil {
		return "", fmt.Errorf("webhook URL: cannot resolve host %q: %w", host, err)
	}
	var validIP string
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if err := checkIP(ip); err != nil {
			return "", fmt.Errorf("webhook URL resolves to blocked address %s: %w", ipStr, err)
		}
		if validIP == "" {
			validIP = ipStr
		}
	}
	if validIP == "" {
		return "", fmt.Errorf("webhook URL: no valid IP addresses for host %q", host)
	}

	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	pinned := *u
	pinned.Host = net.JoinHostPort(validIP, port)
	return pinned.String(), nil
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
	pinnedURL, err := validateWebhookURL(spec.URL)
	if err != nil {
		return Result{Hook: spec.Name, Error: err.Error()}, nil
	}

	origURL, _ := url.Parse(spec.URL)
	origHost := origURL.Host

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

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, pinnedURL, bytes.NewReader(payload))
		if err != nil {
			return Result{Hook: spec.Name}, fmt.Errorf("create request: %w", err)
		}
		req.Host = origHost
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
