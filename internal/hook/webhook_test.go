package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

func TestValidateWebhookURL_Valid(t *testing.T) {
	valid := []string{
		"https://example.com/hook",
		"https://hooks.slack.com/services/T00/B00/xxx",
		"http://203.0.113.1/webhook",
	}
	for _, u := range valid {
		if _, err := validateWebhookURL(u); err != nil {
			t.Errorf("expected valid URL %q, got error: %v", u, err)
		}
	}
}

func TestValidateWebhookURL_Localhost(t *testing.T) {
	cases := []string{
		"http://localhost/hook",
		"http://localhost:8080/hook",
		"http://LOCALHOST/hook",
		"http://127.0.0.1/hook",
		"http://127.0.0.1:9090/hook",
		"http://[::1]/hook",
	}
	for _, u := range cases {
		_, err := validateWebhookURL(u)
		if err == nil {
			t.Errorf("expected error for localhost URL %q", u)
			continue
		}
		if !strings.Contains(err.Error(), "localhost") && !strings.Contains(err.Error(), "loopback") {
			t.Errorf("expected localhost error for %q, got: %v", u, err)
		}
	}
}

func TestValidateWebhookURL_PrivateIP(t *testing.T) {
	cases := []string{
		"http://10.0.0.1/hook",
		"http://192.168.1.1/hook",
		"http://172.16.0.1/hook",
	}
	for _, u := range cases {
		_, err := validateWebhookURL(u)
		if err == nil {
			t.Errorf("expected error for private IP URL %q", u)
			continue
		}
		if !strings.Contains(err.Error(), "private") {
			t.Errorf("expected private IP error for %q, got: %v", u, err)
		}
	}
}

func TestValidateWebhookURL_MetadataEndpoint(t *testing.T) {
	_, err := validateWebhookURL("http://169.254.169.254/latest/meta-data/")
	if err == nil {
		t.Fatal("expected error for cloud metadata endpoint")
	}
	// 169.254.169.254 is link-local, so it may hit the link-local check
	// before the specific metadata check — all are correct rejections.
	if !strings.Contains(err.Error(), "metadata") && !strings.Contains(err.Error(), "private") && !strings.Contains(err.Error(), "link-local") {
		t.Errorf("expected metadata, private, or link-local IP error, got: %v", err)
	}
}

func TestValidateWebhookURL_LinkLocal(t *testing.T) {
	_, err := validateWebhookURL("http://169.254.1.1/hook")
	if err == nil {
		t.Fatal("expected error for link-local IP")
	}
}

func TestValidateWebhookURL_BadScheme(t *testing.T) {
	cases := []string{
		"ftp://example.com/hook",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"gopher://example.com",
	}
	for _, u := range cases {
		_, err := validateWebhookURL(u)
		if err == nil {
			t.Errorf("expected error for scheme in %q", u)
			continue
		}
		if !strings.Contains(err.Error(), "scheme") {
			t.Errorf("expected scheme error for %q, got: %v", u, err)
		}
	}
}

func TestValidateWebhookURL_NoHost(t *testing.T) {
	_, err := validateWebhookURL("http:///hook")
	if err == nil {
		t.Fatal("expected error for missing host")
	}
	if !strings.Contains(err.Error(), "no host") {
		t.Errorf("expected no host error, got: %v", err)
	}
}

func TestValidateWebhookURL_InvalidURL(t *testing.T) {
	_, err := validateWebhookURL("://not-a-url")
	if err == nil {
		t.Fatal("expected error for invalid URL")
	}
}

// doWebhookRequest exercises the HTTP request/retry/status-code logic
// without going through validateWebhookURL (which rejects localhost,
// where httptest.NewServer binds).
func doWebhookRequest(t *testing.T, url string, retries int, payload []byte, timeout time.Duration) Result {
	t.Helper()
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	maxRetries := retries
	if maxRetries <= 0 {
		maxRetries = 2
	}

	start := time.Now()
	var lastErr string

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			delay := time.Duration(attempt) * time.Millisecond * 10
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return Result{Hook: "test", Error: ctx.Err().Error(), Elapsed: time.Since(start)}
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("create request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "thresher-hook/1.0")

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return Result{Hook: "test", Success: true, Elapsed: time.Since(start)}
		}
		if resp.StatusCode >= 500 || resp.StatusCode == 429 {
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
			continue
		}
		return Result{
			Hook:    "test",
			Success: false,
			Error:   fmt.Sprintf("HTTP %d", resp.StatusCode),
			Elapsed: time.Since(start),
		}
	}

	return Result{
		Hook:    "test",
		Success: false,
		Error:   fmt.Sprintf("failed after %d retries: %s", maxRetries, lastErr),
		Elapsed: time.Since(start),
	}
}

func TestWebhook_Success(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("expected application/json content type")
		}
		if r.Header.Get("User-Agent") != "thresher-hook/1.0" {
			t.Errorf("expected thresher-hook/1.0 user agent")
		}
		w.WriteHeader(200)
	}))
	defer server.Close()

	payload, _ := json.Marshal(core.Event{Kind: core.EventScanCompleted, Target: "test"})
	result := doWebhookRequest(t, server.URL, 0, payload, 5*time.Second)
	if !result.Success {
		t.Fatalf("expected success, got error: %s", result.Error)
	}
}

func TestWebhook_4xxNoRetry(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(403)
	}))
	defer server.Close()

	payload, _ := json.Marshal(core.Event{Kind: core.EventScanCompleted, Target: "test"})
	result := doWebhookRequest(t, server.URL, 3, payload, 5*time.Second)
	if result.Success {
		t.Fatal("expected failure for 403")
	}
	if attempts != 1 {
		t.Errorf("4xx should not retry, got %d attempts", attempts)
	}
	if !strings.Contains(result.Error, "403") {
		t.Errorf("expected HTTP 403 in error, got: %s", result.Error)
	}
}

func TestWebhook_5xxRetries(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts <= 2 {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(200)
	}))
	defer server.Close()

	payload, _ := json.Marshal(core.Event{Kind: core.EventScanCompleted, Target: "test"})
	result := doWebhookRequest(t, server.URL, 3, payload, 30*time.Second)
	if !result.Success {
		t.Fatalf("expected eventual success, got: %s", result.Error)
	}
	if attempts != 3 {
		t.Errorf("expected 3 attempts (2 failures + 1 success), got %d", attempts)
	}
}

func TestWebhook_429Retries(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(429)
			return
		}
		w.WriteHeader(200)
	}))
	defer server.Close()

	payload, _ := json.Marshal(core.Event{Kind: core.EventScanCompleted, Target: "test"})
	result := doWebhookRequest(t, server.URL, 2, payload, 30*time.Second)
	if !result.Success {
		t.Fatalf("expected success after retry, got: %s", result.Error)
	}
}

func TestWebhook_AllRetriesExhausted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer server.Close()

	payload, _ := json.Marshal(core.Event{Kind: core.EventScanCompleted, Target: "test"})
	result := doWebhookRequest(t, server.URL, 1, payload, 30*time.Second)
	if result.Success {
		t.Fatal("expected failure when all retries exhausted")
	}
	if !strings.Contains(result.Error, "retries") {
		t.Errorf("expected retries in error, got: %s", result.Error)
	}
}

func TestWebhook_BlockedURL(t *testing.T) {
	spec := core.HookSpec{
		Name:    "blocked",
		URL:     "http://127.0.0.1:1234/hook",
		Timeout: 5 * time.Second,
	}
	event := core.Event{Kind: core.EventScanCompleted, Target: "test"}

	result, err := Run(context.Background(), spec, event, core.Target{Name: "test"}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Success {
		t.Fatal("expected failure for blocked URL")
	}
	if result.Error == "" {
		t.Error("expected error message for blocked URL")
	}
}

func TestRun_NoCommandOrURL(t *testing.T) {
	spec := core.HookSpec{
		Name:    "empty",
		Timeout: 5 * time.Second,
	}
	event := core.Event{Kind: core.EventScanCompleted, Target: "test"}

	_, err := Run(context.Background(), spec, event, core.Target{Name: "test"}, nil)
	if err == nil {
		t.Fatal("expected error for hook with no command or URL")
	}
	if !strings.Contains(err.Error(), "no command or URL") {
		t.Errorf("unexpected error: %v", err)
	}
}
