package hook

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateWebhookURL_DNSBypass(t *testing.T) {
	// Before fix: net.ParseIP returns nil for hostnames, skipping all IP guards.
	// A DNS name that could resolve to a private IP should be rejected.
	err := validateWebhookURL("http://internal.corp:8080/hook")
	if err == nil {
		t.Fatal("DNS name should be rejected — hostname bypasses all IP-range guards")
	}
}

func TestValidateWebhookURL_ZeroIP(t *testing.T) {
	// 0.0.0.0 routes to loopback on Linux but isn't caught by
	// IsLoopback, IsPrivate, or IsLinkLocalUnicast.
	err := validateWebhookURL("http://0.0.0.0:8080/hook")
	if err == nil {
		t.Fatal("0.0.0.0 should be rejected (unspecified address routes to loopback)")
	}
}

func TestValidateWebhookURL_IPv6Mapped(t *testing.T) {
	// IPv4-mapped IPv6 addresses should also be checked.
	err := validateWebhookURL("http://[::ffff:127.0.0.1]:8080/hook")
	if err == nil {
		t.Fatal("IPv4-mapped IPv6 loopback should be rejected")
	}
}

func TestWebhookClient_NoRedirect(t *testing.T) {
	// After fix: the webhook HTTP client should refuse to follow redirects.
	// A 307 redirect to an internal IP would bypass validation.
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("redirect was followed — webhook client should not follow redirects")
	}))
	defer redirectTarget.Close()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	// Use the package-level webhook client directly (after fix it should exist)
	req, _ := http.NewRequest(http.MethodPost, server.URL, nil)
	resp, err := webhookClient.Do(req)
	if err == nil && resp != nil {
		if resp.StatusCode == http.StatusOK {
			t.Fatal("redirect was followed to target — client should stop at redirect")
		}
		resp.Body.Close()
	}
}
