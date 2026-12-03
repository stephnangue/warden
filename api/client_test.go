package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-cleanhttp"
	"golang.org/x/time/rate"
)

func TestDefaultConfig(t *testing.T) {
	t.Run("returns valid config with defaults", func(t *testing.T) {
		// Save and clear environment variables that might affect the test
		oldAddr := os.Getenv(EnvWardenAddress)
		defer func() {
			if oldAddr != "" {
				os.Setenv(EnvWardenAddress, oldAddr)
			} else {
				os.Unsetenv(EnvWardenAddress)
			}
		}()
		os.Unsetenv(EnvWardenAddress)

		config := DefaultConfig()

		if config == nil {
			t.Fatal("DefaultConfig returned nil")
		}

		if config.Address != "http://127.0.0.1:8400" {
			t.Errorf("expected default address http://127.0.0.1:8400, got %s", config.Address)
		}

		if config.HttpClient == nil {
			t.Error("HttpClient should not be nil")
		}

		if config.Timeout != time.Second*60 {
			t.Errorf("expected timeout 60s, got %v", config.Timeout)
		}

		if config.MinRetryWait != time.Millisecond*1000 {
			t.Errorf("expected MinRetryWait 1000ms, got %v", config.MinRetryWait)
		}

		if config.MaxRetryWait != time.Millisecond*1500 {
			t.Errorf("expected MaxRetryWait 1500ms, got %v", config.MaxRetryWait)
		}

		if config.MaxRetries != 2 {
			t.Errorf("expected MaxRetries 2, got %d", config.MaxRetries)
		}

		if config.Backoff == nil {
			t.Error("Backoff should not be nil")
		}

		if config.Error != nil {
			t.Errorf("unexpected error in config: %v", config.Error)
		}
	})

	t.Run("sets TLS minimum version to 1.2", func(t *testing.T) {
		config := DefaultConfig()
		transport := config.HttpClient.Transport.(*http.Transport)

		if transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
			t.Errorf("expected TLS 1.2, got version %d", transport.TLSClientConfig.MinVersion)
		}
	})

	t.Run("configures redirect handling", func(t *testing.T) {
		config := DefaultConfig()

		// Test that CheckRedirect returns ErrUseLastResponse
		req := &http.Request{}
		err := config.HttpClient.CheckRedirect(req, nil)

		if err != http.ErrUseLastResponse {
			t.Errorf("expected ErrUseLastResponse, got %v", err)
		}
	})
}

func TestConfig_ConfigureTLS(t *testing.T) {
	t.Run("sets insecure skip verify", func(t *testing.T) {
		config := DefaultConfig()
		tlsConfig := &TLSConfig{
			Insecure: true,
		}

		err := config.ConfigureTLS(tlsConfig)
		if err != nil {
			t.Fatalf("ConfigureTLS failed: %v", err)
		}

		transport := config.HttpClient.Transport.(*http.Transport)
		if !transport.TLSClientConfig.InsecureSkipVerify {
			t.Error("expected InsecureSkipVerify to be true")
		}
	})

	t.Run("sets TLS server name", func(t *testing.T) {
		config := DefaultConfig()
		tlsConfig := &TLSConfig{
			TLSServerName: "example.com",
		}

		err := config.ConfigureTLS(tlsConfig)
		if err != nil {
			t.Fatalf("ConfigureTLS failed: %v", err)
		}

		transport := config.HttpClient.Transport.(*http.Transport)
		if transport.TLSClientConfig.ServerName != "example.com" {
			t.Errorf("expected ServerName example.com, got %s", transport.TLSClientConfig.ServerName)
		}
	})

	t.Run("requires both client cert and key", func(t *testing.T) {
		config := DefaultConfig()

		// Only cert, no key
		tlsConfig := &TLSConfig{
			ClientCert: "/path/to/cert",
		}

		err := config.ConfigureTLS(tlsConfig)
		if err == nil {
			t.Error("expected error when only cert is provided")
		}
		if !strings.Contains(err.Error(), "both client cert and client key must be provided") {
			t.Errorf("unexpected error message: %v", err)
		}

		// Only key, no cert
		tlsConfig = &TLSConfig{
			ClientKey: "/path/to/key",
		}

		err = config.ConfigureTLS(tlsConfig)
		if err == nil {
			t.Error("expected error when only key is provided")
		}
	})
}

func TestConfig_TLSConfig(t *testing.T) {
	config := DefaultConfig()
	tlsConfig := &TLSConfig{
		TLSServerName: "test.example.com",
		Insecure:      true,
	}

	err := config.ConfigureTLS(tlsConfig)
	if err != nil {
		t.Fatalf("ConfigureTLS failed: %v", err)
	}

	clonedTLS := config.TLSConfig()
	if clonedTLS == nil {
		t.Fatal("TLSConfig returned nil")
	}

	if clonedTLS.ServerName != "test.example.com" {
		t.Errorf("expected ServerName test.example.com, got %s", clonedTLS.ServerName)
	}

	if !clonedTLS.InsecureSkipVerify {
		t.Error("expected InsecureSkipVerify to be true")
	}
}

func TestConfig_ParseAddress(t *testing.T) {
	t.Run("parses standard HTTP address", func(t *testing.T) {
		config := DefaultConfig()
		addr := "http://example.com:8080"

		u, err := config.ParseAddress(addr)
		if err != nil {
			t.Fatalf("ParseAddress failed: %v", err)
		}

		if u.Scheme != "http" {
			t.Errorf("expected scheme http, got %s", u.Scheme)
		}

		if u.Host != "example.com:8080" {
			t.Errorf("expected host example.com:8080, got %s", u.Host)
		}

		if config.Address != addr {
			t.Errorf("expected Address to be set to %s, got %s", addr, config.Address)
		}
	})

	t.Run("parses HTTPS address", func(t *testing.T) {
		config := DefaultConfig()
		addr := "https://secure.example.com"

		u, err := config.ParseAddress(addr)
		if err != nil {
			t.Fatalf("ParseAddress failed: %v", err)
		}

		if u.Scheme != "https" {
			t.Errorf("expected scheme https, got %s", u.Scheme)
		}
	})

	t.Run("handles unix socket address", func(t *testing.T) {
		config := DefaultConfig()
		addr := "unix:///var/run/warden.sock"

		u, err := config.ParseAddress(addr)
		if err != nil {
			t.Fatalf("ParseAddress failed: %v", err)
		}

		// Unix socket should be converted to http://localhost
		if u.Scheme != "http" {
			t.Errorf("expected scheme http for unix socket, got %s", u.Scheme)
		}

		if u.Host != "localhost" {
			t.Errorf("expected host localhost for unix socket, got %s", u.Host)
		}
	})

	t.Run("returns error for invalid address", func(t *testing.T) {
		config := DefaultConfig()
		addr := "://invalid"

		_, err := config.ParseAddress(addr)
		if err == nil {
			t.Error("expected error for invalid address")
		}
	})
}

func TestParseRateLimit(t *testing.T) {
	tests := []struct {
		name          string
		input         string
		expectedRate  float64
		expectedBurst int
		expectError   bool
	}{
		{
			name:          "rate and burst",
			input:         "10.5:20",
			expectedRate:  10.5,
			expectedBurst: 20,
			expectError:   false,
		},
		{
			name:          "rate only",
			input:         "15.0",
			expectedRate:  15.0,
			expectedBurst: 15,
			expectError:   false,
		},
		{
			name:          "integer rate",
			input:         "100",
			expectedRate:  100.0,
			expectedBurst: 100,
			expectError:   false,
		},
		{
			name:        "invalid format",
			input:       "invalid",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rate, burst, err := parseRateLimit(tt.input)

			if tt.expectError {
				if err == nil {
					t.Error("expected error but got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if rate != tt.expectedRate {
				t.Errorf("expected rate %f, got %f", tt.expectedRate, rate)
			}

			if burst != tt.expectedBurst {
				t.Errorf("expected burst %d, got %d", tt.expectedBurst, burst)
			}
		})
	}
}

func TestNewClient(t *testing.T) {
	t.Run("creates client with default config", func(t *testing.T) {
		client, err := NewClient(nil)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		if client == nil {
			t.Fatal("NewClient returned nil")
		}

		if client.config == nil {
			t.Error("client config should not be nil")
		}

		if client.addr == nil {
			t.Error("client addr should not be nil")
		}
	})

	t.Run("creates client with custom config", func(t *testing.T) {
		config := &Config{
			Address:      "http://custom.example.com",
			HttpClient:   cleanhttp.DefaultPooledClient(),
			MaxRetries:   5,
			MinRetryWait: time.Second * 2,
			MaxRetryWait: time.Second * 10,
		}

		client, err := NewClient(config)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		if client.config.MaxRetries != 5 {
			t.Errorf("expected MaxRetries 5, got %d", client.config.MaxRetries)
		}

		if client.Address() != "http://custom.example.com" {
			t.Errorf("expected address http://custom.example.com, got %s", client.Address())
		}
	})

	t.Run("uses defaults for zero values", func(t *testing.T) {
		config := &Config{
			Address:    "http://test.example.com",
			HttpClient: cleanhttp.DefaultPooledClient(),
			// MinRetryWait and MaxRetryWait are zero
		}

		client, err := NewClient(config)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		// Should use default retry waits
		if client.config.MinRetryWait == 0 {
			t.Error("MinRetryWait should have default value")
		}

		if client.config.MaxRetryWait == 0 {
			t.Error("MaxRetryWait should have default value")
		}
	})

	t.Run("returns error for invalid address", func(t *testing.T) {
		config := &Config{
			Address:    "://invalid",
			HttpClient: cleanhttp.DefaultPooledClient(),
		}

		_, err := NewClient(config)
		if err == nil {
			t.Error("expected error for invalid address")
		}
	})
}

func TestClient_SetAddress(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	newAddr := "http://newserver.example.com:9000"
	err = client.SetAddress(newAddr)
	if err != nil {
		t.Fatalf("SetAddress failed: %v", err)
	}

	if client.Address() != newAddr {
		t.Errorf("expected address %s, got %s", newAddr, client.Address())
	}
}

func TestClient_Address(t *testing.T) {
	config := &Config{
		Address:    "http://test.example.com:8200",
		HttpClient: cleanhttp.DefaultPooledClient(),
	}

	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	addr := client.Address()
	if addr != "http://test.example.com:8200" {
		t.Errorf("expected address http://test.example.com:8200, got %s", addr)
	}
}

func TestClient_TokenMethods(t *testing.T) {
	// Save and clear WARDEN_TOKEN environment variable
	oldToken := os.Getenv(EnvWardenToken)
	defer func() {
		if oldToken != "" {
			os.Setenv(EnvWardenToken, oldToken)
		} else {
			os.Unsetenv(EnvWardenToken)
		}
	}()
	os.Unsetenv(EnvWardenToken)

	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// Initially should be empty
	if client.Token() != "" {
		t.Error("expected empty token initially")
	}

	// Set token
	testToken := "test-token-12345"
	client.SetToken(testToken)
	if client.Token() != testToken {
		t.Errorf("expected token %s, got %s", testToken, client.Token())
	}

	// Clear token
	client.ClearToken()
	if client.Token() != "" {
		t.Error("expected empty token after ClearToken")
	}
}

func TestClient_SetLimiter(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	rateLimit := 10.0
	burst := 20

	client.SetLimiter(rateLimit, burst)

	limiter := client.Limiter()
	if limiter == nil {
		t.Fatal("expected limiter to be set")
	}

	if limiter.Limit() != rate.Limit(rateLimit) {
		t.Errorf("expected rate limit %f, got %f", rateLimit, limiter.Limit())
	}

	if limiter.Burst() != burst {
		t.Errorf("expected burst %d, got %d", burst, limiter.Burst())
	}
}

func TestClient_RetryWaitMethods(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// Test MinRetryWait
	newMinWait := time.Second * 5
	client.SetMinRetryWait(newMinWait)
	if client.MinRetryWait() != newMinWait {
		t.Errorf("expected MinRetryWait %v, got %v", newMinWait, client.MinRetryWait())
	}

	// Test MaxRetryWait
	newMaxWait := time.Second * 30
	client.SetMaxRetryWait(newMaxWait)
	if client.MaxRetryWait() != newMaxWait {
		t.Errorf("expected MaxRetryWait %v, got %v", newMaxWait, client.MaxRetryWait())
	}
}

func TestClient_MaxRetries(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	newMaxRetries := 10
	client.SetMaxRetries(newMaxRetries)
	if client.MaxRetries() != newMaxRetries {
		t.Errorf("expected MaxRetries %d, got %d", newMaxRetries, client.MaxRetries())
	}
}

func TestClient_MaxIdleConnections(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	newMaxIdle := 50
	client.SetMaxIdleConnections(newMaxIdle)
	if client.MaxIdleConnections() != newMaxIdle {
		t.Errorf("expected MaxIdleConnections %d, got %d", newMaxIdle, client.MaxIdleConnections())
	}
}

func TestClient_DisableKeepAlives(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// Initially should be false
	if client.DisableKeepAlives() {
		t.Error("expected DisableKeepAlives to be false initially")
	}

	// Set to true
	client.SetDisableKeepAlives(true)
	if !client.DisableKeepAlives() {
		t.Error("expected DisableKeepAlives to be true")
	}

	// Set back to false
	client.SetDisableKeepAlives(false)
	if client.DisableKeepAlives() {
		t.Error("expected DisableKeepAlives to be false")
	}
}

func TestClient_SRVLookup(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// Initially should be false
	if client.SRVLookup() {
		t.Error("expected SRVLookup to be false initially")
	}

	// Set to true
	client.SetSRVLookup(true)
	if !client.SRVLookup() {
		t.Error("expected SRVLookup to be true")
	}
}

func TestClient_CheckRetry(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	customCheckRetry := func(ctx context.Context, resp *http.Response, err error) (bool, error) {
		return false, nil
	}

	client.SetCheckRetry(customCheckRetry)

	retrieved := client.CheckRetry()
	if retrieved == nil {
		t.Error("expected CheckRetry to be set")
	}
}

func TestClient_ClientTimeout(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	newTimeout := time.Minute * 5
	client.SetClientTimeout(newTimeout)
	if client.ClientTimeout() != newTimeout {
		t.Errorf("expected ClientTimeout %v, got %v", newTimeout, client.ClientTimeout())
	}
}

func TestClient_OutputCurlString(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// Initially should be false
	if client.OutputCurlString() {
		t.Error("expected OutputCurlString to be false initially")
	}

	// Set to true
	client.SetOutputCurlString(true)
	if !client.OutputCurlString() {
		t.Error("expected OutputCurlString to be true")
	}
}

func TestClient_OutputPolicy(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// Initially should be false
	if client.OutputPolicy() {
		t.Error("expected OutputPolicy to be false initially")
	}

	// Set to true
	client.SetOutputPolicy(true)
	if !client.OutputPolicy() {
		t.Error("expected OutputPolicy to be true")
	}
}

func TestClient_SetBackoff(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	customBackoff := func(min, max time.Duration, attemptNum int, resp *http.Response) time.Duration {
		return time.Second
	}

	client.SetBackoff(customBackoff)
	// No direct getter, but we verify it doesn't panic
}

func TestClient_SetLogger(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// Create a mock logger
	mockLogger := &mockLeveledLogger{}
	client.SetLogger(mockLogger)
	// No direct getter, but we verify it doesn't panic
}

func TestClient_NewRequest(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	client.SetToken("test-token")

	t.Run("creates request with correct method and path", func(t *testing.T) {
		req := client.NewRequest("GET", "/v1/secret/data/myapp")

		if req.Method != "GET" {
			t.Errorf("expected method GET, got %s", req.Method)
		}

		if !strings.Contains(req.URL.Path, "/v1/secret/data/myapp") {
			t.Errorf("expected path to contain /v1/secret/data/myapp, got %s", req.URL.Path)
		}

		if req.ClientToken != "test-token" {
			t.Errorf("expected token test-token, got %s", req.ClientToken)
		}

		if req.Params == nil {
			t.Error("expected Params to be initialized")
		}
	})

	t.Run("creates POST request", func(t *testing.T) {
		req := client.NewRequest("POST", "/v1/auth/login")

		if req.Method != "POST" {
			t.Errorf("expected method POST, got %s", req.Method)
		}
	})
}

func TestDefaultRetryPolicy(t *testing.T) {
	ctx := context.Background()

	t.Run("retries on 412 status", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: 412,
		}

		retry, err := DefaultRetryPolicy(ctx, resp, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !retry {
			t.Error("expected retry to be true for 412 status")
		}
	})

	t.Run("retries on 500 status", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: 500,
		}

		retry, err := DefaultRetryPolicy(ctx, resp, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !retry {
			t.Error("expected retry to be true for 500 status")
		}
	})

	t.Run("does not retry on 200 status", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: 200,
		}

		retry, err := DefaultRetryPolicy(ctx, resp, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if retry {
			t.Error("expected retry to be false for 200 status")
		}
	})

	t.Run("does not retry on 404 status", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: 404,
		}

		retry, err := DefaultRetryPolicy(ctx, resp, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if retry {
			t.Error("expected retry to be false for 404 status")
		}
	})

	// 429/501/503 on /v1/sys/health are deterministic operational states
	// (standby / uninitialized / sealed). Retrying just delays the answer.
	t.Run("does not retry health operational states", func(t *testing.T) {
		for _, code := range []int{429, 501, 503} {
			req, _ := http.NewRequest(http.MethodGet, "http://example.com/v1/sys/health", nil)
			resp := &http.Response{
				StatusCode: code,
				Request:    req,
			}
			retry, err := DefaultRetryPolicy(ctx, resp, nil)
			if err != nil {
				t.Fatalf("unexpected error for code %d: %v", code, err)
			}
			if retry {
				t.Errorf("expected retry=false for /v1/sys/health %d, got true", code)
			}
		}
	})

	// The health no-retry exemption MUST be path-scoped: 503 on a different
	// URL still follows the default-policy (retry 5xx).
	t.Run("503 on non-health path still retries", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, "http://example.com/v1/sys/seal-status", nil)
		resp := &http.Response{
			StatusCode: 503,
			Request:    req,
		}
		retry, err := DefaultRetryPolicy(ctx, resp, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !retry {
			t.Error("expected retry=true for 503 on /v1/sys/seal-status, got false")
		}
	})
}

func TestClient_RawRequestWithContext(t *testing.T) {
	t.Run("handles successful request", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"data": "success"}`))
		}))
		defer server.Close()

		config := DefaultConfig()
		config.Address = server.URL

		client, err := NewClient(config)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		req := client.NewRequest("GET", "/test")
		ctx := context.Background()

		resp, err := client.rawRequestWithContext(ctx, req)
		if err != nil {
			t.Fatalf("rawRequestWithContext failed: %v", err)
		}

		if resp == nil {
			t.Fatal("expected response, got nil")
		}

		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected status 200, got %d", resp.StatusCode)
		}
	})

	t.Run("handles error response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"errors": ["internal server error"]}`))
		}))
		defer server.Close()

		config := DefaultConfig()
		config.Address = server.URL
		config.MaxRetries = 0 // Disable retries for faster test

		client, err := NewClient(config)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		req := client.NewRequest("GET", "/test")
		ctx := context.Background()

		_, err = client.rawRequestWithContext(ctx, req)
		if err == nil {
			t.Error("expected error for 500 status")
		}
	})

	t.Run("respects context cancellation", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(time.Second * 2)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		config := DefaultConfig()
		config.Address = server.URL

		client, err := NewClient(config)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		req := client.NewRequest("GET", "/test")
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*100)
		defer cancel()

		_, err = client.rawRequestWithContext(ctx, req)
		if err == nil {
			t.Error("expected error due to context timeout")
		}
	})

	t.Run("returns error when OutputCurlString is enabled", func(t *testing.T) {
		config := DefaultConfig()
		client, err := NewClient(config)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		client.SetOutputCurlString(true)

		req := client.NewRequest("GET", "/test")
		ctx := context.Background()

		_, err = client.rawRequestWithContext(ctx, req)
		if err == nil {
			t.Error("expected error when OutputCurlString is enabled")
		}

		if _, ok := err.(*OutputStringError); !ok {
			t.Errorf("expected OutputStringError, got %T", err)
		}
	})
}

func TestClient_WithConfiguredTimeout(t *testing.T) {
	t.Run("applies timeout from config", func(t *testing.T) {
		config := DefaultConfig()
		config.Timeout = time.Second * 5

		client, err := NewClient(config)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		ctx := context.Background()
		newCtx, cancel := client.withConfiguredTimeout(ctx)
		defer cancel()

		deadline, ok := newCtx.Deadline()
		if !ok {
			t.Error("expected context to have deadline")
		}

		if time.Until(deadline) > time.Second*6 {
			t.Error("deadline is too far in the future")
		}
	})

	t.Run("returns original context when timeout is zero", func(t *testing.T) {
		config := DefaultConfig()
		config.Timeout = 0

		client, err := NewClient(config)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		ctx := context.Background()
		newCtx, cancel := client.withConfiguredTimeout(ctx)
		defer cancel()

		_, ok := newCtx.Deadline()
		if ok {
			t.Error("expected context to not have deadline when timeout is 0")
		}
	})
}

func TestConfig_ReadEnvironment(t *testing.T) {
	// Note: ReadWardenVariable returns empty string for WARDEN_ prefixed env vars
	// This test validates that ReadEnvironment doesn't panic and handles missing env vars properly

	t.Run("handles missing environment variables", func(t *testing.T) {
		config := &Config{
			HttpClient: cleanhttp.DefaultPooledClient(),
		}

		// Ensure Transport has TLSClientConfig initialized
		transport := config.HttpClient.Transport.(*http.Transport)
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{}
		}

		err := config.ReadEnvironment()
		if err != nil {
			t.Fatalf("ReadEnvironment failed: %v", err)
		}

		// Should not panic and should complete successfully
	})

	t.Run("initializes TLS config when HttpClient is set", func(t *testing.T) {
		config := &Config{
			HttpClient: cleanhttp.DefaultPooledClient(),
		}

		// Initialize TLSClientConfig like DefaultConfig does
		transport := config.HttpClient.Transport.(*http.Transport)
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}

		err := config.ReadEnvironment()
		if err != nil {
			t.Fatalf("ReadEnvironment failed: %v", err)
		}

		if transport.TLSClientConfig == nil {
			t.Error("expected TLSClientConfig to be initialized")
		}
	})

	t.Run("handles non-WARDEN environment variables", func(t *testing.T) {
		// Set a non-WARDEN prefixed variable
		os.Setenv("TEST_VAR", "test_value")
		defer os.Unsetenv("TEST_VAR")

		config := &Config{
			HttpClient: cleanhttp.DefaultPooledClient(),
		}

		err := config.ReadEnvironment()
		if err != nil {
			t.Fatalf("ReadEnvironment failed: %v", err)
		}
	})
}

// Mock logger for testing
type mockLeveledLogger struct{}

func (m *mockLeveledLogger) Error(msg string, keysAndValues ...interface{}) {}
func (m *mockLeveledLogger) Info(msg string, keysAndValues ...interface{})  {}
func (m *mockLeveledLogger) Debug(msg string, keysAndValues ...interface{}) {}
func (m *mockLeveledLogger) Warn(msg string, keysAndValues ...interface{})  {}

func TestClient_ConcurrentAccess(t *testing.T) {
	// Test thread safety of client methods
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	done := make(chan bool)

	// Concurrent reads
	for i := 0; i < 10; i++ {
		go func() {
			_ = client.Address()
			_ = client.Token()
			_ = client.MaxRetries()
			_ = client.ClientTimeout()
			done <- true
		}()
	}

	// Concurrent writes
	for i := 0; i < 10; i++ {
		go func(i int) {
			client.SetToken(fmt.Sprintf("token-%d", i))
			client.SetMaxRetries(i)
			client.SetClientTimeout(time.Second * time.Duration(i))
			done <- true
		}(i)
	}

	// Wait for all goroutines
	for i := 0; i < 20; i++ {
		<-done
	}
}

func TestClient_NewRequestWithURLParsing(t *testing.T) {
	client, err := NewClient(nil)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	t.Run("handles path with query parameters", func(t *testing.T) {
		req := client.NewRequest("GET", "/v1/secret/data/myapp")

		// Add query parameters
		req.Params.Set("version", "2")
		req.Params.Set("format", "json")

		if req.Params.Get("version") != "2" {
			t.Error("expected version parameter to be set")
		}

		if req.Params.Get("format") != "json" {
			t.Error("expected format parameter to be set")
		}
	})

	t.Run("preserves URL scheme and host", func(t *testing.T) {
		customAddr := "https://custom.example.com:8200"
		err := client.SetAddress(customAddr)
		if err != nil {
			t.Fatalf("SetAddress failed: %v", err)
		}

		req := client.NewRequest("POST", "/v1/auth/login")

		parsedURL, err := url.Parse(customAddr)
		if err != nil {
			t.Fatalf("failed to parse custom address: %v", err)
		}

		if req.URL.Scheme != parsedURL.Scheme {
			t.Errorf("expected scheme %s, got %s", parsedURL.Scheme, req.URL.Scheme)
		}

		if req.URL.Host != parsedURL.Host {
			t.Errorf("expected host %s, got %s", parsedURL.Host, req.URL.Host)
		}
	})
}

func TestClient_NamespaceOperations(t *testing.T) {
	config := DefaultConfig()
	client, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}

	// Initially empty
	if ns := client.Namespace(); ns != "" {
		t.Errorf("expected empty namespace, got %q", ns)
	}

	// Set namespace
	client.SetNamespace("prod")
	if ns := client.Namespace(); ns != "prod" {
		t.Errorf("expected prod, got %q", ns)
	}

	// Clear namespace
	client.ClearNamespace()
	if ns := client.Namespace(); ns != "" {
		t.Errorf("expected empty after clear, got %q", ns)
	}
}

func TestClient_WithNamespace(t *testing.T) {
	config := DefaultConfig()
	client, _ := NewClient(config)

	client.SetNamespace("original")

	// WithNamespace creates a copy
	c2 := client.WithNamespace("other")
	if c2.Namespace() != "other" {
		t.Errorf("expected other, got %q", c2.Namespace())
	}

	// Original unchanged
	if client.Namespace() != "original" {
		t.Errorf("expected original unchanged, got %q", client.Namespace())
	}

	// Empty string clears
	c3 := client.WithNamespace("")
	if c3.Namespace() != "" {
		t.Errorf("expected empty, got %q", c3.Namespace())
	}
}

func TestClient_RoleOperations(t *testing.T) {
	config := DefaultConfig()
	client, _ := NewClient(config)

	if r := client.Role(); r != "" {
		t.Errorf("expected empty role, got %q", r)
	}

	client.SetRole("admin")
	if r := client.Role(); r != "admin" {
		t.Errorf("expected admin, got %q", r)
	}

	client.ClearRole()
	if r := client.Role(); r != "" {
		t.Errorf("expected empty after clear, got %q", r)
	}
}

func TestClient_WithRole(t *testing.T) {
	config := DefaultConfig()
	client, _ := NewClient(config)

	client.SetRole("admin")

	c2 := client.WithRole("reader")
	if c2.Role() != "reader" {
		t.Errorf("expected reader, got %q", c2.Role())
	}
	if client.Role() != "admin" {
		t.Errorf("expected admin unchanged, got %q", client.Role())
	}

	c3 := client.WithRole("")
	if c3.Role() != "" {
		t.Errorf("expected empty, got %q", c3.Role())
	}
}

// The auth namespace is set, read and cleared on the client, read from
// WARDEN_AUTH_NAMESPACE, and sent as X-Warden-Auth-Namespace on a request
// with no Warden token and to no gateway, which the server refuses it on.
func TestClient_AuthNamespace(t *testing.T) {
	t.Setenv(EnvWardenAuthNamespace, "/")
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("X-Warden-Auth-Namespace"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	t.Cleanup(srv.Close)
	config := DefaultConfig()
	config.Address = srv.URL
	client, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	if ns := client.AuthNamespace(); ns != "/" {
		t.Errorf("expected / from the environment, got %q", ns)
	}
	send := func() {
		resp, err := client.RawRequestWithContext(context.Background(), client.NewRequest(http.MethodGet, "/v1/sys/providers"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	send()
	client.SetAuthNamespace("acme")
	if ns := client.AuthNamespace(); ns != "acme" {
		t.Errorf("expected acme, got %q", ns)
	}
	send()
	client.ClearAuthNamespace()
	if ns := client.AuthNamespace(); ns != "" {
		t.Errorf("expected empty after clear, got %q", ns)
	}
	send()
	if want := []string{"/", "acme", ""}; !slices.Equal(got, want) {
		t.Errorf("sent %q, want %q", got, want)
	}

	got = nil
	client.SetAuthNamespace("acme")
	for _, path := range []string{"/v1/vault/gateway/v1/secret", "/v1/vault/role/r/gateway/v1/secret"} {
		resp, err := client.RawRequestWithContext(context.Background(), client.NewRequest(http.MethodGet, path))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	client.SetToken("a-ticket")
	send()
	if want := []string{"", "", ""}; !slices.Equal(got, want) {
		t.Errorf("on a gateway and with a token, sent %q, want %q", got, want)
	}
}

func TestClient_ProviderOperations(t *testing.T) {
	config := DefaultConfig()
	client, _ := NewClient(config)

	if p := client.Provider(); p != "" {
		t.Errorf("expected empty provider, got %q", p)
	}

	client.SetProvider("github")
	if p := client.Provider(); p != "github" {
		t.Errorf("expected github, got %q", p)
	}

	client.ClearProvider()
	if p := client.Provider(); p != "" {
		t.Errorf("expected empty after clear, got %q", p)
	}
}

func TestClient_WithProvider(t *testing.T) {
	config := DefaultConfig()
	client, _ := NewClient(config)

	client.SetProvider("github")

	c2 := client.WithProvider("gitlab")
	if c2.Provider() != "gitlab" {
		t.Errorf("expected gitlab, got %q", c2.Provider())
	}
	if client.Provider() != "github" {
		t.Errorf("expected github unchanged, got %q", client.Provider())
	}

	c3 := client.WithProvider("")
	if c3.Provider() != "" {
		t.Errorf("expected empty, got %q", c3.Provider())
	}
}

func TestClient_Headers(t *testing.T) {
	config := DefaultConfig()
	client, _ := NewClient(config)

	// Set headers
	headers := http.Header{"X-Custom": {"val1"}}
	client.SetHeaders(headers)

	got := client.Headers()
	if got.Get("X-Custom") != "val1" {
		t.Errorf("expected val1, got %q", got.Get("X-Custom"))
	}

	// Headers returns a copy
	got.Set("X-Custom", "modified")
	if client.Headers().Get("X-Custom") != "val1" {
		t.Error("expected headers to be a copy")
	}
}

func TestClient_CloneHeaders(t *testing.T) {
	config := DefaultConfig()
	client, _ := NewClient(config)

	if client.CloneHeaders() {
		t.Error("expected CloneHeaders false by default")
	}

	client.SetCloneHeaders(true)
	if !client.CloneHeaders() {
		t.Error("expected CloneHeaders true after setting")
	}
}

func TestClient_Clone(t *testing.T) {
	config := DefaultConfig()
	client, _ := NewClient(config)
	client.SetToken("my-token")

	c2, err := client.Clone()
	if err != nil {
		t.Fatalf("Clone failed: %v", err)
	}
	if c2 == nil {
		t.Fatal("expected non-nil clone")
	}
}

func TestClient_CloneWithHeaders(t *testing.T) {
	config := DefaultConfig()
	client, _ := NewClient(config)
	client.SetHeaders(http.Header{"X-Custom": {"val"}})

	c2, err := client.CloneWithHeaders()
	if err != nil {
		t.Fatalf("CloneWithHeaders failed: %v", err)
	}

	h := c2.Headers()
	if h == nil || h.Get("X-Custom") != "val" {
		t.Errorf("expected cloned headers, got %v", h)
	}
}

func TestClient_RawRequestWithContext_Basic(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"ok":true}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	r := client.NewRequest(http.MethodGet, "/v1/test")
	resp, err := client.RawRequestWithContext(context.Background(), r)
	if err != nil {
		t.Fatalf("RawRequestWithContext failed: %v", err)
	}
	resp.Body.Close()
}

// A redirect comes back as a *RedirectError naming where it points, and is not
// followed, by the default client or by a caller's client with no redirect
// policy of its own: a standby that can't forward a request answers so, and a
// followed redirect would carry the request's credentials elsewhere.
func TestClient_RawRequestWithContext_RedirectIsAnError(t *testing.T) {
	var followed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Add(1)
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	for name, hc := range map[string]*http.Client{
		"default client":             nil,
		"caller's client, no policy": {},
	} {
		t.Run(name, func(t *testing.T) {
			config := DefaultConfig()
			config.Address = server.URL
			if hc != nil {
				config.HttpClient = hc
			}
			client, err := NewClient(config)
			if err != nil {
				t.Fatal(err)
			}
			client.SetToken("t")

			_, err = client.RawRequestWithContext(context.Background(), client.NewRequest(http.MethodPut, "/v1/sys/policies/cbp/p"))
			var re *RedirectError
			if !errors.As(err, &re) {
				t.Fatalf("expected a *RedirectError, got %v", err)
			}
			if re.StatusCode != http.StatusTemporaryRedirect || re.Location != target.URL+"/v1/sys/policies/cbp/p" {
				t.Errorf("got %d to %q", re.StatusCode, re.Location)
			}
			if n := followed.Load(); n != 0 {
				t.Errorf("the redirect was followed %d times", n)
			}
			if hc != nil && hc.CheckRedirect != nil {
				t.Error("the caller's client was changed")
			}
		})
	}
}

// A caller's own redirect policy is kept: NewClient gives the default only to
// a client that has none.
func TestNewClient_KeepsCallersRedirectPolicy(t *testing.T) {
	var followed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Add(1)
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	config.HttpClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	client, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.RawRequestWithContext(context.Background(), client.NewRequest(http.MethodGet, "/v1/sys/mounts"))
	if err != nil {
		t.Fatalf("the caller's policy follows the redirect, got %v", err)
	}
	resp.Body.Close()
	if n := followed.Load(); n != 1 {
		t.Errorf("the redirect was followed %d times, want 1", n)
	}
}

// A signer's error stops the request: nothing goes out unsigned, on the first
// attempt or on a retry.
func TestClient_RawRequestWithContext_SignerErrorSendsNothing(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	boom := errors.New("boom")
	for name, tc := range map[string]struct{ failOn, wantHits int32 }{
		"first attempt": {failOn: 1, wantHits: 0},
		"retry":         {failOn: 2, wantHits: 1},
	} {
		t.Run(name, func(t *testing.T) {
			hits.Store(0)
			config := DefaultConfig()
			config.Address = server.URL
			config.MaxRetries = 1
			config.MinRetryWait, config.MaxRetryWait = time.Millisecond, time.Millisecond
			client, err := NewClient(config)
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			client.SetRequestSigner(func(*http.Request) error {
				if calls.Add(1) == tc.failOn {
					return boom
				}
				return nil
			})

			_, err = client.RawRequestWithContext(context.Background(), client.NewRequest(http.MethodGet, "/v1/sys/mounts"))
			var pe *ProofError
			if !errors.As(err, &pe) || !errors.Is(err, boom) {
				t.Fatalf("expected a *ProofError wrapping the signer's, got %v", err)
			}
			if got := hits.Load(); got != tc.wantHits {
				t.Errorf("the server got %d requests, want %d", got, tc.wantHits)
			}
		})
	}
}

// The With methods copy the client under its lock, so they run beside other
// goroutines' requests and setters. The race detector checks it.
func TestClient_WithMethodsBesideRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	config := DefaultConfig()
	config.Address = server.URL
	client, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	client.SetSession("t0", func(*http.Request) error { return nil })

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 20 {
				ns := fmt.Sprintf("team-%d-%d", i, j)
				c := client.WithNamespace(ns).WithRole("operator").WithProvider("aws")
				if got := c.Namespace(); got != ns {
					t.Errorf("namespace %q, want %q", got, ns)
				}
				resp, err := c.RawRequestWithContext(context.Background(), c.NewRequest(http.MethodGet, "/v1/sys/mounts"))
				if err != nil {
					t.Error(err)
					return
				}
				resp.Body.Close()
				client.SetSession(fmt.Sprintf("t%d", j), nil)
				client.SetRole(fmt.Sprintf("role-%d", j))
				client.SetNamespace(fmt.Sprintf("ns-%d", j))
			}
		}()
	}
	wg.Wait()
}

func TestClient_ReadEnvironment_WardenAddress(t *testing.T) {
	config := DefaultConfig()

	old := os.Getenv(EnvWardenAddress)
	defer func() {
		if old != "" {
			os.Setenv(EnvWardenAddress, old)
		} else {
			os.Unsetenv(EnvWardenAddress)
		}
	}()

	os.Setenv(EnvWardenAddress, "http://custom:9999")
	err := config.ReadEnvironment()
	if err != nil {
		t.Fatalf("ReadEnvironment failed: %v", err)
	}
	if config.Address != "http://custom:9999" {
		t.Errorf("expected http://custom:9999, got %s", config.Address)
	}
}

// connectionVariables classifies every WARDEN_* variable package api names:
// true when ReadConnectionEnvironment reads it, false when it never does.
// TestEnvironmentVariables_Classified fails until a new variable is added here.
var connectionVariables = map[string]bool{
	EnvWardenAddress:       true,
	EnvWardenCACert:        true,
	EnvWardenCACertBytes:   true,
	EnvWardenCAPath:        true,
	EnvWardenClientTimeout: true,
	EnvWardenSRVLookup:     true,
	EnvWardenSkipVerify:    true,
	EnvWardenTLSServerName: true,
	EnvWardenMaxRetries:    true,
	EnvRateLimit:           true,
	EnvHTTPProxy:           true,
	EnvWardenProxyAddr:     true,

	// A credential: ReadEnvironment loads it, ReadConnectionEnvironment never
	// reads it.
	EnvWardenClientCert: false,
	EnvWardenClientKey:  false,

	// Read by NewClient alone, into the client, never into a Config.
	EnvWardenToken:         false,
	EnvWardenNamespace:     false,
	EnvWardenRole:          false,
	EnvWardenAuthNamespace: false,
}

// brokenEnvironment gives every variable in connectionVariables a value that
// fails to parse or to load, or that a request would show, wherever it is read.
var brokenEnvironment = map[string]string{
	EnvWardenAddress:       "http://env.invalid:8400",
	EnvWardenCACert:        "/nonexistent/ca.pem",
	EnvWardenCACertBytes:   "not a certificate",
	EnvWardenCAPath:        "/nonexistent/ca",
	EnvWardenClientTimeout: "soon",
	EnvWardenSRVLookup:     "maybe",
	EnvWardenSkipVerify:    "maybe",
	EnvWardenTLSServerName: "env.invalid",
	EnvWardenMaxRetries:    "many",
	EnvRateLimit:           "fast",
	EnvHTTPProxy:           "http://[::1",
	EnvWardenProxyAddr:     "http://[::1",
	EnvWardenClientCert:    "/nonexistent/tls.crt",
	EnvWardenClientKey:     "/nonexistent/tls.key",
	EnvWardenToken:         "env-token",
	EnvWardenNamespace:     "env-namespace",
	EnvWardenRole:          "env-role",
	EnvWardenAuthNamespace: "env-auth-namespace",
}

// clearWardenEnv blanks every variable in connectionVariables for the test, so
// the shell running it can't change what it sees. ReadWardenVariable treats an
// empty variable as unset.
func clearWardenEnv(t *testing.T) {
	t.Helper()
	for name := range connectionVariables {
		t.Setenv(name, "")
	}
}

// writeServerCertificate writes the certificate and key server presents to PEM
// files and returns their paths. httptest's certificate is its own CA, so the
// certificate file is also a CA file that verifies server.
func writeServerCertificate(t *testing.T, server *httptest.Server) (certFile, keyFile string) {
	t.Helper()
	cert := server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "tls.crt")
	keyFile = filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// hasClientCertificate reports whether c's transport presents a client
// certificate.
func hasClientCertificate(c *Config) bool {
	tlsConfig := c.HttpClient.Transport.(*http.Transport).TLSClientConfig
	return tlsConfig.GetClientCertificate != nil || len(tlsConfig.Certificates) != 0
}

func TestNewConfig(t *testing.T) {
	clearWardenEnv(t)
	t.Setenv(EnvWardenAddress, "http://env.example.com:8400")
	t.Setenv(EnvWardenMaxRetries, "7")
	t.Setenv(EnvWardenClientTimeout, "5s")

	config := NewConfig()
	if config.Error != nil {
		t.Fatalf("NewConfig: %v", config.Error)
	}
	if config.Address != "" {
		t.Errorf("Address = %q, want none: NewConfig reads no environment", config.Address)
	}
	if config.MaxRetries != 2 {
		t.Errorf("MaxRetries = %d, want 2", config.MaxRetries)
	}
	if config.Timeout != 60*time.Second {
		t.Errorf("Timeout = %v, want 60s", config.Timeout)
	}
	if config.MinRetryWait != time.Second || config.MaxRetryWait != 1500*time.Millisecond {
		t.Errorf("retry waits = %v and %v, want 1s and 1.5s", config.MinRetryWait, config.MaxRetryWait)
	}
	if config.Backoff == nil {
		t.Error("no Backoff")
	}
	if err := config.HttpClient.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Errorf("CheckRedirect = %v, want redirects never followed", err)
	}

	transport := config.HttpClient.Transport.(*http.Transport)
	if transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("TLS MinVersion = %x, want TLS 1.2", transport.TLSClientConfig.MinVersion)
	}
	if transport.TLSHandshakeTimeout != 10*time.Second {
		t.Errorf("TLSHandshakeTimeout = %v, want 10s", transport.TLSHandshakeTimeout)
	}
	// x/net enables HTTP/2 in Protocols from Go 1.27, in NextProtos before.
	if !(transport.Protocols != nil && transport.Protocols.HTTP2()) &&
		!slices.Contains(transport.TLSClientConfig.NextProtos, "h2") {
		t.Errorf("HTTP/2 isn't configured: Protocols %v, NextProtos %v",
			transport.Protocols, transport.TLSClientConfig.NextProtos)
	}
	if config.TLSConfig() == nil {
		t.Error("TLSConfig() is nil; a DefaultConfig answers it")
	}

	if NewConfig().HttpClient.Transport == config.HttpClient.Transport {
		t.Error("two NewConfig calls share a transport")
	}
}

// NewClientFromConfig reads no environment: not the variables that fail
// DefaultConfig, nor the token, namespace, role and auth namespace NewClient
// copies into its client. Its clones read none either.
func TestNewClientFromConfig_ReadsNoEnvironment(t *testing.T) {
	for v := range connectionVariables {
		if _, ok := brokenEnvironment[v]; !ok {
			t.Fatalf("brokenEnvironment sets no %s", v)
		}
	}

	var mu sync.Mutex
	var seen http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = r.Header.Clone()
		mu.Unlock()
	}))
	defer server.Close()

	for name, overrides := range map[string]map[string]string{
		"a client certificate naming a missing file": {},
		"a client key without its certificate":       {EnvWardenClientCert: ""},
	} {
		t.Run(name, func(t *testing.T) {
			for k, v := range brokenEnvironment {
				t.Setenv(k, v)
			}
			for k, v := range overrides {
				t.Setenv(k, v)
			}

			config := NewConfig()
			config.Address = server.URL
			client, err := NewClientFromConfig(config)
			if err != nil {
				t.Fatalf("NewClientFromConfig: %v", err)
			}
			clone, err := client.Clone()
			if err != nil {
				t.Fatalf("Clone: %v", err)
			}
			cloneWithHeaders, err := client.CloneWithHeaders()
			if err != nil {
				t.Fatalf("CloneWithHeaders: %v", err)
			}
			// The With methods copy the client through shallowCopy, which
			// keeps it free of the environment for its own clones.
			withClone, err := client.WithNamespace("team-a").Clone()
			if err != nil {
				t.Fatalf("WithNamespace(…).Clone: %v", err)
			}

			for label, c := range map[string]*Client{
				"the client":                 client,
				"its Clone":                  clone,
				"its CloneWithHeaders":       cloneWithHeaders,
				"its WithNamespace(…).Clone": withClone,
			} {
				if got := c.Address(); got != server.URL {
					t.Errorf("%s: Address() = %q, want the Config's %q", label, got, server.URL)
				}
				if got := c.Token(); got != "" {
					t.Errorf("%s: Token() = %q, from the environment", label, got)
				}
				if hasClientCertificate(c.config) {
					t.Errorf("%s presents a client certificate", label)
				}

				resp, err := c.RawRequestWithContext(context.Background(), c.NewRequest(http.MethodGet, "/v1/sys/mounts"))
				if err != nil {
					t.Fatalf("%s: request: %v", label, err)
				}
				resp.Body.Close()
				mu.Lock()
				got := seen
				mu.Unlock()
				for _, header := range []string{TokenHeaderName, NamespaceHeaderName, RoleHeaderName, AuthNamespaceHeaderName} {
					if v := got.Get(header); v != "" {
						t.Errorf("%s sent %s: %q, from the environment", label, header, v)
					}
				}
			}
		})
	}

	// The contrast, as it has always been: NewClient's clone reads the
	// environment again.
	t.Run("NewClient's clone still reads WARDEN_TOKEN", func(t *testing.T) {
		clearWardenEnv(t)
		t.Setenv(EnvWardenToken, "env-token")
		config := NewConfig()
		config.Address = server.URL
		client, err := NewClient(config)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		client.ClearToken()
		clone, err := client.Clone()
		if err != nil {
			t.Fatalf("Clone: %v", err)
		}
		if got := clone.Token(); got != "env-token" {
			t.Errorf("clone's Token() = %q, want WARDEN_TOKEN's", got)
		}
	})
}

func TestNewClientFromConfig_Refuses(t *testing.T) {
	t.Run("a nil Config", func(t *testing.T) {
		if _, err := NewClientFromConfig(nil); !errors.Is(err, ErrNoConfig) {
			t.Errorf("err = %v, want ErrNoConfig", err)
		}
	})

	t.Run("a Config whose Error is set", func(t *testing.T) {
		setUpErr := errors.New("set-up failed")
		config := NewConfig()
		config.Address = "http://127.0.0.1:8400"
		config.Error = setUpErr
		if _, err := NewClientFromConfig(config); !errors.Is(err, setUpErr) {
			t.Errorf("err = %v, want one wrapping %v", err, setUpErr)
		}
	})

	t.Run("a Config with no address", func(t *testing.T) {
		clearWardenEnv(t)
		t.Setenv(EnvWardenAddress, "http://env.example.com:8400")
		if _, err := NewClientFromConfig(NewConfig()); !errors.Is(err, ErrNoAddress) {
			t.Errorf("err = %v, want ErrNoAddress", err)
		}
	})
}

// A client of the caller's own with no transport and no redirect policy is
// left as it was: the client NewClientFromConfig builds works on a copy that
// has NewConfig's transport and never follows a redirect.
func TestNewClientFromConfig_CallersHTTPClient(t *testing.T) {
	var followed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		followed.Add(1)
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/moved" {
			http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
		}
	}))
	defer server.Close()

	callers := &http.Client{}
	config := &Config{Address: server.URL, HttpClient: callers}
	client, err := NewClientFromConfig(config)
	if err != nil {
		t.Fatalf("NewClientFromConfig: %v", err)
	}
	if callers.Transport != nil || callers.CheckRedirect != nil {
		t.Error("the caller's client was written")
	}
	if client.TLSConfig() == nil {
		t.Error("TLSConfig() is nil, though the client has NewConfig's transport")
	}

	resp, err := client.RawRequestWithContext(context.Background(), client.NewRequest(http.MethodGet, "/v1/sys/mounts"))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp.Body.Close()

	_, err = client.RawRequestWithContext(context.Background(), client.NewRequest(http.MethodGet, "/v1/moved"))
	var re *RedirectError
	if !errors.As(err, &re) {
		t.Errorf("a redirect gave %v, want a *RedirectError", err)
	}
	if n := followed.Load(); n != 0 {
		t.Errorf("the redirect was followed %d times", n)
	}
}

func TestConfig_ReadConnectionEnvironment(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	certFile, keyFile := writeServerCertificate(t, server)

	t.Run("reads the address, the CA and the TLS server name", func(t *testing.T) {
		clearWardenEnv(t)
		t.Setenv(EnvWardenAddress, server.URL)
		t.Setenv(EnvWardenCACert, certFile)
		t.Setenv(EnvWardenTLSServerName, "example.com")

		config := NewConfig()
		if err := config.ReadConnectionEnvironment(); err != nil {
			t.Fatalf("ReadConnectionEnvironment: %v", err)
		}
		if config.Address != server.URL {
			t.Errorf("Address = %q, want WARDEN_ADDR's %q", config.Address, server.URL)
		}
		if got := config.TLSConfig().ServerName; got != "example.com" {
			t.Errorf("ServerName = %q, want WARDEN_TLS_SERVER_NAME's", got)
		}

		// The server's certificate verifies only against the CA read.
		client, err := NewClientFromConfig(config)
		if err != nil {
			t.Fatalf("NewClientFromConfig: %v", err)
		}
		resp, err := client.RawRequestWithContext(context.Background(), client.NewRequest(http.MethodGet, "/v1/sys/mounts"))
		if err != nil {
			t.Fatalf("request over TLS: %v", err)
		}
		resp.Body.Close()
	})

	t.Run("reads skip-verify, the timeout, the retries, the rate limit and SRV lookup", func(t *testing.T) {
		clearWardenEnv(t)
		t.Setenv(EnvWardenSkipVerify, "true")
		t.Setenv(EnvWardenClientTimeout, "5s")
		t.Setenv(EnvWardenMaxRetries, "7")
		t.Setenv(EnvRateLimit, "10:5")
		t.Setenv(EnvWardenSRVLookup, "true")

		config := NewConfig()
		if err := config.ReadConnectionEnvironment(); err != nil {
			t.Fatalf("ReadConnectionEnvironment: %v", err)
		}
		if !config.TLSConfig().InsecureSkipVerify {
			t.Error("WARDEN_SKIP_VERIFY wasn't read")
		}
		if config.Timeout != 5*time.Second {
			t.Errorf("Timeout = %v, want WARDEN_CLIENT_TIMEOUT's 5s", config.Timeout)
		}
		if config.MaxRetries != 7 {
			t.Errorf("MaxRetries = %d, want WARDEN_MAX_RETRIES's 7", config.MaxRetries)
		}
		if config.Limiter == nil || config.Limiter.Burst() != 5 {
			t.Errorf("Limiter = %v, want WARDEN_RATE_LIMIT's burst of 5", config.Limiter)
		}
		if !config.SRVLookup {
			t.Error("WARDEN_SRV_LOOKUP wasn't read")
		}
	})

	t.Run("reads the proxy, WARDEN_PROXY_ADDR over WARDEN_HTTP_PROXY", func(t *testing.T) {
		clearWardenEnv(t)
		t.Setenv(EnvHTTPProxy, "http://http-proxy.example:3128")
		t.Setenv(EnvWardenProxyAddr, "http://proxy.example:3128")

		config := NewConfig()
		if err := config.ReadConnectionEnvironment(); err != nil {
			t.Fatalf("ReadConnectionEnvironment: %v", err)
		}
		req, err := http.NewRequest(http.MethodGet, "https://warden.example/v1/sys/mounts", nil)
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := config.HttpClient.Transport.(*http.Transport).Proxy(req)
		if err != nil || proxy == nil || proxy.Host != "proxy.example:3128" {
			t.Errorf("proxy = %v (%v), want WARDEN_PROXY_ADDR's proxy.example:3128", proxy, err)
		}
	})

	for name, env := range map[string]map[string]string{
		"a client certificate naming a missing file": {EnvWardenClientCert: "/nonexistent/tls.crt", EnvWardenClientKey: "/nonexistent/tls.key"},
		"a client key without its certificate":       {EnvWardenClientKey: keyFile},
	} {
		t.Run("ignores "+name, func(t *testing.T) {
			clearWardenEnv(t)
			for k, v := range env {
				t.Setenv(k, v)
			}

			config := NewConfig()
			if err := config.ReadConnectionEnvironment(); err != nil {
				t.Fatalf("ReadConnectionEnvironment: %v", err)
			}
			if hasClientCertificate(config) {
				t.Error("a client certificate was configured")
			}
			// The CLI's ReadEnvironment still refuses it.
			if err := NewConfig().ReadEnvironment(); err == nil {
				t.Error("ReadEnvironment accepted it")
			}
		})
	}

	// Every variable ReadConnectionEnvironment must not read, set to a value
	// that would fail it or show wherever it landed, changes nothing.
	t.Run("reads nothing but the connection variables", func(t *testing.T) {
		read := func(poison bool) configState {
			clearWardenEnv(t)
			t.Setenv(EnvWardenAddress, "http://env.example.com:8400")
			t.Setenv(EnvWardenClientTimeout, "5s")
			t.Setenv(EnvWardenMaxRetries, "7")
			t.Setenv(EnvRateLimit, "10:5")
			t.Setenv(EnvWardenTLSServerName, "example.com")
			if poison {
				for v, reads := range connectionVariables {
					if !reads {
						t.Setenv(v, brokenEnvironment[v])
					}
				}
			}
			config := NewConfig()
			if err := config.ReadConnectionEnvironment(); err != nil {
				t.Fatalf("ReadConnectionEnvironment, poisoned %v: %v", poison, err)
			}
			return stateOf(t, config)
		}
		if clean, poisoned := read(false), read(true); poisoned != clean {
			t.Errorf("the other variables changed the Config:\nclean    %+v\npoisoned %+v", clean, poisoned)
		}
	})

	t.Run("never loads a valid client certificate", func(t *testing.T) {
		clearWardenEnv(t)
		t.Setenv(EnvWardenClientCert, certFile)
		t.Setenv(EnvWardenClientKey, keyFile)

		config := NewConfig()
		if err := config.ReadConnectionEnvironment(); err != nil {
			t.Fatalf("ReadConnectionEnvironment: %v", err)
		}
		if hasClientCertificate(config) {
			t.Error("ReadConnectionEnvironment loaded the client certificate")
		}

		// Nor on a Config with no HTTP client, which once got the environment's.
		bare := &Config{}
		if err := bare.ReadConnectionEnvironment(); err != nil {
			t.Fatalf("ReadConnectionEnvironment on a bare Config: %v", err)
		}
		if hasClientCertificate(bare) {
			t.Error("ReadConnectionEnvironment loaded the client certificate into a bare Config")
		}
		bare = &Config{}
		if err := bare.ConfigureTLS(&TLSConfig{}); err != nil {
			t.Fatalf("ConfigureTLS on a bare Config: %v", err)
		}
		if hasClientCertificate(bare) {
			t.Error("ConfigureTLS took the environment's client certificate")
		}

		// ReadEnvironment still loads it.
		withCert := NewConfig()
		if err := withCert.ReadEnvironment(); err != nil {
			t.Fatalf("ReadEnvironment: %v", err)
		}
		if !hasClientCertificate(withCert) {
			t.Error("ReadEnvironment didn't load the client certificate")
		}
	})
}

// configState is what reading the environment can change in a Config, as
// values two Configs can be compared by. The CA pool is compared by identity:
// reading writes a new one.
type configState struct {
	address    string
	maxRetries int
	timeout    time.Duration
	srvLookup  bool
	limited    bool
	limit      rate.Limit
	burst      int
	insecure   bool
	serverName string
	rootCAs    *x509.CertPool
	clientCert bool
	proxy      string
	curl       [4]string
}

func stateOf(t *testing.T, c *Config) configState {
	t.Helper()
	transport := c.HttpClient.Transport.(*http.Transport)
	req, err := http.NewRequest(http.MethodGet, "https://warden.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	var proxy string
	if u, _ := transport.Proxy(req); u != nil {
		proxy = u.String()
	}
	state := configState{
		address:    c.Address,
		maxRetries: c.MaxRetries,
		timeout:    c.Timeout,
		srvLookup:  c.SRVLookup,
		insecure:   transport.TLSClientConfig.InsecureSkipVerify,
		serverName: transport.TLSClientConfig.ServerName,
		rootCAs:    transport.TLSClientConfig.RootCAs,
		clientCert: hasClientCertificate(c),
		proxy:      proxy,
		curl:       [4]string{c.curlCACert, c.curlCAPath, c.curlClientCert, c.curlClientKey},
	}
	if c.Limiter != nil {
		state.limited, state.limit, state.burst = true, c.Limiter.Limit(), c.Limiter.Burst()
	}
	return state
}

// Reading the environment writes nothing when it fails, whichever variable is
// broken and whichever function reads it.
func TestConfig_ReadEnvironment_WritesNothingOnError(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	certFile, keyFile := writeServerCertificate(t, server)

	for readerName, read := range map[string]func(*Config) error{
		"ReadEnvironment":           (*Config).ReadEnvironment,
		"ReadConnectionEnvironment": (*Config).ReadConnectionEnvironment,
	} {
		for brokenName, broken := range map[string]map[string]string{
			"an unreadable CA":               {EnvWardenCACert: "/nonexistent/ca.pem"},
			"a proxy URL that doesn't parse": {EnvWardenProxyAddr: "http://[::1"},
		} {
			t.Run(readerName+" with "+brokenName, func(t *testing.T) {
				clearWardenEnv(t)
				// Everything else is valid, and would be written on success.
				t.Setenv(EnvWardenAddress, "http://env.example.com:8400")
				t.Setenv(EnvWardenMaxRetries, "7")
				t.Setenv(EnvWardenClientTimeout, "5s")
				t.Setenv(EnvRateLimit, "10:5")
				t.Setenv(EnvWardenSRVLookup, "true")
				t.Setenv(EnvWardenSkipVerify, "true")
				t.Setenv(EnvWardenTLSServerName, "example.com")
				t.Setenv(EnvWardenClientCert, certFile)
				t.Setenv(EnvWardenClientKey, keyFile)
				for k, v := range broken {
					t.Setenv(k, v)
				}

				config := NewConfig()
				before := stateOf(t, config)
				if err := read(config); err == nil {
					t.Fatal("no error")
				}
				if after := stateOf(t, config); after != before {
					t.Errorf("the Config changed on an error:\nbefore %+v\nafter  %+v", before, after)
				}
			})
		}
	}
}

// otherEnvironmentReaders names the functions of package api that read the
// environment besides readConnectionEnv, which reads the variables
// connectionVariables marks true, and the variables each reads.
// ReadWardenVariable, the primitive they call, is the only other reader.
var otherEnvironmentReaders = map[string][]string{
	"Config.ReadEnvironment": {EnvWardenClientCert, EnvWardenClientKey},
	"NewClient":              {EnvWardenToken, EnvWardenNamespace, EnvWardenRole, EnvWardenAuthNamespace},
}

// Every WARDEN_* variable package api declares, as a constant or a variable,
// literal or concatenated, says in connectionVariables whether
// ReadConnectionEnvironment reads it. Every read of the environment anywhere
// in the package is one the tables allow: readConnectionEnv reads exactly the
// variables marked true, each function in otherEnvironmentReaders exactly its
// own, and no other code reads any. A read whose variable the test can't work
// out fails too, so a credential can't slip into the connection half unseen.
func TestEnvironmentVariables_Classified(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}

	values := packageStringValues(files)
	declared := make(map[string]bool)
	for name, v := range values {
		if !isWardenVariable(v) {
			continue
		}
		declared[v] = true
		if _, ok := connectionVariables[v]; !ok {
			t.Errorf("%s (%s) isn't in connectionVariables: say whether ReadConnectionEnvironment reads it", name, v)
		}
	}
	for v := range connectionVariables {
		if !declared[v] {
			t.Errorf("connectionVariables names %s, which package api no longer declares", v)
		}
	}

	allowed := map[string]map[string]bool{"readConnectionEnv": {}}
	for v, reads := range connectionVariables {
		if reads {
			allowed["readConnectionEnv"][v] = true
		}
	}
	for fn, vs := range otherEnvironmentReaders {
		allowed[fn] = make(map[string]bool)
		for _, v := range vs {
			allowed[fn][v] = true
		}
	}

	read := make(map[string]map[string]bool)
	for _, f := range files {
		for _, decl := range f.Decls {
			fn := "a package-level declaration"
			if d, ok := decl.(*ast.FuncDecl); ok {
				if fn = funcName(d); fn == "ReadWardenVariable" {
					continue
				}
			}
			called := make(map[ast.Expr]bool)
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					reader := environmentReader(n.Fun)
					if reader == "" {
						return true
					}
					called[n.Fun] = true
					at := fset.Position(n.Pos())
					if len(n.Args) == 0 || reader == "os.Environ" || reader == "syscall.Environ" || reader == "os.ExpandEnv" {
						t.Errorf("%s: %s calls %s, which reads variables the test can't name", at, fn, reader)
						return true
					}
					v, ok := stringValue(n.Args[0], values)
					if !ok {
						t.Errorf("%s: %s calls %s with a variable the test can't work out", at, fn, reader)
						return true
					}
					if read[fn] == nil {
						read[fn] = make(map[string]bool)
					}
					read[fn][v] = true
				case *ast.Ident, *ast.SelectorExpr:
					if reader := environmentReader(n.(ast.Expr)); reader != "" && !called[n.(ast.Expr)] {
						t.Errorf("%s: %s refers to %s without calling it", fset.Position(n.Pos()), fn, reader)
					}
				}
				return true
			})
		}
	}

	for fn, vs := range read {
		for v := range vs {
			if !allowed[fn][v] {
				t.Errorf("%s reads %s, which the tables don't allow it to", fn, v)
			}
		}
	}
	for fn, vs := range allowed {
		for v := range vs {
			if !read[fn][v] {
				t.Errorf("the tables say %s reads %s, but it doesn't", fn, v)
			}
		}
	}
}

// packageStringValues returns the value of every package-level constant and
// variable whose initializer is a string the test can work out: a literal,
// another such name, or a concatenation of those.
func packageStringValues(files []*ast.File) map[string]string {
	var specs []*ast.ValueSpec
	for _, f := range files {
		for _, decl := range f.Decls {
			if d, ok := decl.(*ast.GenDecl); ok && (d.Tok == token.CONST || d.Tok == token.VAR) {
				for _, spec := range d.Specs {
					specs = append(specs, spec.(*ast.ValueSpec))
				}
			}
		}
	}
	values := make(map[string]string)
	for progress := true; progress; {
		progress = false
		for _, vs := range specs {
			for i, id := range vs.Names {
				if _, done := values[id.Name]; done || i >= len(vs.Values) {
					continue
				}
				if v, ok := stringValue(vs.Values[i], values); ok {
					values[id.Name] = v
					progress = true
				}
			}
		}
	}
	return values
}

// stringValue works out the string e evaluates to, given the package-level
// values known so far.
func stringValue(e ast.Expr, values map[string]string) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(e.Value)
		return v, err == nil
	case *ast.Ident:
		v, ok := values[e.Name]
		return v, ok
	case *ast.ParenExpr:
		return stringValue(e.X, values)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		l, lok := stringValue(e.X, values)
		r, rok := stringValue(e.Y, values)
		return l + r, lok && rok
	}
	return "", false
}

// environmentReader names the environment reader e refers to, or "".
func environmentReader(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		if e.Name == "ReadWardenVariable" {
			return e.Name
		}
	case *ast.SelectorExpr:
		if pkg, ok := e.X.(*ast.Ident); ok && (pkg.Name == "os" || pkg.Name == "syscall") {
			switch e.Sel.Name {
			case "Getenv", "LookupEnv", "Environ", "ExpandEnv":
				return pkg.Name + "." + e.Sel.Name
			}
		}
	}
	return ""
}

// funcName names a function as otherEnvironmentReaders does: Type.Method for a
// method, the name alone for a function.
func funcName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	typ := d.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name + "." + d.Name.Name
	}
	return d.Name.Name
}

// isWardenVariable reports whether v names a WARDEN_* variable.
func isWardenVariable(v string) bool {
	return strings.HasPrefix(v, WardenEnvPrefix) && v != WardenEnvPrefix
}
