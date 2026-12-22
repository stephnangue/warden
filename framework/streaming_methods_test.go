package framework

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testStreamingBackend() *StreamingBackend {
	sb := &StreamingBackend{
		StreamingPaths: []*StreamingPath{
			{
				Pattern:         "gateway",
				Handler:         func(_ context.Context, _ *logical.Request, _ *FieldData) error { return nil },
				HelpSynopsis:    "Gateway proxy",
				HelpDescription: "Proxies requests",
			},
			{
				Pattern:         "gateway/.*",
				Handler:         func(_ context.Context, _ *logical.Request, _ *FieldData) error { return nil },
				HelpSynopsis:    "Gateway proxy catch-all",
				HelpDescription: "Proxies requests with sub-paths",
			},
			{
				Pattern: "role/[^/]+/gateway",
				Handler: func(_ context.Context, _ *logical.Request, _ *FieldData) error { return nil },
			},
			{
				Pattern: "role/[^/]+/gateway/.*",
				Handler: func(_ context.Context, _ *logical.Request, _ *FieldData) error { return nil },
			},
		},
		Backend: &Backend{
			Help:         "test streaming backend",
			BackendType:  "test-stream",
			BackendClass: logical.ClassProvider,
			Paths: []*Path{
				{
					Pattern: "config",
					Operations: map[logical.Operation]OperationHandler{
						logical.ReadOperation: &PathOperation{
							Callback: func(_ context.Context, _ *logical.Request, _ *FieldData) (*logical.Response, error) {
								return &logical.Response{StatusCode: 200, Data: map[string]any{"ok": true}}, nil
							},
						},
					},
					HelpSynopsis: "Config",
				},
			},
		},
	}
	sb.SetTransparentConfig(&TransparentConfig{
		AutoAuthPath:    "auth/jwt/",
		DefaultAuthRole: "default",
	})
	return sb
}

func TestStreamingBackend_TypeClassConfig(t *testing.T) {
	sb := testStreamingBackend()
	assert.Equal(t, "test-stream", sb.Type())
	assert.Equal(t, logical.ClassProvider, sb.Class())
	assert.Nil(t, sb.Config())
}

func TestStreamingBackend_TypeClassConfig_NilBackend(t *testing.T) {
	sb := &StreamingBackend{}
	assert.Equal(t, "", sb.Type())
	assert.Equal(t, logical.ClassUnknown, sb.Class())
	assert.Nil(t, sb.Config())
}

func TestStreamingBackend_Setup(t *testing.T) {
	sb := testStreamingBackend()
	err := sb.Setup(context.Background(), &logical.BackendConfig{
		Logger: newTestLogger(),
		Config: map[string]any{"k": "v"},
	})
	require.NoError(t, err)
	assert.Equal(t, "v", sb.Config()["k"])
}

func TestStreamingBackend_Setup_NilBackend(t *testing.T) {
	sb := &StreamingBackend{}
	err := sb.Setup(context.Background(), &logical.BackendConfig{Logger: newTestLogger()})
	assert.NoError(t, err)
}

func TestStreamingBackend_Initialize(t *testing.T) {
	sb := testStreamingBackend()
	assert.NoError(t, sb.Initialize(context.Background()))
}

func TestStreamingBackend_Initialize_NilBackend(t *testing.T) {
	sb := &StreamingBackend{}
	assert.NoError(t, sb.Initialize(context.Background()))
}

func TestStreamingBackend_Cleanup(t *testing.T) {
	called := false
	sb := testStreamingBackend()
	sb.Clean = func(_ context.Context) { called = true }
	sb.Cleanup(context.Background())
	assert.True(t, called)
}

func TestStreamingBackend_Cleanup_NilBackend(t *testing.T) {
	sb := &StreamingBackend{}
	sb.Cleanup(context.Background()) // should not panic
}

func TestStreamingBackend_ExtractTokens(t *testing.T) {
	sb := testStreamingBackend()
	req, _ := http.NewRequest("GET", "/", nil)
	req.Header.Set("X-Warden-Token", "test-token")
	agent, user := sb.ExtractTokens(req, false)
	assert.Equal(t, "test-token", agent)
	assert.Empty(t, user)
}

func TestStreamingBackend_ExtractTokens_NilBackend(t *testing.T) {
	sb := &StreamingBackend{}
	req, _ := http.NewRequest("GET", "/", nil)
	agent, user := sb.ExtractTokens(req, false)
	assert.Empty(t, agent)
	assert.Empty(t, user)
}

func TestStreamingBackend_HandleExistenceCheck_NilBackend(t *testing.T) {
	sb := &StreamingBackend{}
	found, exists, err := sb.HandleExistenceCheck(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config",
	})
	assert.NoError(t, err)
	assert.False(t, found)
	assert.False(t, exists)
}

func TestStreamingBackend_HandleRequest_StandardPath(t *testing.T) {
	sb := testStreamingBackend()
	resp, err := sb.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config",
	})
	require.NoError(t, err)
	assert.Equal(t, true, resp.Data["ok"])
}

func TestStreamingBackend_HandleRequest_StreamingPath(t *testing.T) {
	sb := testStreamingBackend()
	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("POST", "/gateway/v1/messages", nil)

	resp, err := sb.HandleRequest(context.Background(), &logical.Request{
		Operation:      logical.ReadOperation,
		Path:           "gateway/v1/messages",
		Streamed:       true,
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
	})
	require.NoError(t, err)
	assert.True(t, resp.Streamed)
}

func TestStreamingBackend_HandleRequest_RootHelp(t *testing.T) {
	sb := testStreamingBackend()
	resp, err := sb.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.HelpOperation,
		Path:      "",
	})
	require.NoError(t, err)
	help := resp.Data["help"].(string)
	assert.Contains(t, help, "test streaming backend")
	assert.Contains(t, help, "Gateway proxy")
}

func TestStreamingBackend_HandleRequest_StreamingPathHelp(t *testing.T) {
	sb := testStreamingBackend()
	resp, err := sb.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.HelpOperation,
		Path:      "gateway",
	})
	require.NoError(t, err)
	assert.Contains(t, resp.Data["help"], "Gateway proxy")
}

func TestStreamingBackend_HandleRequest_UnsupportedPath(t *testing.T) {
	sb := &StreamingBackend{} // nil Backend
	_, err := sb.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "nonexistent",
	})
	assert.Error(t, err)
}

func TestStreamingBackend_SpecialPaths(t *testing.T) {
	sb := testStreamingBackend()
	sp := sb.SpecialPaths()
	require.NotNil(t, sp)
	assert.NotEmpty(t, sp.Stream)
}

func TestStreamingBackend_SpecialPaths_NilBackend(t *testing.T) {
	sb := &StreamingBackend{
		StreamingPaths: []*StreamingPath{
			{Pattern: "gateway/.*"},
		},
	}
	sp := sb.SpecialPaths()
	require.NotNil(t, sp)
	assert.NotEmpty(t, sp.Stream)
}

func TestStreamingBackend_TransparentMode(t *testing.T) {
	sb := testStreamingBackend()

	assert.True(t, sb.IsTransparentMode())
	assert.Equal(t, "auth/jwt/", sb.GetAutoAuthPath())
}

func TestStreamingBackend_TransparentMode_Nil(t *testing.T) {
	sb := &StreamingBackend{}
	assert.False(t, sb.IsTransparentMode())
	assert.Equal(t, "", sb.GetAutoAuthPath())
}

func TestStreamingBackend_GetAuthRole(t *testing.T) {
	sb := testStreamingBackend()

	t.Run("extracts from path", func(t *testing.T) {
		role := sb.GetAuthRole("role/admin/gateway/v1/messages", nil)
		assert.Equal(t, "admin", role)
	})

	t.Run("path without role segment returns empty (default lives in GetDefaultAuthRole)", func(t *testing.T) {
		role := sb.GetAuthRole("gateway/v1/messages", nil)
		assert.Equal(t, "", role)
	})

	t.Run("nil config", func(t *testing.T) {
		sb2 := &StreamingBackend{}
		assert.Equal(t, "", sb2.GetAuthRole("role/x/gateway", nil))
	})
}

func TestStreamingBackend_GetDefaultAuthRole(t *testing.T) {
	t.Run("returns configured default", func(t *testing.T) {
		sb := testStreamingBackend()
		assert.Equal(t, "default", sb.GetDefaultAuthRole())
	})

	t.Run("nil config returns empty", func(t *testing.T) {
		sb := &StreamingBackend{}
		assert.Equal(t, "", sb.GetDefaultAuthRole())
	})

	t.Run("empty default returns empty", func(t *testing.T) {
		sb := &StreamingBackend{}
		sb.SetTransparentConfig(&TransparentConfig{})
		assert.Equal(t, "", sb.GetDefaultAuthRole())
	})
}

func TestStreamingBackend_RewriteTransparentPath(t *testing.T) {
	sb := testStreamingBackend()

	t.Run("rewrites role path", func(t *testing.T) {
		result := sb.RewriteTransparentPath("role/admin/gateway/v1/messages")
		assert.Equal(t, "gateway/v1/messages", result)
	})

	t.Run("nil config", func(t *testing.T) {
		sb2 := &StreamingBackend{}
		assert.Equal(t, "some/path", sb2.RewriteTransparentPath("some/path"))
	})
}

func TestStreamingBackend_SetTransparentConfig(t *testing.T) {
	sb := testStreamingBackend()
	sb.SetTransparentConfig(&TransparentConfig{
		AutoAuthPath: "auth/cert/",
	})
	assert.Equal(t, "auth/cert/", sb.GetAutoAuthPath())
}

func TestStreamingBackend_IsTransparentPath(t *testing.T) {
	sb := testStreamingBackend()
	// Streaming paths with role/ prefix are transparent
	assert.True(t, sb.IsTransparentPath("role/admin/gateway/v1/messages"))
	assert.True(t, sb.IsTransparentPath("gateway/v1/messages"))
	assert.False(t, sb.IsTransparentPath("config"))
}

func TestDefaultPathRewriter(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"role/admin/gateway/v1/messages", "gateway/v1/messages"},
		{"role/reader/gateway", "gateway"},
		{"gateway/v1/messages", "gateway/v1/messages"}, // no role prefix, unchanged
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			assert.Equal(t, tc.expected, DefaultPathRewriter(tc.input))
		})
	}
}

func TestStreamingBackend_InitProxy(t *testing.T) {
	sb := &StreamingBackend{
		Backend: &Backend{},
	}
	sb.InitProxy(http.DefaultTransport)
	assert.NotNil(t, sb.Proxy)
}

// proxyRoundTripFunc is an http.RoundTripper made of a function.
type proxyRoundTripFunc func(*http.Request) (*http.Response, error)

func (f proxyRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// sentThrough runs req through InitProxy's proxy and returns the request it
// sent upstream.
func sentThrough(t *testing.T, req *http.Request) *http.Request {
	t.Helper()
	var sent *http.Request
	sb := &StreamingBackend{Backend: &Backend{}}
	sb.InitProxy(proxyRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent = r
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	}))
	sb.Proxy.ServeHTTP(httptest.NewRecorder(), req)
	require.NotNil(t, sent, "the proxy sent nothing")
	return sent
}

// The query goes upstream as the provider built it, byte for byte, though
// ReverseProxy would re-encode one it finds unparsable: a signature may cover
// it.
func TestInitProxy_ForwardsTheQueryAsBuilt(t *testing.T) {
	for _, query := range []string{"a=1;b=2&c=%zz&z=1&b=0", "prefix=logs%2F&list-type=2", ""} {
		req := httptest.NewRequest(http.MethodGet, "http://upstream.example/v1/data", nil)
		req.URL.RawQuery = query
		assert.Equal(t, query, sentThrough(t, req).URL.RawQuery)
	}
}

// The upstream gets X-Forwarded-For as ReverseProxy writes it for a Director:
// the chain the request carries, then the client's address when it has a
// port; the other forwarding headers as the provider left them; and none of
// the headers a Connection header names.
func TestInitProxy_UpstreamSeesTheClientAddress(t *testing.T) {
	for _, tc := range []struct {
		name, remoteAddr string
		chain            []string // set as X-Forwarded-For when hasChain
		hasChain         bool
		want             []string
	}{
		{"address with port", "203.0.113.7:5000", nil, false, []string{"203.0.113.7"}},
		{"IPv6 address with port", "[2001:db8::7]:443", nil, false, []string{"2001:db8::7"}},
		{"a chain", "203.0.113.7:5000", []string{"10.9.9.9", "10.9.9.8"}, true, []string{"10.9.9.9, 10.9.9.8, 203.0.113.7"}},
		{"bare address", "203.0.113.7", nil, false, nil},
		{"bare address, a chain", "203.0.113.7", []string{"10.9.9.9"}, true, []string{"10.9.9.9"}},
		{"nil, none asked for", "203.0.113.7:5000", nil, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://upstream.example/v1/data", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.hasChain {
				req.Header["X-Forwarded-For"] = tc.chain
			}
			req.Header.Set("Forwarded", "for=198.51.100.4")
			req.Header.Set("X-Forwarded-Host", "api.example.com")
			req.Header.Set("X-Forwarded-Proto", "https")
			req.Header.Set("Connection", "X-Hop")
			req.Header.Set("X-Hop", "1")
			sent := sentThrough(t, req)

			assert.Equal(t, tc.want, sent.Header.Values("X-Forwarded-For"))
			assert.Equal(t, "for=198.51.100.4", sent.Header.Get("Forwarded"))
			assert.Equal(t, "api.example.com", sent.Header.Get("X-Forwarded-Host"))
			assert.Equal(t, "https", sent.Header.Get("X-Forwarded-Proto"))
			assert.Empty(t, sent.Header.Values("X-Hop"))
		})
	}
}

// The proxy's own failures: an upstream it cannot reach is a 502, and one that
// has not answered when the request's deadline — a mount's timeout — passes is
// a 504, where it used to write nothing and so send an empty 200. A client
// that went away still gets nothing written.
func TestStreamingBackend_InitProxy_Failures(t *testing.T) {
	untilDone := proxyRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	refused := proxyRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection refused")
	})
	expired := func() context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	gone := func() context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}

	for _, tc := range []struct {
		name      string
		transport http.RoundTripper
		ctx       func() context.Context
		status    int
		body      string
	}{
		{"upstream unreachable", refused, context.Background, http.StatusBadGateway, "Bad Gateway\n"},
		{"upstream too slow for the mount's timeout", untilDone, expired, http.StatusGatewayTimeout, "Gateway Timeout\n"},
		{"client went away", untilDone, gone, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := &StreamingBackend{Backend: &Backend{}, Logger: newTestLogger()}
			sb.InitProxy(tc.transport)
			r := httptest.NewRequest(http.MethodGet, "http://upstream.test/v1/x", nil).WithContext(tc.ctx())

			rec := httptest.NewRecorder()
			sb.Proxy.ServeHTTP(rec, r)

			if tc.status == 0 {
				assert.Empty(t, rec.Header())
				assert.Zero(t, rec.Body.Len())
				return
			}
			assert.Equal(t, tc.status, rec.Code)
			assert.Equal(t, tc.body, rec.Body.String())
		})

		// The same failure with a ProxyErrorWriter: it writes the answer, and is
		// told the status; one that declines falls back to the plain text. A
		// client that went away still gets nothing, and the writer is not asked.
		t.Run(tc.name+" with an error writer", func(t *testing.T) {
			for _, accept := range []bool{true, false} {
				var gotStatus int
				sb := &StreamingBackend{Backend: &Backend{}, Logger: newTestLogger()}
				sb.ProxyErrorWriter = func(w http.ResponseWriter, _ *http.Request, status int) bool {
					gotStatus = status
					if !accept {
						return false
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					_, _ = w.Write([]byte(`{"rendered":true}`))
					return true
				}
				sb.InitProxy(tc.transport)
				r := httptest.NewRequest(http.MethodGet, "http://upstream.test/v1/x", nil).WithContext(tc.ctx())

				rec := httptest.NewRecorder()
				sb.Proxy.ServeHTTP(rec, r)

				if tc.status == 0 {
					assert.Zero(t, gotStatus, "a cancelled request is not a failure to render")
					assert.Zero(t, rec.Body.Len())
					continue
				}
				assert.Equal(t, tc.status, gotStatus)
				assert.Equal(t, tc.status, rec.Code)
				if accept {
					assert.Equal(t, `{"rendered":true}`, rec.Body.String())
				} else {
					assert.Equal(t, tc.body, rec.Body.String())
				}
			}
		})
	}
}
