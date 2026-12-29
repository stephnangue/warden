package httpproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/middleware"
	"github.com/hashicorp/go-multierror"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingRenderer is a RenderGatewayError hook that records the failure it was
// asked to render and answers with a fixed JSON body.
func recordingRenderer(got **logical.GatewayFailure) func(*http.Request, *logical.GatewayFailure) *logical.Response {
	return func(_ *http.Request, f *logical.GatewayFailure) *logical.Response {
		*got = f
		return &logical.Response{
			StatusCode: f.Status,
			Headers:    http.Header{"Content-Type": []string{"application/json"}},
			Body:       []byte(`{"rendered":"` + WardenErrorMessage(f.Err) + `"}`),
		}
	}
}

// The gateway's own failures — after core let the request through, so core's
// renderer never sees them — go through the same hook when the spec sets it.
func TestHandleGateway_RendersItsOwnFailures(t *testing.T) {
	t.Run("credential the extractor cannot use", func(t *testing.T) {
		var got *logical.GatewayFailure
		spec := testSpec()
		spec.RenderGatewayError = recordingRenderer(&got)
		pb := setupBackend(t, spec).(*proxyBackend)

		rec := httptest.NewRecorder()
		httpReq := httptest.NewRequest("POST", "/test/gateway/v1/endpoint", nil)
		pb.handleGateway(context.Background(), &logical.Request{HTTPRequest: httpReq, ResponseWriter: rec, RequestID: "req-42"})

		require.NotNil(t, got)
		// Warden's fault, classed so; the 401 it has always been answered with is kept.
		assert.Equal(t, logical.GatewayFailureInternal, got.Class)
		assert.Equal(t, http.StatusUnauthorized, got.Status)
		assert.Equal(t, "req-42", got.RequestID, "the id the HTTP layer gave the request")
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
		assert.Equal(t, `{"rendered":"Warden: the credential could not be applied to the request"}`, rec.Body.String())
	})

	t.Run("upstream unreachable", func(t *testing.T) {
		gone := httptest.NewServer(http.NotFoundHandler())
		gone.Close()

		var got *logical.GatewayFailure
		spec := testSpec()
		spec.RenderGatewayError = recordingRenderer(&got)
		pb := setupBackend(t, spec).(*proxyBackend)
		pb.providerURL = gone.URL

		rec := httptest.NewRecorder()
		httpReq := httptest.NewRequest("POST", "/test/gateway/v1/endpoint", strings.NewReader(`{}`))
		httpReq.URL, _ = url.Parse(gone.URL + "/test/gateway/v1/endpoint")
		// The proxy's error handler has only the HTTP request, whose context
		// descends from the one the HTTP layer tagged with the request id.
		ctx := context.WithValue(context.Background(), middleware.RequestIDKey, "req-43")
		pb.handleGateway(ctx, &logical.Request{
			HTTPRequest:    httpReq,
			ResponseWriter: rec,
			Credential:     &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "sk-test"}},
		})

		require.NotNil(t, got)
		assert.Equal(t, logical.GatewayFailureUnavailable, got.Class)
		assert.Equal(t, http.StatusBadGateway, got.Status)
		assert.Equal(t, "req-43", got.RequestID, "read off the context")
		assert.Equal(t, http.StatusBadGateway, rec.Code)
		assert.Equal(t, `{"rendered":"Warden: the upstream could not be reached"}`, rec.Body.String())
		assert.NotContains(t, rec.Body.String(), strings.TrimPrefix(gone.URL, "http://"),
			"the upstream's address stays in the log")
	})

	t.Run("without the hook the plain text is kept", func(t *testing.T) {
		pb := setupBackend(t, testSpec()).(*proxyBackend)
		assert.Nil(t, pb.StreamingBackend.ProxyErrorWriter, "no writer is installed for a spec that does not render")

		rec := httptest.NewRecorder()
		pb.handleGateway(context.Background(), &logical.Request{
			HTTPRequest:    httptest.NewRequest("POST", "/test/gateway/v1/endpoint", nil),
			ResponseWriter: rec,
		})
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "Unauthorized\n", rec.Body.String())
	})

	t.Run("a declining hook falls back to the plain text", func(t *testing.T) {
		spec := testSpec()
		spec.RenderGatewayError = func(*http.Request, *logical.GatewayFailure) *logical.Response { return nil }
		pb := setupBackend(t, spec).(*proxyBackend)

		rec := httptest.NewRecorder()
		pb.handleGateway(context.Background(), &logical.Request{
			HTTPRequest:    httptest.NewRequest("POST", "/test/gateway/v1/endpoint", nil),
			ResponseWriter: rec,
		})
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "Unauthorized\n", rec.Body.String())
	})
}

func TestWardenErrorMessage(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "nil", err: nil, want: "Warden: request failed"},
		{name: "plain", err: errors.New("permission denied"), want: "Warden: permission denied"},
		{
			// Core's multierror text is a bulleted list; the messages are kept.
			name: "multierror",
			err:  multierror.Append(nil, errors.New("permission denied"), errors.New("invalid token")),
			want: "Warden: permission denied; invalid token",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, WardenErrorMessage(tt.err))
		})
	}
}

// A spec without the hook declines, which keeps Warden's generic body exactly as
// before for every provider that has not opted in.
func TestProxyBackend_RenderGatewayError_DeclinesWithoutHook(t *testing.T) {
	pb := setupBackend(t, testSpec()).(*proxyBackend)
	req := &logical.Request{HTTPRequest: httptest.NewRequest(http.MethodPost, "/gateway/x", nil)}
	f := &logical.GatewayFailure{Class: logical.GatewayFailureDenied, Status: http.StatusForbidden, Err: errors.New("denied")}

	assert.Nil(t, pb.RenderGatewayError(req, f))
}

func TestProxyBackend_RenderGatewayError_DelegatesToHook(t *testing.T) {
	spec := testSpec()
	var gotReq *http.Request
	var gotFailure *logical.GatewayFailure
	spec.RenderGatewayError = func(r *http.Request, f *logical.GatewayFailure) *logical.Response {
		gotReq, gotFailure = r, f
		return &logical.Response{StatusCode: f.Status, Body: []byte("rendered")}
	}
	pb := setupBackend(t, spec).(*proxyBackend)

	httpReq := httptest.NewRequest(http.MethodPost, "/gateway/x", nil)
	f := &logical.GatewayFailure{Class: logical.GatewayFailureDenied, Status: http.StatusForbidden, Err: errors.New("denied")}
	resp := pb.RenderGatewayError(&logical.Request{HTTPRequest: httpReq}, f)

	require.NotNil(t, resp)
	assert.Equal(t, []byte("rendered"), resp.Body)
	assert.Same(t, httpReq, gotReq, "the hook gets the HTTP request")
	assert.Same(t, f, gotFailure)
}

// TestHandleGateway_UpstreamReceivesTheAuthorizedPath: the path a request was
// authorized on is the path the upstream decodes. A double-encoded dot segment
// is authorized as a literal "%2e%2e" segment, so it must not reach the
// upstream as one it would resolve.
func TestHandleGateway_UpstreamReceivesTheAuthorizedPath(t *testing.T) {
	var gotRequestURI, gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRequestURI, gotPath = r.RequestURI, r.URL.Path
	}))
	defer upstream.Close()

	pb := setupBackend(t, testSpec()).(*proxyBackend)
	pb.providerURL = upstream.URL

	httpReq := httptest.NewRequest("GET", "/test/gateway/repos/org/public/%252e%252e/secret", nil)
	require.Equal(t, "/test/gateway/repos/org/public/%2e%2e/secret", httpReq.URL.Path, "what the request is authorized on")
	rec := httptest.NewRecorder()
	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential:     &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "sk-test"}},
	})

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "/repos/org/public/%252e%252e/secret", gotRequestURI)
	assert.Equal(t, "/repos/org/public/%2e%2e/secret", gotPath)
}

// A refused push is read to its end before it is answered, within the bounds of a
// push that is forwarded. When it can't be, the spec's answer is not used.
func TestProxyBackend_RenderGatewayError_DrainsAPush(t *testing.T) {
	const limit = 1 << 20
	serve := func(t *testing.T, declines bool, timeout time.Duration) (addr string, drained *atomic.Int64) {
		t.Helper()
		spec := testSpec()
		spec.ResolveUpstream = func(*http.Request, string, map[string]any) (Dispatch, bool) {
			return Dispatch{MaxBodySize: limit}, timeout > 0
		}
		push := &logical.GitPushDescriptor{Updates: []logical.GitRefUpdate{{Ref: "refs/heads/a"}}}
		drained = &atomic.Int64{}
		spec.RenderGatewayError = func(r *http.Request, f *logical.GatewayFailure) *logical.Response {
			assert.Same(t, push, GitPushOf(r))
			if declines {
				return nil
			}
			return &logical.Response{StatusCode: http.StatusOK, Body: []byte("refused")}
		}
		pb := setupBackend(t, spec).(*proxyBackend)
		pb.SetTimeout(timeout)
		if timeout == 0 {
			pb.SetMaxBodySize(0)
		}
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = &countedBody{ReadCloser: r.Body, n: drained}
			if r.Header.Get("Content-Encoding") != "" {
				r.Body = undecodedBody{r.Body}
			}
			resp := pb.RenderGatewayError(&logical.Request{HTTPRequest: r, ResponseWriter: w, GitPush: push},
				&logical.GatewayFailure{Class: logical.GatewayFailureDenied, Status: http.StatusForbidden, Err: errors.New("no"),
					Authenticated: r.Header.Get("Authorization") != "none"})
			if resp == nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if timeout < time.Second {
				time.Sleep(timeout + 50*time.Millisecond)
			}
			if err := r.Context().Err(); err != nil {
				t.Errorf("the request ended with the drain: %v", err)
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(resp.Body)
		}))
		t.Cleanup(s.Close)
		return s.URL, drained
	}
	post := func(t *testing.T, addr string, body io.Reader) int {
		t.Helper()
		resp, err := http.Post(addr+"/gateway/a.git/git-receive-pack", "", body)
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	zeros := func(n int) *bytes.Reader { return bytes.NewReader(make([]byte, n)) }
	chunked := func(n int) io.Reader { return io.MultiReader(zeros(n)) }

	t.Run("to its end", func(t *testing.T) {
		for name, body := range map[string]io.Reader{"with a length": zeros(limit), "chunked": chunked(limit)} {
			addr, drained := serve(t, false, time.Minute)
			assert.Equal(t, http.StatusOK, post(t, addr, body), name)
			assert.EqualValues(t, limit, drained.Load(), name)
		}
	})
	t.Run("as it was sent, when Warden decodes it", func(t *testing.T) {
		for sent, want := range map[int]int{limit: http.StatusOK, limit + 1: http.StatusForbidden} {
			addr, drained := serve(t, false, time.Minute)
			req, err := http.NewRequest(http.MethodPost, addr+"/gateway/a.git/git-receive-pack", chunked(sent))
			require.NoError(t, err)
			req.Header.Set("Content-Encoding", "gzip")
			resp, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			resp.Body.Close()
			assert.Equal(t, want, resp.StatusCode)
			assert.EqualValues(t, sent, drained.Load())
		}
	})
	t.Run("and its deadline ends with it", func(t *testing.T) {
		addr, drained := serve(t, false, 500*time.Millisecond)
		assert.Equal(t, http.StatusOK, post(t, addr, zeros(1000)))
		assert.EqualValues(t, 1000, drained.Load())
	})
	t.Run("on a mount with no limit and no timeout of its own", func(t *testing.T) {
		addr, drained := serve(t, false, 0)
		assert.Equal(t, http.StatusOK, post(t, addr, zeros(limit)))
		assert.EqualValues(t, limit, drained.Load())
	})
	t.Run("not past the largest body the mount takes", func(t *testing.T) {
		addr, drained := serve(t, false, time.Minute)
		assert.Equal(t, http.StatusForbidden, post(t, addr, zeros(limit+1)))
		assert.Zero(t, drained.Load(), "its length says so")

		addr, drained = serve(t, false, time.Minute)
		assert.Equal(t, http.StatusForbidden, post(t, addr, chunked(limit+1)))
		assert.EqualValues(t, limit+1, drained.Load())
	})
	t.Run("not past the mount's timeout", func(t *testing.T) {
		addr, _ := serve(t, false, 50*time.Millisecond)
		body, stalled := io.Pipe()
		defer stalled.Close()
		go func() { _, _ = stalled.Write([]byte("some")) }()
		start := time.Now()
		assert.Equal(t, http.StatusForbidden, post(t, addr, body))
		assert.Less(t, time.Since(start), 10*time.Second)
	})
	t.Run("not when the spec keeps Warden's answer", func(t *testing.T) {
		addr, drained := serve(t, true, time.Minute)
		assert.Equal(t, http.StatusForbidden, post(t, addr, zeros(1000)))
		assert.Zero(t, drained.Load())
	})
	t.Run("not for a caller Warden has not authenticated", func(t *testing.T) {
		addr, drained := serve(t, false, time.Minute)
		req, err := http.NewRequest(http.MethodPost, addr+"/gateway/a.git/git-receive-pack", zeros(1000))
		require.NoError(t, err)
		req.Header.Set("Authorization", "none")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
		assert.Zero(t, drained.Load())
	})
}

// undecodedBody is a body that Warden decodes as it is read, and that must be
// thrown away without that.
type undecodedBody struct{ io.ReadCloser }

func (undecodedBody) Read([]byte) (int, error) { return 0, errors.New("decoded") }

func (b undecodedBody) Encoded() io.Reader { return b.ReadCloser }

type countedBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (b *countedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}
