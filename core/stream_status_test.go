// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/helper/copybuf"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStreamedStatusCode(t *testing.T) {
	// A captured status always wins, even if the context later errored.
	assert.Equal(t, http.StatusOK, streamedStatusCode(http.StatusOK, nil))
	assert.Equal(t, http.StatusOK, streamedStatusCode(http.StatusOK, context.Canceled))
	assert.Equal(t, http.StatusForbidden, streamedStatusCode(http.StatusForbidden, context.DeadlineExceeded))

	// Nothing written + client hung up → 499.
	assert.Equal(t, statusClientClosedRequest, streamedStatusCode(0, context.Canceled))
	// Wrapped cancellation still resolves (errors.Is traversal).
	assert.Equal(t, statusClientClosedRequest, streamedStatusCode(0, fmt.Errorf("ctx: %w", context.Canceled)))

	// Nothing written + upstream deadline → 504.
	assert.Equal(t, http.StatusGatewayTimeout, streamedStatusCode(0, context.DeadlineExceeded))

	// Nothing written and no context error → outcome unknown, preserve 0.
	assert.Equal(t, 0, streamedStatusCode(0, nil))
}

func TestStreamInterruptCause(t *testing.T) {
	live := context.Background()
	gone, cancel := context.WithCancel(live)
	cancel()
	late, cancel := context.WithDeadline(live, time.Now().Add(-time.Second))
	defer cancel()

	for name, tc := range map[string]struct {
		inbound, forwarded context.Context
		want               string
	}{
		"the client left":                           {gone, live, streamCutByClient},
		"the time limit passed":                     {live, late, streamCutByTimeout},
		"both: the client explains the rest":        {gone, late, streamCutByClient},
		"neither":                                   {live, live, streamCutByUpstream},
		"the backend cancels its context on return": {live, gone, streamCutByUpstream},
	} {
		t.Run(name, func(t *testing.T) {
			req := &logical.Request{HTTPRequest: httptest.NewRequestWithContext(tc.forwarded, http.MethodGet, "/", nil)}
			assert.Equal(t, tc.want, streamInterruptCause(tc.inbound, req))
		})
	}
	assert.Equal(t, streamCutByUpstream, streamInterruptCause(live, &logical.Request{}))
}

// streamingGateway forwards to up as the provider gateways do: a time limit on
// the request's context, then httputil.ReverseProxy, or its own copy of the body
// that panics with http.ErrAbortHandler when the copy fails.
type streamingGateway struct {
	gitPushBackend
	up        *url.URL
	timeout   time.Duration
	openEnded bool
	ownCopy   bool
}

func (b *streamingGateway) HandleRequest(ctx context.Context, req *logical.Request) (*logical.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	req.OpenEnded = b.openEnded
	req.HTTPRequest = req.HTTPRequest.WithContext(ctx)
	target := &url.URL{Scheme: b.up.Scheme, Host: b.up.Host, Path: "/" + path.Base(req.HTTPRequest.URL.Path)}
	req.UpstreamURL = target.String()
	if !b.ownCopy {
		// No FlushInterval, as the framework's proxy has none.
		(&httputil.ReverseProxy{
			Rewrite:  func(r *httputil.ProxyRequest) { r.Out.URL = target },
			ErrorLog: log.New(io.Discard, "", 0),
		}).ServeHTTP(req.ResponseWriter, req.HTTPRequest)
		return &logical.Response{Streamed: true}, nil
	}
	out, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultTransport.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	req.ResponseWriter.WriteHeader(resp.StatusCode)
	if _, err := copybuf.CopyResponse(req.ResponseWriter, resp.Body); err != nil {
		panic(http.ErrAbortHandler)
	}
	return &logical.Response{Streamed: true}, nil
}

// streamed is what one response through a streamingGateway left behind.
type streamed struct {
	body    string
	readErr error
	req     *logical.Request
	entries []*audit.LogEntry
	log     string
}

// stream gets name from an upstream through core, behind an HTTP server that
// aborts an interrupted response as the HTTP layer does. With leave, the client
// reads the first bytes and goes. The upstream's "whole" is a whole response,
// "cut" one it drops, "events" a stream without an end, and "dropped" one it
// drops after a few events.
func stream(t *testing.T, name string, leave bool, b *streamingGateway) streamed {
	t.Helper()
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flush := http.NewResponseController(w).Flush
		switch r.URL.Path {
		case "/whole":
			_, _ = io.WriteString(w, "whole")
		case "/cut":
			_, _ = io.WriteString(w, "partial")
			_ = flush()
			panic(http.ErrAbortHandler)
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			for i := 0; r.Context().Err() == nil; i++ {
				_, _ = io.WriteString(w, "data: x\n\n")
				_ = flush()
				if i == 3 && r.URL.Path == "/dropped" {
					panic(http.ErrAbortHandler)
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	}))
	up.Config.ErrorLog = log.New(io.Discard, "", 0)
	up.Start()
	defer up.Close()

	e, _ := gitPushEnv(t)
	rec, logs := &accessAuditRecorder{}, &lockedBuffer{}
	e.c.auditManager = rec
	cfg := logger.DefaultConfig()
	cfg.Level = logger.DebugLevel
	cfg.Outputs = []io.Writer{logs}
	e.c.logger, _ = logger.NewGatedLogger(cfg, logger.GatedWriterConfig{Underlying: logs, InitialState: logger.GateOpen})

	b.gitProbeBackend = *gitBackend("jwt")
	b.up, _ = url.Parse(up.URL)
	mountGateway(t, e.c, "st/", b)
	require.NoError(t, setRawPolicy(t, e.c.policyStore, "access-reader", PolicyTypeCBP, `path "st/*" { capabilities = ["read"] }`))

	var out streamed
	handled := make(chan struct{})
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handled)
		p := "st/gateway/" + name
		r.URL.Path = "/v1/" + p
		r.Header.Set("X-Warden-Role", "unruled")
		r.Header.Set("Authorization", "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
		out.req = &logical.Request{
			Path: p, Operation: logical.ReadOperation, RequestID: "req-1",
			HTTPRequest: r, ResponseWriter: logical.NewStatusRecordingWriter(w),
		}
		resp, err := e.c.HandleRequest(r.Context(), out.req)
		if assert.NoError(t, err) && assert.NotNil(t, resp) {
			assert.NoError(t, resp.Err)
		}
		if out.req.Interrupted {
			panic(http.ErrAbortHandler)
		}
	}))
	front.Config.ErrorLog = log.New(io.Discard, "", 0)
	front.Start()
	defer front.Close()

	resp, err := http.Get(front.URL)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	if leave {
		_, err = io.ReadFull(resp.Body, make([]byte, 5))
		require.NoError(t, err)
	} else {
		var body []byte
		body, out.readErr = io.ReadAll(resp.Body)
		out.body = string(body)
	}
	_ = resp.Body.Close()
	select {
	case <-handled:
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not end")
	}

	// The request holds nothing on its mount once it is over.
	unmounted := make(chan error, 1)
	go func() { unmounted <- e.c.router.Unmount(e.ctx, "st/") }()
	select {
	case err := <-unmounted:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the mount is still locked")
	}
	out.entries, out.log = rec.responses, logs.String()
	return out
}

// A response the backend aborts is audited as any streamed one, and marked for
// the HTTP layer.
func TestHandleRequest_AbortedStream(t *testing.T) {
	const line = "streamed response interrupted"
	check := func(t *testing.T, got streamed, name string) {
		t.Helper()
		require.Len(t, got.entries, 1)
		e := got.entries[0]
		assert.Equal(t, http.StatusOK, e.Response.StatusCode)
		assert.True(t, e.Response.Streamed)
		assert.True(t, strings.HasSuffix(e.Response.UpstreamURL, "/"+name), e.Response.UpstreamURL)
		assert.NotNil(t, e.Auth)
		assert.Empty(t, e.Error)
		assert.Nil(t, got.req.TokenEntry())
	}

	t.Run("a whole response", func(t *testing.T) {
		got := stream(t, "whole", false, &streamingGateway{timeout: time.Minute})
		require.NoError(t, got.readErr)
		assert.Equal(t, "whole", got.body)
		check(t, got, "whole")
		assert.False(t, got.req.Interrupted)
		assert.NotContains(t, got.log, line)
	})
	for name, ownCopy := range map[string]bool{"ReverseProxy": false, "its own copy": true} {
		t.Run("the upstream cuts it, "+name, func(t *testing.T) {
			got := stream(t, "cut", false, &streamingGateway{timeout: time.Minute, ownCopy: ownCopy})
			assert.ErrorIs(t, got.readErr, io.ErrUnexpectedEOF)
			assert.Equal(t, "partial", got.body)
			check(t, got, "cut")
			assert.True(t, got.req.Interrupted)
			assert.Equal(t, 1, strings.Count(got.log, line), got.log)
			assert.Contains(t, got.log, streamCutByUpstream)
			assert.Contains(t, got.log, "req-1")
		})
	}
	t.Run("the client leaves", func(t *testing.T) {
		got := stream(t, "events", true, &streamingGateway{timeout: time.Minute})
		check(t, got, "events")
		assert.True(t, got.req.Interrupted)
		assert.Equal(t, 1, strings.Count(got.log, line), got.log)
	})
}

// The time limit interrupts a response, unless it is how that response ends.
func TestHandleRequest_OpenEndedStreamEndsAtItsLimit(t *testing.T) {
	const line = "streamed response interrupted"
	const limit = 100 * time.Millisecond

	for name, ownCopy := range map[string]bool{"ReverseProxy": false, "its own copy": true} {
		t.Run("open-ended, "+name, func(t *testing.T) {
			got := stream(t, "events", false, &streamingGateway{timeout: limit, openEnded: true, ownCopy: ownCopy})
			assert.NoError(t, got.readErr)
			assert.NotEmpty(t, got.body)
			assert.False(t, got.req.Interrupted)
			assert.NotContains(t, got.log, line)
			require.Len(t, got.entries, 1)
			assert.Equal(t, http.StatusOK, got.entries[0].Response.StatusCode)
		})
	}
	t.Run("any other", func(t *testing.T) {
		got := stream(t, "events", false, &streamingGateway{timeout: limit})
		assert.ErrorIs(t, got.readErr, io.ErrUnexpectedEOF)
		assert.True(t, got.req.Interrupted)
		assert.Contains(t, got.log, line)
		assert.Contains(t, got.log, streamCutByTimeout)
	})
	t.Run("open-ended, and the upstream drops it", func(t *testing.T) {
		got := stream(t, "dropped", false, &streamingGateway{timeout: time.Minute, openEnded: true})
		assert.ErrorIs(t, got.readErr, io.ErrUnexpectedEOF)
		assert.True(t, got.req.Interrupted)
		assert.Contains(t, got.log, line)
	})
}

// panickingGateway panics with a value.
type panickingGateway struct {
	gitPushBackend
	value any
}

func (b *panickingGateway) HandleRequest(context.Context, *logical.Request) (*logical.Response, error) {
	panic(b.value)
}

// Only a streamed response can be aborted, and only http.ErrAbortHandler says
// that it was: any other panic goes on unchanged.
func TestDoRouting_OtherPanicsPassThrough(t *testing.T) {
	c := createTestCore(t)
	boom := errors.New("boom")
	for name, tc := range map[string]struct {
		value    any
		streamed bool
	}{
		"another value":               {boom, true},
		"a request that is no stream": {http.ErrAbortHandler, false},
	} {
		t.Run(name, func(t *testing.T) {
			mount := strings.ReplaceAll(name, " ", "-") + "/"
			mountGateway(t, c, mount, &panickingGateway{value: tc.value})
			req := &logical.Request{Path: mount + "gateway/x", Streamed: tc.streamed}
			assert.PanicsWithValue(t, tc.value, func() { _, _ = c.doRouting(rootCtx(), req) })
			assert.False(t, req.Interrupted)
		})
	}
}

// A request reaches a backend through doRouting, which catches an aborted
// response. admitAt routes an internal read, which writes no response.
func TestRouterRoute_OnlyThroughDoRouting(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	callers := map[string]bool{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				route, ok := n.(*ast.SelectorExpr)
				if !ok || route.Sel.Name != "Route" {
					return true
				}
				if on, ok := route.X.(*ast.SelectorExpr); ok && on.Sel.Name == "router" {
					callers[fn.Name.Name] = true
				}
				return true
			})
		}
	}
	assert.Equal(t, map[string]bool{"doRouting": true, "admitAt": true}, callers)
}
