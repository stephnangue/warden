package helper

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A probe passes on a 200. A provider that can't be reached (a refused
// connection, a TLS failure, the request's deadline, a 5xx) is
// ErrIdPUnreachable, a 502; a config that is wrong (not an http or https URL,
// a CA that doesn't parse, a 404) is not, a 400.
func TestProbeURL(t *testing.T) {
	serve := func(status int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(tlsSrv.Close)

	require.NoError(t, ProbeURL(context.Background(), serve(http.StatusOK), ""))

	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	for name, tc := range map[string]struct {
		ctx context.Context
		url string
	}{
		"refused":       {context.Background(), "http://127.0.0.1:1"},
		"untrusted TLS": {context.Background(), tlsSrv.URL},
		"deadline":      {expired, serve(http.StatusOK)},
		"5xx":           {context.Background(), serve(http.StatusServiceUnavailable)},
		"500":           {context.Background(), serve(http.StatusInternalServerError)},
	} {
		err := ProbeURL(tc.ctx, tc.url, "")
		require.Error(t, err, name)
		assert.ErrorIs(t, err, ErrIdPUnreachable, name)
		assert.True(t, Unreachable(err), name)
		assert.Equal(t, http.StatusBadGateway, IdPWriteStatus(err), name)
	}

	for name, tc := range map[string]struct{ url, ca, want string }{
		"404":       {serve(http.StatusNotFound), "", "answered 404"},
		"not a URL": {"ftp://login.example.com", "", "is not an http or https URL"},
		"no host":   {"https://", "", "is not an http or https URL"},
		"bad CA":    {"https://login.example.com", "not-a-pem", "failed to parse CA certificate"},
	} {
		err := ProbeURL(context.Background(), tc.url, tc.ca)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.want, name)
		assert.False(t, Unreachable(err), name)
		assert.Equal(t, http.StatusBadRequest, IdPWriteStatus(err), name)
	}
}

// A probe with a CA trusts it and nothing else, and keeps what the default
// transport does: the proxy the environment names, its timeouts. Without a
// CA it is the default transport. A probe trusting a server's CA reaches it.
func TestProbeURL_CAClient(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(tlsSrv.Close)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw}))

	client, err := probeClient(caPEM)
	require.NoError(t, err)
	tr, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	assert.NotNil(t, tr.Proxy, "the environment's proxy")
	assert.Equal(t, http.DefaultTransport.(*http.Transport).TLSHandshakeTimeout, tr.TLSHandshakeTimeout)
	assert.NotZero(t, tr.IdleConnTimeout)
	require.NotNil(t, tr.TLSClientConfig)
	assert.NotNil(t, tr.TLSClientConfig.RootCAs)

	client, err = probeClient("")
	require.NoError(t, err)
	assert.Nil(t, client.Transport, "the default transport")

	require.NoError(t, ProbeURL(context.Background(), tlsSrv.URL, caPEM))
}

// An error from a library that wrapped a network failure is unreachable; one
// that says what the provider published is wrong is not.
func TestUnreachable(t *testing.T) {
	_, err := http.Get("http://127.0.0.1:1")
	require.Error(t, err)
	assert.True(t, Unreachable(fmt.Errorf("discovery: %w", err)), "a wrapped dial error")
	assert.True(t, Unreachable(context.DeadlineExceeded))
	assert.False(t, Unreachable(errors.New("issuer did not match")))
	assert.False(t, Unreachable(fmt.Errorf("discovery: %v", err)), "a failure not wrapped can't be told apart")
}
