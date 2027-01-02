package dualgateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/sigv4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- extractAPIPath ---

func TestExtractAPIPath(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"/provider/gateway/some/path", "/some/path"},
		{"/provider/gateway/me", "/me"},
		{"/provider/role/admin/gateway/cloud/project", "/cloud/project"},
		{"/provider/gateway", "/"},
		{"/no-gateway-here", "/no-gateway-here"},
		// Only a whole segment is the gateway.
		{"/gateway-prod/gateway/me", "/me"},
		{"/provider/role/gateways/gateway/me", "/me"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.expected, extractAPIPath(tt.input))
		})
	}
}

// --- handleGateway auto-detection ---

func TestHandleGateway_RoutesToAPIForNonSigV4(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NotEmpty(t, r.Header.Get("X-Auth-Token"))
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	b := createBackend(t, headerAuthSpec)
	b.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/gateway/test", nil)

	req := &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"secret_key": "val"},
		},
	}

	b.handleGateway(context.Background(), req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

// --- handleAPIRequest: header auth (Scaleway-like) ---

func TestHandleAPIRequest_HeaderAuth(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "warden-test-proxy", r.Header.Get("User-Agent"))
		assert.Equal(t, "test-secret-key", r.Header.Get("X-Auth-Token"))
		assert.Empty(t, r.Header.Get("X-Warden-Token"))
		// Token-exchange inputs are internal secrets and must never reach upstream.
		assert.Empty(t, r.Header.Get("X-Warden-Subject-Token"))
		assert.Empty(t, r.Header.Get("X-Warden-Actor-Token"))
		assert.Equal(t, "/instance/v1/zones/fr-par-1/servers", r.URL.Path)
		assert.Equal(t, "page=2", r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"servers":[]}`))
	}))
	defer upstream.Close()

	b := createBackend(t, headerAuthSpec)
	b.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/instance/v1/zones/fr-par-1/servers?page=2", nil)
	httpReq.Header.Set("X-Warden-Token", "should-be-stripped")
	httpReq.Header.Set("X-Warden-Subject-Token", "eyJ.subject")
	httpReq.Header.Set("X-Warden-Actor-Token", "eyJ.actor")

	req := &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"access_key": "AK", "secret_key": "test-secret-key"},
		},
	}

	b.handleAPIRequest(context.Background(), req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "servers")
}

// The client's Connection lines cannot remove the headers Warden sets, and a
// name on the second line is removed too.
func TestHandleAPIRequest_ConnectionCannotDropWardenHeaders(t *testing.T) {
	var got http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
	}))
	defer upstream.Close()

	b := createBackend(t, headerAuthSpec)
	b.providerURL = upstream.URL
	rec := httptest.NewRecorder()
	req := apiRequest(rec)
	req.HTTPRequest.Header["Connection"] = []string{"X-Auth-Token, User-Agent", "X-Second-Line"}
	req.HTTPRequest.Header.Set("X-Second-Line", "client")
	b.handleAPIRequest(context.Background(), req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "val", got.Get("X-Auth-Token"))
	assert.Equal(t, "warden-test-proxy", got.Get("User-Agent"))
	assert.Empty(t, got.Values("X-Second-Line"))
}

// --- handleAPIRequest: bearer auth (OVH-like) ---

func TestHandleAPIRequest_BearerAuth(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "warden-bearer-proxy", r.Header.Get("User-Agent"))
		assert.Equal(t, "Bearer test-api-token", r.Header.Get("Authorization"))
		assert.Empty(t, r.Header.Get("X-Warden-Token"))
		assert.Equal(t, "/me", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"nichandle":"xx12345"}`))
	}))
	defer upstream.Close()

	b := createBackend(t, bearerAuthSpec)
	b.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/me", nil)
	httpReq.Header.Set("Authorization", "Bearer client-jwt-should-be-stripped")

	req := &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "bearer_keys",
			Data: map[string]string{"api_token": "test-api-token", "access_key": "AK", "secret_key": "SK"},
		},
	}

	b.handleAPIRequest(context.Background(), req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "nichandle")
}

// --- inbound Authorization never reaches the upstream ---

// Whatever Authorization carried inbound was a credential for Warden — an agent
// bearer, or a user's on a protected-resource mount. A provider that
// authenticates with some other header used to forward it untouched, which sent
// the caller's Warden token on to the vendor.
func TestHandleAPIRequest_InboundAuthorizationIsNotForwarded(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("Authorization"),
			"the caller's Warden credential must not reach the upstream")
		assert.Equal(t, "injected-secret", r.Header.Get("X-Auth-Token"))
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	b := createBackend(t, headerAuthSpec)
	b.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/test", nil)
	httpReq.Header.Set("Authorization", "Bearer original-jwt")

	req := &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"secret_key": "injected-secret"},
		},
	}

	b.handleAPIRequest(context.Background(), req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

// The headers a request's Connection header names are hop-by-hop, so they stop at
// this hop with Connection itself.
func TestHandleAPIRequest_ConnectionListedHeadersAreNotForwarded(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("X-Hop"), "a Connection-listed header reached the upstream")
		assert.Equal(t, "keep-me", r.Header.Get("X-Keep"))
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	b := createBackend(t, headerAuthSpec)
	b.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/test", nil)
	httpReq.Header.Set("Connection", "X-Hop")
	httpReq.Header.Set("X-Hop", "hop-only")
	httpReq.Header.Set("X-Keep", "keep-me")

	req := &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"secret_key": "injected-secret"},
		},
	}

	b.handleAPIRequest(context.Background(), req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

// --- StripAuthorization: true (bearer auth replaces Authorization) ---

func TestHandleAPIRequest_StripAuthorization_True(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer provider-token", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	b := createBackend(t, bearerAuthSpec)
	b.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/test", nil)
	httpReq.Header.Set("Authorization", "Bearer original-client-jwt")

	req := &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "bearer_keys",
			Data: map[string]string{"api_token": "provider-token"},
		},
	}

	b.handleAPIRequest(context.Background(), req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

// --- Nil credential returns 401 ---

func TestHandleAPIRequest_NilCredential(t *testing.T) {
	b := createBackend(t, headerAuthSpec)

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/test", nil)

	b.handleAPIRequest(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
	})
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

// --- Upstream connection error returns 502 ---

func TestHandleAPIRequest_UpstreamError(t *testing.T) {
	b := createBackend(t, headerAuthSpec)
	b.providerURL = "http://127.0.0.1:1"

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/test", nil)

	b.handleAPIRequest(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"secret_key": "val"},
		},
	})
	assert.Equal(t, http.StatusBadGateway, rec.Code)
}

// silentUpstream never answers: it waits for the request's context to end.
var silentUpstream = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
})

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func apiRequest(rec *httptest.ResponseRecorder) *logical.Request {
	return &logical.Request{
		HTTPRequest:    httptest.NewRequest("GET", "/test", nil),
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"secret_key": "val"},
		},
	}
}

// The mount's timeout passing before the upstream answers is a 504: the
// client is still waiting. Only the outgoing request carries that deadline,
// so the inbound request's context alone would never show it.
func TestHandleAPIRequest_UpstreamTooSlowAnswers504(t *testing.T) {
	b := createBackend(t, headerAuthSpec)
	b.providerURL = "http://upstream.test"
	b.SetTimeout(20 * time.Millisecond)
	b.SetTransport(silentUpstream)

	rec := httptest.NewRecorder()
	b.handleAPIRequest(context.Background(), apiRequest(rec))

	assert.Equal(t, http.StatusGatewayTimeout, rec.Code)
	assert.Equal(t, "Gateway Timeout\n", rec.Body.String())
}

// A client that went away gets nothing written: no one is reading.
func TestHandleAPIRequest_ClientGoneWritesNothing(t *testing.T) {
	b := createBackend(t, headerAuthSpec)
	b.providerURL = "http://upstream.test"
	b.SetTransport(silentUpstream)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := httptest.NewRecorder()
	b.handleAPIRequest(ctx, apiRequest(rec))

	assert.Empty(t, rec.Header())
	assert.Zero(t, rec.Body.Len())
}

// --- Proxy/Warden headers are stripped, custom headers survive ---

func TestHandleAPIRequest_StripsProxyHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("X-Warden-Token"))
		assert.Empty(t, r.Header.Get("X-Warden-Role"))
		assert.Empty(t, r.Header.Get("X-Forwarded-For"))
		assert.Empty(t, r.Header.Get("X-Real-Ip"))
		assert.Empty(t, r.Header.Get("Proxy-Authorization"))
		assert.Equal(t, "keep-me", r.Header.Get("X-Custom-Header"))
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	b := createBackend(t, headerAuthSpec)
	b.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/test", nil)
	httpReq.Header.Set("X-Warden-Token", "strip")
	httpReq.Header.Set("X-Warden-Role", "strip")
	httpReq.Header.Set("X-Forwarded-For", "strip")
	httpReq.Header.Set("X-Real-Ip", "strip")
	httpReq.Header.Set("Proxy-Authorization", "strip")
	httpReq.Header.Set("X-Custom-Header", "keep-me")

	b.handleAPIRequest(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"secret_key": "val"},
		},
	})
	assert.Equal(t, http.StatusOK, rec.Code)
}

// --- S3 endpoint parameterization ---

func TestS3EndpointParameterization(t *testing.T) {
	assert.Equal(t, "s3.fr-par.test.cloud", headerAuthSpec.S3Endpoint(nil, "fr-par"))
	assert.Equal(t, "s3.gra.bearer.net", bearerAuthSpec.S3Endpoint(nil, "gra"))
}

func TestS3EndpointWithState(t *testing.T) {
	spec := &ProviderSpec{
		Name: "r2", HelpText: "h", CredentialType: "c",
		DefaultURL: "https://x.com", URLConfigKey: "r2_url",
		DefaultTimeout: 30e9, UserAgent: "u",
		APIAuth: APIAuthStrategy{HeaderName: "X", HeaderValueFormat: "%s", CredentialField: "k"},
		S3Endpoint: func(state map[string]any, region string) string {
			acct, _ := state["account_id"].(string)
			return acct + ".r2.cloudflarestorage.com"
		},
	}
	state := map[string]any{"account_id": "abc123"}
	assert.Equal(t, "abc123.r2.cloudflarestorage.com", spec.S3Endpoint(state, "auto"))
}

// --- aws-chunked uploads ---

// The Go S3 client uploads an object over TLS as one aws-chunked chunk. The
// object store receives the object, above 10 MiB too.
func TestHandleS3Request_ClientUploadArrivesIntact(t *testing.T) {
	var received []byte
	b := createBackendWithConfig(t, headerAuthSpec, map[string]any{"max_body_size": int64(32 << 20)})
	b.SetTransport(roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		received, _ = io.ReadAll(r.Body)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Etag": {`"x"`}}, Body: http.NoBody}, nil
	}))
	var payload string
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload = r.Header.Get("X-Amz-Content-Sha256")
		b.handleGateway(r.Context(), s3Request(w, r))
	}))
	defer front.Close()
	client := s3.New(s3.Options{
		Region:                     "fr-par",
		BaseEndpoint:               aws.String(front.URL + "/gateway"),
		UsePathStyle:               true,
		RetryMaxAttempts:           1,
		HTTPClient:                 front.Client(),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenSupported,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "role", SecretAccessKey: "role"}, nil
		}),
	})

	for _, size := range []int{1 << 10, 9 << 20, 12 << 20} {
		object := make([]byte, size)
		_, _ = rand.Read(object)
		_, err := client.PutObject(context.Background(), &s3.PutObjectInput{
			Bucket: aws.String("bucket"), Key: aws.String("key"), Body: bytes.NewReader(object),
		})
		require.NoError(t, err)
		require.Equal(t, "STREAMING-UNSIGNED-PAYLOAD-TRAILER", payload, "the client did not send the encoding under test")
		assert.True(t, bytes.Equal(object, received), "%d bytes sent, %d received", size, len(received))
	}
}

// An aws-chunked upload that does not decode is refused, and nothing is
// forwarded.
func TestHandleS3Request_RefusesUndecodableAWSChunkedBody(t *testing.T) {
	forwarded := false
	b := createBackend(t, headerAuthSpec)
	b.SetTransport(roundTripperFunc(func(*http.Request) (*http.Response, error) {
		forwarded = true
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
	}))

	r := httptest.NewRequest("PUT", "https://warden.test/gateway/bucket/key", strings.NewReader("5\r\nhello\r\n"))
	r.Header.Set("Content-Encoding", "aws-chunked")
	const payload = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
	r.Header.Set("X-Amz-Content-Sha256", payload)
	signer := v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	require.NoError(t, signer.SignHTTP(context.Background(), aws.Credentials{AccessKeyID: "role", SecretAccessKey: "role"},
		r, payload, "s3", "fr-par", time.Now()))

	rec := httptest.NewRecorder()
	b.handleGateway(context.Background(), s3Request(rec, r))

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "Failed to decode aws-chunked request body")
	assert.False(t, forwarded, "the request was forwarded")
}

// --- object keys ---

// An object store rebuilds the signed path from the key it decodes, escaping
// every byte but letters, digits and "-._~/". The path that leaves the gateway
// has that escaping, however the client wrote the key, or the store answers
// SignatureDoesNotMatch.
func TestHandleS3Request_ObjectKeyEscaping(t *testing.T) {
	signer := func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true }
	// The path as the client sends it, and as the store signs it.
	for sent, want := range map[string]string{
		// As the SDKs escape a key.
		"dt%3D2026-01-01/part-0.parquet":   "dt%3D2026-01-01/part-0.parquet",
		"a%3Db%2Bc%26d%3Ae%40f%2Cg%3Bh%24": "a%3Db%2Bc%26d%3Ae%40f%2Cg%3Bh%24",
		"a%20b/100%25/%C3%A9%281%29":       "a%20b/100%25/%C3%A9%281%29",
		"plain-key_1.0~x":                  "plain-key_1.0~x",
		// As other clients may.
		"dt=2026-01-01/a+b&c:d@e,f;g$": "dt%3D2026-01-01/a%2Bb%26c%3Ad%40e%2Cf%3Bg%24",
		"a%2Fb%3dc%41":                 "a/b%3DcA",
	} {
		t.Run(sent, func(t *testing.T) {
			var got string
			signed := false
			b := createBackend(t, headerAuthSpec)
			b.SetTransport(roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				got = r.URL.EscapedPath()
				store := r.Clone(r.Context())
				store.URL.RawPath = "/bucket/" + want
				var err error
				signed, err = sigv4.VerifyIncomingSignature(b.Logger, []func(*v4.SignerOptions){signer}, store, nil,
					aws.Credentials{AccessKeyID: "AK", SecretAccessKey: "SK"}, "s3", "fr-par")
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, err
			}))

			r := httptest.NewRequest("GET", "https://warden.test/gateway/bucket/"+sent, nil)
			require.NoError(t, v4.NewSigner(signer).SignHTTP(context.Background(), aws.Credentials{AccessKeyID: "role", SecretAccessKey: "role"},
				r, sigv4.ComputePayloadHash(nil), "s3", "fr-par", time.Now()))
			rec := httptest.NewRecorder()
			b.handleGateway(context.Background(), s3Request(rec, r))

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, "/bucket/"+want, got)
			assert.True(t, signed, "the store computes another signature")
		})
	}
}

// s3Request is r as core hands it to the gateway, with the store's keys.
func s3Request(w http.ResponseWriter, r *http.Request) *logical.Request {
	return &logical.Request{HTTPRequest: r, ResponseWriter: w, Credential: &credential.Credential{
		Type: "test_keys",
		Data: map[string]string{"access_key": "AK", "secret_key": "SK"},
	}}
}

// --- RewriteAPITarget hook ---

// specWithRewrite clones headerAuthSpec and adds a RewriteAPITarget function that
// forwards /gateway/<host>/<rest> to https://<host><rest> on the given upstream.
func specWithRewrite(rewrite func(providerURL, apiPath string, state map[string]any) (*url.URL, error), onConfigParsed func(map[string]any) map[string]any) *ProviderSpec {
	return &ProviderSpec{
		Name:           "rewritetest",
		HelpText:       "h",
		CredentialType: "test_keys",
		DefaultURL:     "https://api.unused.com",
		URLConfigKey:   "rewrite_url",
		DefaultTimeout: 30e9,
		UserAgent:      "warden-rewrite-proxy",
		APIAuth: APIAuthStrategy{
			HeaderName:        "X-Auth-Token",
			HeaderValueFormat: "%s",
			CredentialField:   "secret_key",
		},
		S3Endpoint: func(_ map[string]any, region string) string {
			return "s3." + region + ".rewrite.cloud"
		},
		OnConfigParsed:   onConfigParsed,
		RewriteAPITarget: rewrite,
	}
}

func TestHandleAPIRequest_RewriteAPITarget_Invoked(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	rewrite := func(_ string, apiPath string, _ map[string]any) (*url.URL, error) {
		// Prepend "/transformed" and send to upstream
		return url.Parse(upstream.URL + "/transformed" + apiPath)
	}
	b := createBackend(t, specWithRewrite(rewrite, nil))

	rec := httptest.NewRecorder()
	req := &logical.Request{
		HTTPRequest:    httptest.NewRequest("GET", "/gateway/foo", nil),
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"secret_key": "v"},
		},
	}
	b.handleAPIRequest(context.Background(), req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "/transformed/foo", gotPath, "upstream should receive the transformed path")
}

func TestHandleAPIRequest_RewriteAPITarget_ErrorReturns400(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	rewrite := func(_ string, _ string, _ map[string]any) (*url.URL, error) {
		return nil, assertableError("host not allowed")
	}
	b := createBackend(t, specWithRewrite(rewrite, nil))

	rec := httptest.NewRecorder()
	req := &logical.Request{
		HTTPRequest:    httptest.NewRequest("GET", "/gateway/whatever", nil),
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"secret_key": "v"},
		},
	}
	b.handleAPIRequest(context.Background(), req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "host not allowed")
	assert.False(t, upstreamCalled, "upstream must not be hit when hook rejects")
}

// assertableError is a simple fmt.Stringer-based error without pulling fmt.Errorf
// closures into table tests.
type assertableError string

func (e assertableError) Error() string { return string(e) }

func TestHandleAPIRequest_NilRewriteUsesDefault(t *testing.T) {
	// Regression: Scaleway/OVH/Cloudflare rely on the default providerURL + apiPath behavior.
	var gotURL string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	b := createBackend(t, headerAuthSpec)
	b.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	req := &logical.Request{
		HTTPRequest:    httptest.NewRequest("GET", "/gateway/v1/servers", nil),
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"secret_key": "v"},
		},
	}
	b.handleAPIRequest(context.Background(), req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "/v1/servers", gotURL)
}

func TestHandleAPIRequest_RewriteAPITarget_ReceivesState(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	onConfigParsed := func(_ map[string]any) map[string]any {
		return map[string]any{"tenant": "acme"}
	}
	rewrite := func(_ string, apiPath string, state map[string]any) (*url.URL, error) {
		tenant, _ := state["tenant"].(string)
		return url.Parse(upstream.URL + "/" + tenant + apiPath)
	}
	spec := specWithRewrite(rewrite, onConfigParsed)
	b := createBackend(t, spec)
	// Manually trigger OnConfigParsed state population since createBackend doesn't pass config
	b.extraState = onConfigParsed(nil)

	rec := httptest.NewRecorder()
	req := &logical.Request{
		HTTPRequest:    httptest.NewRequest("GET", "/gateway/thing", nil),
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"secret_key": "v"},
		},
	}
	b.handleAPIRequest(context.Background(), req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "/acme/thing", gotPath)
}

func TestHandleGateway_SigV4_DoesNotInvokeRewriteAPITarget(t *testing.T) {
	// Verifies that SigV4 (S3/COS) requests route to handleS3Request and never
	// invoke the API-mode hook. Regression guard for the IBM COS design.
	hookInvoked := false
	rewrite := func(_ string, _ string, _ map[string]any) (*url.URL, error) {
		hookInvoked = true
		return url.Parse("https://wrong.example.com/")
	}
	b := createBackend(t, specWithRewrite(rewrite, nil))

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/gateway/some/bucket/key", nil)
	httpReq.Header.Set("Authorization",
		"AWS4-HMAC-SHA256 Credential=test/20260410/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=abc")
	req := &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
	}

	b.handleGateway(context.Background(), req)

	assert.False(t, hookInvoked, "RewriteAPITarget must not be called for SigV4 requests")
}

// TestHandleAPIRequest_UpstreamReceivesTheAuthorizedPath: a double-encoded dot
// segment is authorized as a literal "%2e%2e" segment and reaches the upstream
// as one, never as a ".." it would resolve.
func TestHandleAPIRequest_UpstreamReceivesTheAuthorizedPath(t *testing.T) {
	var gotRequestURI string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRequestURI = r.RequestURI
	}))
	defer upstream.Close()

	b := createBackend(t, headerAuthSpec)
	b.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	b.handleAPIRequest(context.Background(), &logical.Request{
		HTTPRequest:    httptest.NewRequest("GET", "/gateway/v1/a/%252e%252e/b?x=1", nil),
		ResponseWriter: rec,
		Credential: &credential.Credential{
			Type: "test_keys",
			Data: map[string]string{"secret_key": "v"},
		},
	})

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "/v1/a/%252e%252e/b?x=1", gotRequestURI)
}
