package googlesa

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testEmail = "sa@proj.iam.gserviceaccount.com"

// testKey is a service-account key whose token_uri is tokenURI.
func testKey(t *testing.T, tokenURI string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	b, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "proj",
		"private_key_id": "key-1",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   testEmail,
		"token_uri":      tokenURI,
	})
	require.NoError(t, err)
	return string(b)
}

// recorder takes the entries of the grants released through a gate over it, or
// refuses them with err. It is told which grants reached the token endpoint, so
// a test can tell whether an entry was offered before its grant was sent.
type recorder struct {
	mu      sync.Mutex
	err     error
	got     []*credential.SignedAssertion
	early   bool // a grant reached the token endpoint before its entry was offered
	arrived []string
}

func (r *recorder) RecordAssertion(_ context.Context, a *credential.SignedAssertion) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, a)
	return "grant-entry", r.err
}

// received notes a grant the token endpoint received.
func (r *recorder) received(grant string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.arrived = append(r.arrived, grant)
	for _, a := range r.got {
		if opaque.Reveal(a.JWT) == grant {
			return
		}
	}
	r.early = true
}

// tokenEndpoint answers every grant with an access token, noting each on rec.
func tokenEndpoint(t *testing.T, rec *recorder) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		rec.received(r.PostForm.Get("assertion"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"ya29.token","token_type":"Bearer","expires_in":3600}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

type request struct{ id string }

func forRequest() context.Context {
	return credential.WithAssertionOrigin(context.Background(), &request{"req-1"})
}

// Token's grant is recorded before it leaves, for the request it is signed for,
// as x/oauth2 signed it, and noted on the caller's scope.
func TestToken_RecordsTheGrantBeforeItIsSent(t *testing.T) {
	rec := &recorder{}
	srv := tokenEndpoint(t, rec)
	ctx, scope := credential.WithAssertionScope(forRequest(), "a-spec")

	tok, err := Token(ctx, srv.Client(), credential.NewAssertionGate(rec, nil), testKey(t, srv.URL), "scope-a", "scope-b")
	require.NoError(t, err)
	assert.Equal(t, "ya29.token", tok.AccessToken)

	require.Len(t, rec.got, 1)
	require.Len(t, rec.arrived, 1)
	assert.False(t, rec.early, "the grant was sent before its entry was offered")
	a := rec.got[0]
	assert.Equal(t, rec.arrived[0], opaque.Reveal(a.JWT), "the grant sent is the one recorded")
	assert.Equal(t, credential.AssertionKindGrant, a.Kind)
	assert.Equal(t, credential.SignerRef{Backend: credential.SignerLocal}, a.Signer)
	assert.Equal(t, "RS256", a.Alg)
	assert.Equal(t, "key-1", a.Kid, "x/oauth2 names the key by its private_key_id")
	assert.Equal(t, "JWT", a.Typ)
	assert.Equal(t, &request{"req-1"}, a.Origin)
	assert.Equal(t, "a-spec", a.SpecName)

	claims := opaque.Reveal(a.Claims)
	assert.Equal(t, testEmail, claims["iss"])
	assert.Equal(t, "scope-a scope-b", claims["scope"])
	assert.Equal(t, srv.URL, claims["aud"])
	assert.NotContains(t, claims, "jti", "x/oauth2 writes no jti, and none is added")
	assert.Equal(t, []string{"grant-entry"}, scope.IDs())
}

// A grant no audit device records is not sent for a request, and the refusal
// comes back as the gate gave it, not as x/oauth2's flattened text.
func TestToken_UnrecordedGrantIsNotSent(t *testing.T) {
	deviceDown := errors.New("device down")
	rec := &recorder{err: deviceDown}
	srv := tokenEndpoint(t, rec)

	_, err := Token(forRequest(), srv.Client(), credential.NewAssertionGate(rec, nil), testKey(t, srv.URL), "s")
	assert.ErrorIs(t, err, credential.ErrAssertionNotRecorded)
	assert.ErrorIs(t, err, deviceDown)
	assert.Empty(t, rec.arrived, "an unrecorded grant was sent")
	assert.Len(t, rec.got, 1)
}

// With no request, a grant no device records is sent all the same: it is signed
// for Warden's own upkeep, which an audit outage must not stop.
func TestToken_WithNoRequestTheGrantIsSent(t *testing.T) {
	rec := &recorder{err: errors.New("device down")}
	srv := tokenEndpoint(t, rec)
	ctx := credential.WithAssertionTrigger(context.Background(), credential.TriggerPublish)

	_, err := Token(ctx, srv.Client(), credential.NewAssertionGate(rec, nil), testKey(t, srv.URL), "s")
	require.NoError(t, err)
	require.Len(t, rec.arrived, 1)
	assert.False(t, rec.early)
	assert.Equal(t, credential.TriggerPublish, rec.got[0].Trigger)
}

// Without a gate nothing is sent: a caller nobody wired fails, not leaks.
func TestToken_NoGateSendsNothing(t *testing.T) {
	rec := &recorder{}
	srv := tokenEndpoint(t, rec)
	for name, gate := range map[string]Gate{
		"nil":            nil,
		"nil bound gate": (*credential.BoundGate)(nil),
	} {
		_, err := Token(forRequest(), srv.Client(), gate, testKey(t, srv.URL), "s")
		assert.ErrorIs(t, err, credential.ErrAssertionNotRecorded, name)
	}
	assert.Empty(t, rec.arrived, "a grant was sent with no gate")
}

// The grant goes out over the caller's client, its transport included, so the
// TLS settings and timeout an operator configured apply; with none, over the
// default transport, and still through the gate.
func TestToken_SendsOverTheCallersClient(t *testing.T) {
	t.Run("the caller's transport", func(t *testing.T) {
		rec := &recorder{}
		srv := tokenEndpoint(t, rec)
		var through atomic.Int32
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			through.Add(1)
			return http.DefaultTransport.RoundTrip(r)
		})}

		_, err := Token(forRequest(), client, credential.NewAssertionGate(rec, nil), testKey(t, srv.URL), "s")
		require.NoError(t, err)
		assert.EqualValues(t, 1, through.Load())
		assert.Len(t, rec.arrived, 1)
		assert.False(t, rec.early)
	})

	t.Run("no client", func(t *testing.T) {
		rec := &recorder{}
		srv := tokenEndpoint(t, rec)
		_, err := Token(forRequest(), nil, credential.NewAssertionGate(rec, nil), testKey(t, srv.URL), "s")
		require.NoError(t, err)
		assert.Len(t, rec.arrived, 1)
		assert.False(t, rec.early)
		assert.Len(t, rec.got, 1)
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// testGrant is a JWT shaped as x/oauth2's grant; its signature is not checked.
func testGrant(t *testing.T) string {
	t.Helper()
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	return enc(`{"alg":"RS256","typ":"JWT","kid":"key-1"}`) + "." + enc(`{"iss":"`+testEmail+`"}`) + "." + enc("sig")
}

// The tap releases a grant found in a form it cannot wholly parse, sends the
// body it read unchanged, and refuses a grant that does not decode.
func TestGrantTap(t *testing.T) {
	var sent []string
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		b, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		sent = append(sent, string(b))
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	post := func(tap *grantTap, body string) error {
		req, err := http.NewRequest(http.MethodPost, "https://oauth2.example/token", strings.NewReader(body))
		require.NoError(t, err)
		_, err = tap.RoundTrip(req)
		return err
	}
	grant := testGrant(t)

	rec := &recorder{}
	tap := &grantTap{ctx: forRequest(), gate: credential.NewAssertionGate(rec, nil), base: base}
	body := "grant_type=" + url.QueryEscape(jwtBearerGrantType) + "&assertion=" + grant + "&bad=%zz"
	require.NoError(t, post(tap, body))
	assert.Len(t, rec.got, 1, "a grant beside a malformed pair is still released")
	assert.Equal(t, []string{body}, sent, "the body is sent unchanged")

	require.NoError(t, post(tap, "grant_type=client_credentials"))
	assert.Len(t, rec.got, 1, "no grant, nothing to release")

	err := post(tap, "grant_type="+url.QueryEscape(jwtBearerGrantType)+"&assertion=not-a-jwt")
	require.Error(t, err)
	assert.Equal(t, err, tap.refusal())
	assert.Len(t, sent, 2, "a grant that does not decode is not sent")
}

// Validate takes a service-account key and nothing else.
func TestValidate(t *testing.T) {
	require.NoError(t, Validate(testKey(t, "https://oauth2.googleapis.com/token")))
	assert.Error(t, Validate(`{"type":"external_account","audience":"x","subject_token_type":"y","credential_source":{"file":"/etc/passwd"}}`))
	assert.Error(t, Validate(`not json`))
}
