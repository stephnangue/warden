package drivers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClientAssertionClaims: the claims bind the assertion to one client and one
// server, live briefly, and are never alike — a server that enforces single use (OIDC
// Core, Okta, Keycloak) refuses a repeated jti.
func TestClientAssertionClaims(t *testing.T) {
	a, err := clientAssertionClaims("client-1", "https://as.example/token")
	require.NoError(t, err)
	b, err := clientAssertionClaims("client-1", "https://as.example/token")
	require.NoError(t, err)

	assert.Equal(t, "client-1", a["iss"])
	assert.Equal(t, "client-1", a["sub"])
	assert.Equal(t, "https://as.example/token", a["aud"])
	assert.NotEmpty(t, a["jti"])
	assert.NotEqual(t, a["jti"], b["jti"], "every assertion carries its own jti")

	iat, exp := a["iat"].(int64), a["exp"].(int64)
	assert.Equal(t, int64(clientAssertionTTL/time.Second), exp-iat)
}

// TestBasicClientAuthHeader: RFC 6749 §2.3.1 form-urlencodes the id and the secret
// before Basic-encoding them, so a ':' in either cannot be mistaken for the separator.
func TestBasicClientAuthHeader(t *testing.T) {
	header := basicClientAuthHeader("id:with colon", "s3cr%t:")
	require.True(t, strings.HasPrefix(header, "Basic "))
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, "Basic "))
	require.NoError(t, err)
	assert.Equal(t, "id%3Awith+colon:s3cr%25t%3A", string(raw))
}

// TestChainedClientAuthFromMaterial: which key names are read depends on the method,
// and everything a payload lacks is reported as incomplete so a stale cached payload is
// refetched; a method chaining cannot serve is a config error and is not.
func TestChainedClientAuthFromMaterial(t *testing.T) {
	cases := []struct {
		name       string
		clientAuth string
		material   credential.SecretMaterial
		wantSecret string
		wantKid    string
		errMsg     string
		incomplete bool
	}{
		{
			name:       "client secret by convention",
			clientAuth: clientAuthSecretPost,
			material:   credential.SecretMaterial{Data: map[string]string{"client_id": "c", "client_secret": "s"}},
			wantSecret: "s",
		},
		{
			name:       "basic reads the same payload as post",
			clientAuth: clientAuthSecretBasic,
			material:   credential.SecretMaterial{Data: map[string]string{"client_id": "c", "client_secret": "s"}},
			wantSecret: "s",
		},
		{
			name:       "private key with kid",
			clientAuth: clientAuthPrivateKeyJWT,
			material:   credential.SecretMaterial{Data: map[string]string{"client_id": "c", "private_key": "PEM", "client_assertion_kid": "k1"}},
			wantSecret: "PEM",
			wantKid:    "k1",
		},
		{
			name:       "private key with the short kid name",
			clientAuth: clientAuthPrivateKeyJWT,
			material:   credential.SecretMaterial{Data: map[string]string{"client_id": "c", "private_key": "PEM", "kid": "k2"}},
			wantSecret: "PEM",
			wantKid:    "k2",
		},
		{
			name:       "the id is never the secret",
			clientAuth: clientAuthSecretPost,
			material:   credential.SecretMaterial{Data: map[string]string{"client_id": "c"}, Field: "client_id"},
			errMsg:     "holds a client id but no secret",
			incomplete: true,
		},
		{
			name:       "named field missing",
			clientAuth: clientAuthPrivateKeyJWT,
			material:   credential.SecretMaterial{Data: map[string]string{"client_id": "c", "other": "x"}, Field: "pem"},
			errMsg:     `secret_field "pem" is empty or absent`,
			incomplete: true,
		},
		{
			name:       "no private key",
			clientAuth: clientAuthPrivateKeyJWT,
			material:   credential.SecretMaterial{Data: map[string]string{"client_id": "c", "a": "1", "b": "2"}},
			errMsg:     "no private key in fetched secret material",
			incomplete: true,
		},
		{
			name:       "no client id",
			clientAuth: clientAuthSecretPost,
			material:   credential.SecretMaterial{Data: map[string]string{"client_secret": "s", "other": "x"}},
			errMsg:     "no client id in fetched secret material",
			incomplete: true,
		},
		{
			name:       "a method chaining cannot serve",
			clientAuth: clientAuthNone,
			material:   credential.SecretMaterial{Data: map[string]string{"client_id": "c", "client_secret": "s"}},
			errMsg:     "credential chaining supports client_auth",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := chainedClientAuthFromMaterial(tc.clientAuth, tc.material)
			if tc.errMsg != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.errMsg)
				assert.False(t, strings.HasPrefix(err.Error(), "token_exchange"), "shared errors leave naming the driver to the driver")
				if tc.incomplete {
					assert.ErrorIs(t, err, credential.ErrChainedSecretIncomplete)
				} else {
					assert.NotErrorIs(t, err, credential.ErrChainedSecretIncomplete)
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "c", auth.clientID)
			assert.Equal(t, tc.wantSecret, auth.secret)
			assert.Equal(t, tc.wantKid, auth.kid)
			assert.Nil(t, auth.kms)
		})
	}

	// A public client the payload carries beside the selected one is its id alone, even
	// where the payload holds a secret under its name.
	t.Run("a public second client", func(t *testing.T) {
		fields := resourceClientKeys.payload
		auth, err := chainedClientAuthFromPayload(clientAuthNone, credential.SecretMaterial{Data: map[string]string{
			"client_id": "c", "client_secret": "s", "resource_client_id": "r", "resource_client_secret": "ignored",
		}}, fields)
		require.NoError(t, err)
		assert.Equal(t, "r", auth.clientID)
		assert.Empty(t, auth.secret)
		assert.Empty(t, auth.kid)
		assert.Nil(t, auth.kms)

		_, err = chainedClientAuthFromPayload(clientAuthNone, credential.SecretMaterial{Data: map[string]string{
			"client_id": "c", "client_secret": "s",
		}}, fields)
		require.Error(t, err)
		assert.ErrorIs(t, err, credential.ErrChainedSecretIncomplete, "a refetch may bring the id")
		assert.Contains(t, err.Error(), "store it under 'resource_client_id')", "a public client has no secret to sit beside")
	})
}

// gateRecorder takes the entries of the JWTs a driver releases, as an audit device
// would, and names each by its jti, as core's recorder does, or for a JWT with none
// (a GitHub App JWT, a Google grant) by an id of its own: "generated-<n>", n the
// entry's place in the order taken. It keeps the namespace each was signed in, from
// which core's recorder takes an entry's namespace_id. With err set it takes none,
// or with refuseFrom set too, none from the refuseFrom-th entry on (counted from 1).
type gateRecorder struct {
	mu         sync.Mutex
	err        error
	refuseFrom int
	got        []*credential.SignedAssertion
	namespaces []*namespace.Namespace
}

func (r *gateRecorder) RecordAssertion(ctx context.Context, a *credential.SignedAssertion) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, a)
	ns, _ := namespace.FromContext(ctx)
	r.namespaces = append(r.namespaces, ns)
	id, _ := opaque.Reveal(a.Claims)["jti"].(string)
	if id == "" {
		id = fmt.Sprintf("generated-%d", len(r.got))
	}
	if len(r.got) < r.refuseFrom {
		return id, nil
	}
	return id, r.err
}

// offered reports whether the recorder was offered the entry of jwt, taken or not.
func (r *gateRecorder) offered(jwt string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.got, func(a *credential.SignedAssertion) bool { return opaque.Reveal(a.JWT) == jwt })
}

// recorded returns the entries taken so far.
func (r *gateRecorder) recorded() []*credential.SignedAssertion {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

// recordedIn returns the namespace each entry taken so far was signed in.
func (r *gateRecorder) recordedIn() []*namespace.Namespace {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.namespaces)
}

// refuse makes the recorder take no entry from now on, as when no device is up.
func (r *gateRecorder) refuse(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

// testGate is a gate bound to the source "test-source" that records through rec.
func testGate(rec *gateRecorder) *credential.BoundGate {
	return credential.NewAssertionGate(rec, nil).Bind("test-source", nil)
}

// buildContext is the context the registry builds a driver in on demand: what
// the build signs is signed for no request, under driver_build.
func buildContext() context.Context {
	return credential.WithAssertionTrigger(context.Background(), credential.TriggerDriverBuild)
}

// backgroundContext is the context of work done with no request, such as a
// rotation: what it signs is signed under the rotation trigger.
func backgroundContext() context.Context {
	return credential.WithAssertionTrigger(context.Background(), credential.TriggerRotation)
}

// TestEveryJWTOnTheWireWasRecorded taps the wire between each driver that signs
// and the servers it calls, and checks what leaves against what the audit devices
// were offered:
//
//   - every JWT Warden signs for a request is sent only once its entry is taken,
//     a retry's included;
//   - for a request no device records, nothing is sent and the mint fails, also
//     when the refusal comes on a retry, after the first attempt went out;
//   - with no request, the JWT is sent all the same, and the gate warns, naming
//     what signed it.
//
// The identity assertion, the OIDC auth method's client assertion and the GCS
// publisher's grant are checked in their own packages.
func TestEveryJWTOnTheWireWasRecorded(t *testing.T) {
	deviceDown := errors.New("device down")
	request := func() context.Context {
		return credential.WithAssertionOrigin(context.Background(), &mintFor{"req-1"})
	}
	quiet := testGatedLogger()

	for _, row := range wireRows {
		t.Run(row.name, func(t *testing.T) {
			// Built before the rows run in parallel: building a logger sets
			// zerolog's global level.
			logs := &bytes.Buffer{}
			warnings, _ := logger.NewGatedLogger(&logger.Config{Level: logger.WarnLevel, Outputs: []io.Writer{logs}},
				logger.GatedWriterConfig{InitialState: logger.GateOpen})
			t.Parallel() // a retry waits out a real backoff

			t.Run("recorded before it is sent", func(t *testing.T) {
				rec := &gateRecorder{}
				tap := &wireTap{rec: rec, loseFirst: row.retries}
				require.NoError(t, row.setup(t, wireEnv{testGate(rec), tap, quiet})(request()))

				sent := tap.sentJWS()
				want := 1
				if row.retries {
					want = 2 // the lost attempt, then the retry
				}
				require.Len(t, sent, want, "Warden-signed JWTs sent")
				assert.Empty(t, tap.unrecordedJWS(), "sent before its entry was offered")
			})

			t.Run("not sent for a request no device records", func(t *testing.T) {
				rec := &gateRecorder{err: deviceDown}
				tap := &wireTap{rec: rec}
				err := row.setup(t, wireEnv{testGate(rec), tap, quiet})(request())
				assert.ErrorIs(t, err, credential.ErrAssertionNotRecorded)
				assert.Empty(t, tap.sentJWS(), "an unrecorded JWT was sent")
				assert.Len(t, rec.recorded(), 1, "the refusal was retried")
			})

			if row.retries {
				t.Run("not sent when the refusal comes on the retry", func(t *testing.T) {
					rec := &gateRecorder{err: deviceDown, refuseFrom: 2}
					tap := &wireTap{rec: rec, loseFirst: true}
					err := row.setup(t, wireEnv{testGate(rec), tap, quiet})(request())
					assert.ErrorIs(t, err, credential.ErrAssertionNotRecorded)
					assert.Len(t, tap.sentJWS(), 1, "only the recorded first attempt goes out")
					assert.Empty(t, tap.unrecordedJWS())
					assert.Len(t, rec.recorded(), 2)
				})
			}

			t.Run("sent with no request, with a warning", func(t *testing.T) {
				rec := &gateRecorder{err: deviceDown}
				tap := &wireTap{rec: rec}
				gate := credential.NewAssertionGate(rec, warnings).Bind("test-source", nil)
				require.NoError(t, row.setup(t, wireEnv{gate, tap, quiet})(backgroundContext()))

				assert.Len(t, tap.sentJWS(), 1)
				assert.Empty(t, tap.unrecordedJWS(), "sent before its entry was offered")
				assert.Contains(t, logs.String(), "no audit device recorded it")
				assert.Contains(t, logs.String(), credential.TriggerRotation, "the warning names what signed it")
				assert.Contains(t, logs.String(), "test-source")
			})
		})
	}
}

// wireRow is a driver that signs JWTs. setup starts the servers it calls, builds
// it from env, and returns one mint.
type wireRow struct {
	name string
	// retries: a lost answer is retried with a JWT signed afresh.
	retries bool
	setup   func(t *testing.T, env wireEnv) func(context.Context) error
}

// wireEnv is what a row builds its driver with: the gate it releases through, the
// tap on its HTTP client, and a logger built before the rows run in parallel.
type wireEnv struct {
	gate *credential.BoundGate
	tap  *wireTap
	log  *logger.GatedLogger
}

var wireRows = []wireRow{
	{
		name:    "token exchange client assertion, local key",
		retries: true,
		setup: func(t *testing.T, env wireEnv) func(context.Context) error {
			as := newSingleUseAS(t, "", bearerAnswer)
			d := newTokenExchangeDriver(credential.NewConfig(map[string]string{
				"token_url":   as.srv.URL,
				"client_auth": clientAuthPrivateKeyJWT,
				"client_id":   "warden-gateway",
				"private_key": testRSAPrivateKeyPEM(t),
			}), env.tap.client(as.srv.Client()), env.log, env.gate)
			return func(ctx context.Context) error {
				_, _, _, _, err := d.MintCredentialWithExchange(ctx, &credential.CredSpec{},
					subjectInputs(makeUnsignedJWT(map[string]interface{}{"sub": "u"})))
				return err
			}
		},
	},
	{
		name:    "token exchange client assertion, KMS key",
		retries: true,
		setup: func(t *testing.T, env wireEnv) func(context.Context) error {
			_, kmsURL := newFakeSigningBackend(t)
			as := newSingleUseAS(t, "", bearerAnswer)
			d := newTokenExchangeDriver(credential.NewConfig(kmsSourceConfig(as.srv.URL)), env.tap.client(as.srv.Client()), env.log, env.gate)
			return func(ctx context.Context) error {
				_, _, _, _, err := d.MintCredentialWithExchangeFromSecret(ctx,
					&credential.CredSpec{Name: "s", Config: credential.NewConfig(map[string]string{})},
					subjectInputs(makeUnsignedJWT(map[string]interface{}{"sub": "u"})), capabilityMaterial(kmsURL, nil))
				return err
			}
		},
	},
	{
		name:    "OAuth2 client assertion",
		retries: true,
		setup: func(t *testing.T, env wireEnv) func(context.Context) error {
			as := newSingleUseAS(t, "", oauth2BearerAnswer)
			drv, err := (&OAuth2DriverFactory{}).CreateWithGate(context.Background(), credential.NewConfig(map[string]string{
				"token_url":   as.srv.URL,
				"client_auth": clientAuthPrivateKeyJWT,
				"client_id":   "warden-gateway",
				"private_key": testRSAPrivateKeyPEM(t),
			}), env.log, env.gate)
			require.NoError(t, err)
			d := drv.(*OAuth2Driver)
			d.httpClient = env.tap.client(as.srv.Client())
			return func(ctx context.Context) error {
				_, _, _, _, err := d.MintCredential(ctx, &credential.CredSpec{Name: "s", Config: credential.NewConfig(nil)})
				return err
			}
		},
	},
	{
		name: "Azure certificate client assertion",
		setup: func(t *testing.T, env wireEnv) func(context.Context) error {
			c := validTestClientCert(t)
			entra := newCertEntra(t)
			entra.register(c)
			// Its build probes Entra, recorded elsewhere: the row looks at the mint
			// that follows.
			drv, err := (&AzureDriverFactory{}).CreateWithGate(buildContext(), credential.NewConfig(certSourceConfig(c, entra.URL)),
				env.log, testGate(&gateRecorder{}))
			require.NoError(t, err)
			t.Cleanup(func() { _ = drv.Cleanup(context.Background()) })
			d := drv.(*AzureDriver)
			d.gate, d.httpClient = env.gate, env.tap.client(entra.Client())
			return func(ctx context.Context) error {
				_, err := d.getSourceToken(ctx, graphResource)
				return err
			}
		},
	},
	{
		name: "GitHub App JWT",
		setup: func(t *testing.T, env wireEnv) func(context.Context) error {
			key := generateTestRSAKey(t)
			d := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
				writeInstallationToken(w, "ghs_token")
			})
			d.gate, d.httpClient = env.gate, env.tap.client(d.httpClient)
			return func(ctx context.Context) error {
				_, _, _, _, err := d.MintCredential(ctx, inlineAppSpec("app-spec", "67890", key))
				return err
			}
		},
	},
	{
		name:    "Google domain-wide delegation grant",
		retries: true,
		setup: func(t *testing.T, env wireEnv) func(context.Context) error {
			f := newDelegationFakes(t, http.StatusOK, http.StatusOK, `{"access_token":"USER-TOKEN","expires_in":3600}`)
			d := f.driver()
			d.gate, d.httpClient = env.gate, env.tap.client(d.httpClient)
			return func(ctx context.Context) error {
				_, _, _, _, err := d.MintCredentialWithExchange(ctx, delegationSpec(0), delegationInputs("alice@example.com"))
				return err
			}
		},
	},
	{
		name: "Google service-account key grant",
		setup: func(t *testing.T, env wireEnv) func(context.Context) error {
			srv := tokenGrantServer(t, 3600)
			// Its build probe is checked in gcp_driver_test.go: the row looks at the
			// mint.
			d := newStaticGCPDriver(t, srv.URL, newTestGCPSAKey(t, srv.URL, "sa@test-project.iam.gserviceaccount.com"))
			d.gate, d.httpClient = env.gate, env.tap.client(d.httpClient)
			return func(ctx context.Context) error {
				_, _, err := d.getSourceToken(ctx, []string{gcpCloudPlatformScope})
				return err
			}
		},
	},
}

// wireTap stands on the wire between a driver and the servers it calls. It notes
// each JWS with an algorithm that a request carries, in its URL, a header or its
// body, and whether rec had been offered its entry before the request left. With
// loseFirst, it loses the answer to the first request carrying one after the
// server has it, as a dropped connection would.
type wireTap struct {
	rec       *gateRecorder
	loseFirst bool

	mu         sync.Mutex
	sent       []string
	unrecorded []string
	lost       bool
}

// client is c with its transport tapped.
func (w *wireTap) client(c *http.Client) *http.Client {
	tapped := *c
	tapped.Transport = &tappedTransport{tap: w, base: c.Transport}
	return &tapped
}

func (w *wireTap) sentJWS() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.sent)
}

func (w *wireTap) unrecordedJWS() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.unrecorded)
}

type tappedTransport struct {
	tap  *wireTap
	base http.RoundTripper
}

func (t *tappedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	carried := req.URL.String()
	for _, values := range req.Header {
		carried += " " + strings.Join(values, " ")
	}
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		carried += " " + string(body)
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	found := signedJWSIn(carried)

	w := t.tap
	w.mu.Lock()
	for _, jws := range found {
		w.sent = append(w.sent, jws)
		if !w.rec.offered(jws) {
			w.unrecorded = append(w.unrecorded, jws)
		}
	}
	lose := w.loseFirst && !w.lost && len(found) > 0
	w.lost = w.lost || lose
	w.mu.Unlock()

	resp, err := base.RoundTrip(req)
	if err != nil || !lose {
		return resp, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return &http.Response{
		StatusCode: http.StatusInternalServerError,
		Status:     "500 Internal Server Error",
		Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:  http.Header{},
		Body:    io.NopCloser(strings.NewReader("")),
		Request: req,
	}, nil
}

// compactJWS is a compact JWS whose header and payload are JSON objects, and
// whose signature is not empty.
var compactJWS = regexp.MustCompile(`eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+`)

// signedJWSIn returns the compact JWSs in s whose header names an algorithm.
func signedJWSIn(s string) []string {
	var found []string
	for _, jws := range compactJWS.FindAllString(s, -1) {
		raw, err := base64.RawURLEncoding.DecodeString(jws[:strings.IndexByte(jws, '.')])
		var header struct {
			Alg string `json:"alg"`
		}
		if err == nil && json.Unmarshal(raw, &header) == nil && header.Alg != "" && header.Alg != "none" {
			found = append(found, jws)
		}
	}
	return found
}
