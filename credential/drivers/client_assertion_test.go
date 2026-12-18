package drivers

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/internal/namespace"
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
// which core's recorder takes an entry's namespace_id. With err set it takes none.
type gateRecorder struct {
	mu         sync.Mutex
	err        error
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
	return id, r.err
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
