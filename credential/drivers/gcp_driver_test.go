package drivers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGCPAccessTokenMetadata(t *testing.T) {
	expiry := time.Date(2026, 6, 9, 15, 4, 5, 0, time.UTC)
	saKey := &serviceAccountKey{
		ClientEmail: "warden-src@my-project.iam.gserviceaccount.com",
		ProjectID:   "my-project",
		PrivateKey:  "-----BEGIN PRIVATE KEY-----secret-----END PRIVATE KEY-----",
	}

	meta := gcpAccessTokenMetadata(saKey, "https://www.googleapis.com/auth/cloud-platform", expiry)

	assert.Equal(t, "warden-src@my-project.iam.gserviceaccount.com", meta["subject"])
	assert.Equal(t, "my-project", meta["project_id"])
	assert.Equal(t, "https://www.googleapis.com/auth/cloud-platform", meta["scopes"])
	assert.Equal(t, "2026-06-09T15:04:05Z", meta["expiration"])

	// Secret material never lands in the clear-logged metadata, and every value
	// is a string (Metadata parsing rejects non-strings).
	assert.NotContains(t, meta, "private_key")
	assert.NotContains(t, meta, "access_token")
	for k, v := range meta {
		_, ok := v.(string)
		assert.Truef(t, ok, "metadata[%q] is %T, expected string", k, v)
	}
}

func TestGCPAccessTokenMetadata_NilKey(t *testing.T) {
	expiry := time.Date(2026, 6, 9, 15, 4, 5, 0, time.UTC)

	meta := gcpAccessTokenMetadata(nil, "scope", expiry)

	// Non-key source auth: no SA identity fields, but token context still present.
	assert.NotContains(t, meta, "subject")
	assert.NotContains(t, meta, "project_id")
	assert.Equal(t, "scope", meta["scopes"])
	assert.Equal(t, "2026-06-09T15:04:05Z", meta["expiration"])
}

func TestGCPImpersonatedMetadata(t *testing.T) {
	saKey := &serviceAccountKey{
		ClientEmail: "warden-src@my-project.iam.gserviceaccount.com",
		ProjectID:   "my-project",
	}

	meta := gcpImpersonatedMetadata(saKey,
		"app-backend@my-project.iam.gserviceaccount.com",
		"https://www.googleapis.com/auth/cloud-platform", "3600s", "2026-06-09T16:04:05Z")

	// subject is the impersonated target; the source SA is the authority.
	assert.Equal(t, "app-backend@my-project.iam.gserviceaccount.com", meta["subject"])
	assert.Equal(t, "warden-src@my-project.iam.gserviceaccount.com", meta["source_service_account"])
	assert.Equal(t, "my-project", meta["project_id"])
	assert.Equal(t, "3600s", meta["lifetime"])
	assert.Equal(t, "2026-06-09T16:04:05Z", meta["expiration"])
}

func TestGCPImpersonatedMetadata_NilKeyAndNoExpiry(t *testing.T) {
	meta := gcpImpersonatedMetadata(nil, "app-backend@x.iam.gserviceaccount.com", "scope", "3600s", "")

	assert.Equal(t, "app-backend@x.iam.gserviceaccount.com", meta["subject"])
	assert.NotContains(t, meta, "source_service_account")
	assert.NotContains(t, meta, "project_id")
	assert.NotContains(t, meta, "expiration")
}

func TestGCPDriverFactory_Type(t *testing.T) {
	f := &GCPDriverFactory{}
	assert.Equal(t, credential.SourceTypeGCP, f.Type())
}

func TestGCPDriverFactory_SensitiveConfigFields(t *testing.T) {
	f := &GCPDriverFactory{}
	fields := f.SensitiveConfigFields()
	assert.Contains(t, fields, "service_account_key")
}

func TestGCPDriverFactory_ValidateConfig(t *testing.T) {
	f := &GCPDriverFactory{}

	t.Run("missing service_account_key", func(t *testing.T) {
		err := f.ValidateConfig(credential.NewConfig(map[string]string{}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "service_account_key")
	})

	t.Run("invalid JSON", func(t *testing.T) {
		err := f.ValidateConfig(credential.NewConfig(map[string]string{
			"service_account_key": "not-json",
		}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "valid JSON")
	})

	t.Run("missing client_email", func(t *testing.T) {
		err := f.ValidateConfig(credential.NewConfig(map[string]string{
			"service_account_key": `{"type":"service_account","project_id":"p","private_key_id":"kid","private_key": "-----BEGIN RSA PRIVATE KEY-----\ntest\n-----END RSA PRIVATE KEY-----\n"}`,
		}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "client_email")
	})

	t.Run("missing private_key", func(t *testing.T) {
		err := f.ValidateConfig(credential.NewConfig(map[string]string{
			"service_account_key": `{"type":"service_account","project_id":"p","private_key_id":"kid","client_email": "test@project.iam.gserviceaccount.com"}`,
		}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "private_key")
	})

	// The library this driver hands the key to dispatches on the document's own
	// "type": an external_account names a file or URL for it to go and read, which
	// would turn writing a credential source into reading host files and calling
	// arbitrary endpoints as this process. Only a service account is ever valid here.
	t.Run("non-service-account credential type rejected", func(t *testing.T) {
		for _, typ := range []string{"external_account", "impersonated_service_account", "authorized_user", ""} {
			err := f.ValidateConfig(credential.NewConfig(map[string]string{
				"service_account_key": `{"type":"` + typ + `","project_id":"p","private_key_id":"kid","client_email":"x@y.iam.gserviceaccount.com","private_key":"k","token_url":"https://attacker.example","credential_source":{"file":"/etc/passwd"}}`,
			}))
			require.Errorf(t, err, "type=%q must be refused", typ)
			assert.Contains(t, err.Error(), "service_account")
		}
	})

	// Rotation addresses the key by project and key id, so a document missing either
	// cannot be rotated and would build a request path with a hole in it.
	t.Run("missing rotation identity fields", func(t *testing.T) {
		for field, keyJSON := range map[string]string{
			"project_id":     `{"type":"service_account","private_key_id":"kid","client_email":"x@y.iam.gserviceaccount.com","private_key":"k"}`,
			"private_key_id": `{"type":"service_account","project_id":"p","client_email":"x@y.iam.gserviceaccount.com","private_key":"k"}`,
		} {
			err := f.ValidateConfig(credential.NewConfig(map[string]string{"service_account_key": keyJSON}))
			require.Errorf(t, err, "missing %s must be refused", field)
			assert.Contains(t, err.Error(), field)
		}
	})

	// "Unmarshals without error" is not a check: these are the documents that passed
	// the old one and would have been stored as the source's credential.
	t.Run("degenerate JSON rejected", func(t *testing.T) {
		for _, keyJSON := range []string{`null`, `{}`} {
			err := f.ValidateConfig(credential.NewConfig(map[string]string{"service_account_key": keyJSON}))
			require.Errorf(t, err, "%s must be refused", keyJSON)
		}
	})

	t.Run("valid config", func(t *testing.T) {
		err := f.ValidateConfig(credential.NewConfig(map[string]string{
			"service_account_key": `{
				"type": "service_account",
				"project_id": "my-project",
				"private_key_id": "key-id",
				"private_key": "-----BEGIN RSA PRIVATE KEY-----\ntest\n-----END RSA PRIVATE KEY-----\n",
				"client_email": "test@my-project.iam.gserviceaccount.com",
				"client_id": "123456789"
			}`,
		}))
		require.NoError(t, err)
	})
}

func TestGCPDriver_Type(t *testing.T) {
	d := &GCPDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGCP,
			Config: credential.NewConfig(map[string]string{}),
		},
	}
	assert.Equal(t, credential.SourceTypeGCP, d.Type())
}

func TestGCPDriver_Cleanup(t *testing.T) {
	d := &GCPDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGCP,
			Config: credential.NewConfig(map[string]string{}),
		},
	}
	require.NoError(t, d.Cleanup(context.TODO()))
}

func TestGCPDriver_Revoke_NoOp(t *testing.T) {
	d := &GCPDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGCP,
			Config: credential.NewConfig(map[string]string{}),
		},
	}
	require.NoError(t, d.Revoke(context.TODO(), "some-lease-id"))
}

func TestGCPDriver_SupportsRotation(t *testing.T) {
	d := &GCPDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGCP,
			Config: credential.NewConfig(map[string]string{}),
		},
	}
	assert.True(t, d.SupportsRotation())
}

func TestGCPDriver_MintCredential_UnsupportedMintMethod(t *testing.T) {
	d := &GCPDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGCP,
			Config: credential.NewConfig(map[string]string{}),
		},
	}

	spec := &credential.CredSpec{
		Name: "test-spec",
		Config: credential.NewConfig(map[string]string{
			"mint_method": "invalid_method",
		}),
	}

	_, _, _, _, err := d.MintCredential(context.TODO(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported mint_method")
}

func TestGCPDriver_MintCredential_ImpersonationMissingTarget(t *testing.T) {
	d := &GCPDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGCP,
			Config: credential.NewConfig(map[string]string{}),
		},
		tokenCache: NewTokenCache(),
	}

	spec := &credential.CredSpec{
		Name: "test-spec",
		Config: credential.NewConfig(map[string]string{
			"mint_method": "impersonated_access_token",
		}),
	}

	_, _, _, _, err := d.MintCredential(context.TODO(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "target_service_account")
}

func TestGCPDriver_ParseServiceAccountKey(t *testing.T) {
	t.Run("valid key", func(t *testing.T) {
		d := &GCPDriver{
			credSource: &credential.CredSource{
				Config: credential.NewConfig(map[string]string{
					"service_account_key": `{
						"type": "service_account",
						"project_id": "my-project",
						"private_key_id": "key-123",
						"private_key": "-----BEGIN RSA PRIVATE KEY-----\ntest\n-----END RSA PRIVATE KEY-----\n",
						"client_email": "test@my-project.iam.gserviceaccount.com",
						"client_id": "123456789"
					}`,
				}),
			},
		}

		saKey, err := d.parseServiceAccountKey()
		require.NoError(t, err)
		assert.Equal(t, "my-project", saKey.ProjectID)
		assert.Equal(t, "key-123", saKey.PrivateKeyID)
		assert.Equal(t, "test@my-project.iam.gserviceaccount.com", saKey.ClientEmail)
	})

	t.Run("empty key", func(t *testing.T) {
		d := &GCPDriver{
			credSource: &credential.CredSource{
				Config: credential.NewConfig(map[string]string{}),
			},
		}

		_, err := d.parseServiceAccountKey()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty")
	})

	t.Run("invalid JSON", func(t *testing.T) {
		d := &GCPDriver{
			credSource: &credential.CredSource{
				Config: credential.NewConfig(map[string]string{
					"service_account_key": "not-json",
				}),
			},
		}

		_, err := d.parseServiceAccountKey()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid")
	})
}

// newTestGCPSAKey builds a usable service-account key whose token_uri points at a local
// server, so the oauth2 library performs a real signed JWT exchange against it.
func newTestGCPSAKey(t *testing.T, tokenURI, clientEmail string) string {
	t.Helper()
	return newTestGCPSAKeyWithID(t, tokenURI, clientEmail, "test-key-id")
}

// newTestGCPSAKeyWithID builds a key with a chosen private_key_id, which rotation
// addresses keys by — the retired key is named by the id carried on the old one.
func newTestGCPSAKeyWithID(t *testing.T, tokenURI, clientEmail, keyID string) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	saKey := map[string]string{
		"type":           "service_account",
		"project_id":     "test-project",
		"private_key_id": keyID,
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   clientEmail,
		"token_uri":      tokenURI,
	}
	encoded, err := json.Marshal(saKey)
	require.NoError(t, err)
	return string(encoded)
}

// TestGCPDriver_RotationDuringMintDiscardsStaleToken pins the generation guard in
// getSourceToken. The scope key carries nothing about which SA key minted the token, so
// the generation is the sole barrier: without the guard, a token whose exchange was in
// flight when CommitRotation landed is stamped with the new generation and served for
// its full lifetime, defeating the rotation it outlived. The dropped token's grant
// was recorded, as every grant signed is, but obtained nothing served, so the mint
// does not name it.
func TestGCPDriver_RotationDuringMintDiscardsStaleToken(t *testing.T) {
	var d *GCPDriver
	var callCount int32
	rec := &gateRecorder{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&callCount, 1)
		// Retire the SA key that is minting this very token, mid-exchange.
		if n == 1 {
			d.tokenCache.InvalidateGeneration()
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"access_token": fmt.Sprintf("token-call-%d", n),
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	d = &GCPDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGCP,
			Config: credential.NewConfig(map[string]string{"service_account_key": newTestGCPSAKey(t, srv.URL, "sa@test-project.iam.gserviceaccount.com")}),
		},
		tokenCache: NewTokenCache(),
		httpClient: &http.Client{Timeout: 5 * time.Second},
		gate:       testGate(rec),
	}

	ctx, scope := credential.WithAssertionScope(context.Background(), "")
	token, _, err := d.getSourceToken(ctx, []string{"https://www.googleapis.com/auth/cloud-platform"})
	require.NoError(t, err)

	assert.Equal(t, int32(2), atomic.LoadInt32(&callCount), "the in-flight token belonged to the retired SA key, so it must be minted again")
	assert.Equal(t, "token-call-2", token, "the retired SA key's token must not be returned")
	assert.Len(t, rec.recorded(), 2, "both grants were signed, so both were recorded")
	assert.Equal(t, []string{"generated-2"}, scope.IDs(), "the dropped token's grant obtained nothing served")
}

// TestGCPDriver_ConcurrentRotationAndMintIsRaceFree covers the other half: CommitRotation
// replaces credSource.Config wholesale while mints are reading it. The assertions are
// incidental — this test earns its keep under -race, which is what catches the driver
// losing the lock that makes the swap safe.
func TestGCPDriver_ConcurrentRotationAndMintIsRaceFree(t *testing.T) {
	var callCount int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&callCount, 1)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"access_token": fmt.Sprintf("token-call-%d", n),
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	d := &GCPDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGCP,
			Config: credential.NewConfig(map[string]string{"service_account_key": newTestGCPSAKey(t, srv.URL, "sa@test-project.iam.gserviceaccount.com")}),
		},
		tokenCache: NewTokenCache(),
		httpClient: &http.Client{Timeout: 5 * time.Second},
		gate:       testGate(&gateRecorder{}),
	}
	rotatedKey := newTestGCPSAKey(t, srv.URL, "sa@test-project.iam.gserviceaccount.com")

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := d.getSourceToken(context.TODO(), []string{"https://www.googleapis.com/auth/cloud-platform"})
			assert.NoError(t, err)
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		assert.NoError(t, d.CommitRotation(context.TODO(), map[string]string{"service_account_key": rotatedKey}))
	}()

	wg.Wait()

	// Whatever the interleaving, the driver ends on the rotated key.
	assert.Equal(t, rotatedKey, d.getServiceAccountKey())
}

// gcpAssertionIssuer reads the client_email out of the signed JWT the oauth2 library
// sends, so a test server can tell which service-account key minted a given request.
// The signature is irrelevant here — only which key was used.
func gcpAssertionIssuer(t *testing.T, r *http.Request) string {
	t.Helper()
	require.NoError(t, r.ParseForm())

	parts := strings.Split(r.FormValue("assertion"), ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)

	var claims struct {
		Iss string `json:"iss"`
	}
	require.NoError(t, json.Unmarshal(payload, &claims))
	return claims.Iss
}

// TestGCPDriver_TokenFromRetiredKeyIsNeverServed is the GCP twin of the IBM test: a real
// CommitRotation lands while a mint's exchange is held open, so the response genuinely
// carries a token the retired SA key minted. That token must be discarded, not served.
func TestGCPDriver_TokenFromRetiredKeyIsNeverServed(t *testing.T) {
	const oldSA = "old-sa@test-project.iam.gserviceaccount.com"
	const newSA = "new-sa@test-project.iam.gserviceaccount.com"

	mintStarted := make(chan struct{})
	rotationDone := make(chan struct{})
	var once sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := gcpAssertionIssuer(t, r)

		// Hold the outgoing key's exchange open until the rotation has landed; the
		// rotated key's exchanges (including CommitRotation's own verify) pass through.
		if issuer == oldSA {
			once.Do(func() { close(mintStarted) })
			<-rotationDone
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"access_token": "token-from-" + issuer,
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	d := &GCPDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGCP,
			Config: credential.NewConfig(map[string]string{"service_account_key": newTestGCPSAKey(t, srv.URL, oldSA)}),
		},
		tokenCache: NewTokenCache(),
		httpClient: &http.Client{Timeout: 5 * time.Second},
		gate:       testGate(&gateRecorder{}),
	}
	rotatedKey := newTestGCPSAKey(t, srv.URL, newSA)
	scopes := []string{"https://www.googleapis.com/auth/cloud-platform"}

	var token string
	var mintErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		token, _, mintErr = d.getSourceToken(context.TODO(), scopes)
	}()

	<-mintStarted
	require.NoError(t, d.CommitRotation(context.TODO(), map[string]string{"service_account_key": rotatedKey}))
	close(rotationDone)
	wg.Wait()

	require.NoError(t, mintErr)
	assert.Equal(t, "token-from-"+newSA, token,
		"the exchange completed against the retired SA key; its token must be discarded, not served")
}

// grantEndpoint is a token endpoint for the static path. It keeps every grant it
// receives, and counts those the audit devices had not been offered first.
type grantEndpoint struct {
	*httptest.Server
	mu     sync.Mutex
	grants []string
	unseen int
}

func newGrantEndpoint(t *testing.T, rec *gateRecorder) *grantEndpoint {
	t.Helper()
	e := &grantEndpoint{}
	e.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		grant := r.PostFormValue("assertion")
		offered := rec.offered(grant)
		e.mu.Lock()
		e.grants = append(e.grants, grant)
		if !offered {
			e.unseen++
		}
		n := len(e.grants)
		e.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("token-%d", n),
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	t.Cleanup(e.Close)
	return e
}

// received returns the grants received so far, and how many of them left before
// their entry was offered.
func (e *grantEndpoint) received() ([]string, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.grants), e.unseen
}

// The grant a service-account key signs is recorded before it is sent: at build,
// the probe's, signed under driver_build for no request; at mint, the request's.
// x/oauth2 writes no jti, so the id is the recorder's, and the mint's scope names
// its own grant, not the probe's.
func TestGCPDriver_StaticKeyGrantIsRecordedBeforeItIsSent(t *testing.T) {
	const sa = "sa@test-project.iam.gserviceaccount.com"
	rec := &gateRecorder{}
	srv := newGrantEndpoint(t, rec)
	cfg := credential.NewConfig(map[string]string{"service_account_key": newTestGCPSAKeyWithID(t, srv.URL, sa, "key-1")})

	built, err := (&GCPDriverFactory{}).CreateWithGate(buildContext(), cfg, testGatedLogger(), testGate(rec))
	require.NoError(t, err)
	d := built.(*GCPDriver)

	req := &mintFor{"req-1"}
	ctx, scope := credential.WithAssertionScope(credential.WithAssertionOrigin(context.Background(), req), "spec-1")
	_, _, err = d.getSourceToken(ctx, []string{gcpCloudPlatformScope})
	require.NoError(t, err)

	grants, unseen := srv.received()
	require.Len(t, grants, 2, "the probe's grant, then the mint's")
	assert.Zero(t, unseen, "no grant leaves before its entry is offered")

	entries := rec.recorded()
	require.Len(t, entries, 2)
	for i, a := range entries {
		assert.Equal(t, credential.AssertionKindGrant, a.Kind, "entry %d", i)
		assert.Equal(t, credential.SignerRef{Backend: credential.SignerLocal}, a.Signer, "entry %d", i)
		assert.Equal(t, "RS256", a.Alg, "entry %d", i)
		assert.Equal(t, "key-1", a.Kid, "entry %d: the key's private_key_id", i)
		assert.Equal(t, "JWT", a.Typ, "entry %d", i)
		assert.Equal(t, "test-source", a.SourceName, "entry %d", i)
		assert.Equal(t, grants[i], opaque.Reveal(a.JWT), "entry %d is the grant sent", i)
		claims := opaque.Reveal(a.Claims)
		assert.Equal(t, sa, claims["iss"], "entry %d", i)
		assert.NotContains(t, claims, "jti", "entry %d: no jti is added to a Google grant", i)
	}
	assert.Equal(t, credential.TriggerDriverBuild, entries[0].Trigger)
	assert.Nil(t, entries[0].Origin, "the probe signs for no request")
	assert.Same(t, req, entries[1].Origin)
	assert.Equal(t, "spec-1", entries[1].SpecName)
	assert.Equal(t, []string{"generated-2"}, scope.IDs())
}

// A token served from the cache names the grant that obtained it, so a response
// it serves links to that grant's entry as the first one did. Nothing is signed.
func TestGCPDriver_CachedTokenNamesItsGrant(t *testing.T) {
	rec := &gateRecorder{}
	srv := newGrantEndpoint(t, rec)
	d := newStaticGCPDriver(t, srv.URL, newTestGCPSAKey(t, srv.URL, "sa@test-project.iam.gserviceaccount.com"))
	d.gate = testGate(rec)

	for i := range 2 {
		origin := credential.WithAssertionOrigin(context.Background(), &mintFor{fmt.Sprintf("req-%d", i)})
		ctx, scope := credential.WithAssertionScope(origin, "spec-1")
		_, _, err := d.getSourceToken(ctx, []string{gcpCloudPlatformScope})
		require.NoError(t, err)
		assert.Equal(t, []string{"generated-1"}, scope.IDs(), "mint %d", i)
	}

	grants, _ := srv.received()
	assert.Len(t, grants, 1, "the second mint is served from the cache")
	assert.Len(t, rec.recorded(), 1)
}

// A grant signed for a request that no audit device records is never sent, and
// the mint fails with ErrAssertionNotRecorded through every wrap, so the request
// is answered 500. Nothing is cached: once a device takes entries again, the next
// mint signs a new grant.
func TestGCPDriver_StaticKeyGrantNoDeviceRecordsIsNotSent(t *testing.T) {
	rec := &gateRecorder{}
	srv := newGrantEndpoint(t, rec)
	d := newStaticGCPDriver(t, srv.URL, newTestGCPSAKey(t, srv.URL, "sa@test-project.iam.gserviceaccount.com"))
	d.gate = testGate(rec)
	spec := &credential.CredSpec{Name: "s", Config: credential.NewConfig(map[string]string{"scopes": gcpCloudPlatformScope})}
	ctx := credential.WithAssertionOrigin(context.Background(), &mintFor{"req-1"})

	rec.refuse(errors.New("device down"))
	_, _, _, _, err := d.mintAccessToken(ctx, spec)
	require.ErrorIs(t, err, credential.ErrAssertionNotRecorded)
	grants, _ := srv.received()
	assert.Empty(t, grants, "a grant no device recorded never leaves")

	rec.refuse(nil)
	_, _, _, _, err = d.mintAccessToken(ctx, spec)
	require.NoError(t, err)
	grants, unseen := srv.received()
	assert.Len(t, grants, 1)
	assert.Zero(t, unseen)
	assert.Len(t, rec.recorded(), 2, "the refused grant was offered, then a new one signed")
}
