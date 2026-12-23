package configutil

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	wrapping "github.com/openbao/go-kms-wrapping/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/internal/badge"
)

func TestConfigureWrapper_PKCS11Unsupported(t *testing.T) {
	wrapper, err := ConfigureWrapper(t.Context(), &config.KMS{Type: "pkcs11"}, nil, nil, nil, nil)
	require.Error(t, err)
	assert.Nil(t, wrapper)
	assert.Contains(t, err.Error(), `seal type "pkcs11" is not supported`)
	assert.Contains(t, err.Error(), `seal "transit"`)
}

// loadSeal loads a server config carrying the given seal stanza through the
// real HCL decode path and returns the seal.
func loadSeal(t *testing.T, seal string) *config.KMS {
	t.Helper()
	p := filepath.Join(t.TempDir(), "warden.hcl")
	require.NoError(t, os.WriteFile(p, []byte(`
storage "inmem" {}
listener "tcp" {
  address     = "127.0.0.1:8400"
  tls_disable = true
}
`+seal), 0o600))
	cfg, err := config.LoadConfig(p)
	require.NoError(t, err)
	require.Len(t, cfg.Seals, 1)
	return &cfg.Seals[0]
}

// clearTransitEnv unsets the env vars the transit wrapper reads ahead of its
// config map, so the test sees only what the HCL stanza supplies.
func clearTransitEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"ADDR", "TOKEN", "KEY_NAME", "MOUNT_PATH", "DISABLE_RENEWAL", "NAMESPACE"} {
		t.Setenv("TRANSIT_WRAPPER_"+k, "")
		t.Setenv("VAULT_TRANSIT_SEAL_"+k, "")
	}
	t.Setenv("VAULT_NAMESPACE", "")
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("VAULT_TOKEN", "")
}

// TestGetTransitKMS_KeyNameFromHCL pins that a transit seal configured
// purely in HCL reaches the wrapper with its key_name. SetConfig probes the
// key with one encrypt call, which the stub answers and records.
func TestGetTransitKMS_KeyNameFromHCL(t *testing.T) {
	clearTransitEnv(t)

	var gotPath, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotToken = r.URL.Path, r.Header.Get("X-Vault-Token")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"ciphertext":"vault:v1:Y2lwaGVy"}}`))
	}))
	t.Cleanup(srv.Close)

	kms := loadSeal(t, fmt.Sprintf(`
seal "transit" {
  address         = %q
  token           = "s.test"
  key_name        = "warden-unseal"
  mount_path      = "transit/"
  disable_renewal = "true"
}
`, srv.URL))
	wrapper, info, err := GetTransitKMSFunc(kms)
	require.NoError(t, err)
	require.NotNil(t, wrapper)
	assert.Equal(t, "/v1/transit/encrypt/warden-unseal", gotPath)
	assert.Equal(t, "s.test", gotToken)
	assert.Equal(t, "warden-unseal", info["Transit Key Name"])
	assert.Equal(t, "transit/", info["Transit Mount Path"])
}

// A transit token read from a file that ends in a newline reaches the wrapper
// trimmed, where the wrapper alone would refuse it ("non-printable
// characters"); a reference that doesn't resolve stops before any request.
func TestGetTransitKMS_TokenReference(t *testing.T) {
	clearTransitEnv(t)

	var gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-Vault-Token")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"ciphertext":"vault:v1:Y2lwaGVy"}}`))
	}))
	t.Cleanup(srv.Close)
	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("s.test\n"), 0o600))

	seal := func(token string) string {
		return fmt.Sprintf(`
seal "transit" {
  address         = %q
  token           = %q
  key_name        = "warden-unseal"
  mount_path      = "transit/"
  disable_renewal = "true"
}
`, srv.URL, token)
	}
	_, _, err := GetTransitKMSFunc(loadSeal(t, seal("file://"+tokenFile)))
	require.NoError(t, err)
	assert.Equal(t, "s.test", gotToken)

	gotToken = ""
	_, _, err = GetTransitKMSFunc(loadSeal(t, seal("env://WARDEN_TEST_TRANSIT_UNSET")))
	require.Error(t, err)
	assert.Equal(t, `seal "transit": token: env WARDEN_TEST_TRANSIT_UNSET: not set`, err.Error())
	assert.Empty(t, gotToken, "no request made")
}

func TestGetTransitKMS_MissingKeyName(t *testing.T) {
	clearTransitEnv(t)

	kms := loadSeal(t, `
seal "transit" {
  address         = "http://127.0.0.1:1"
  token           = "s.test"
  mount_path      = "transit/"
  disable_renewal = "true"
}
`)
	_, _, err := GetTransitKMSFunc(kms)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key_name is required")
}

func TestConfigureWrapper_UnknownType(t *testing.T) {
	_, err := ConfigureWrapper(t.Context(), &config.KMS{Type: "bogus"}, nil, nil, nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown KMS type "bogus"`)
}

// fakeTransit is a KMS that seals by writing the plaintext backwards, and keeps
// what each request came with.
type fakeTransit struct {
	*httptest.Server
	version  int
	answer   string // when set, what every request is answered with
	requests []string
}

func newFakeTransit(t *testing.T) *fakeTransit {
	t.Helper()
	f := &fakeTransit{version: 1}
	reversed := func(s string) string {
		b := []byte(s)
		slices.Reverse(b)
		return string(b)
	}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests = append(f.requests, fmt.Sprintf("%s ns=%s token=%s", r.URL.Path, r.Header.Get("X-Vault-Namespace"), r.Header.Get("X-Vault-Token")))
		var in struct{ Plaintext, Ciphertext string }
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&in))
		switch {
		case f.answer != "":
			fmt.Fprint(w, f.answer)
		case strings.Contains(r.URL.Path, "/encrypt/"):
			fmt.Fprintf(w, `{"data":{"ciphertext":"vault:v%d:%s"}}`, f.version, reversed(in.Plaintext))
		default:
			_, sealed, _ := strings.Cut(strings.TrimPrefix(in.Ciphertext, "vault:"), ":")
			fmt.Fprintf(w, `{"data":{"plaintext":%q}}`, reversed(sealed))
		}
	}))
	t.Cleanup(f.Close)
	return f
}

// fakeSession signs in as the token it holds.
type fakeSession struct {
	address, namespace string
	token              atomic.Value
	err                error
}

func (s *fakeSession) Address() string   { return s.address }
func (s *fakeSession) Namespace() string { return s.namespace }
func (s *fakeSession) Transport() (http.RoundTripper, error) {
	return s, s.err
}
func (s *fakeSession) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Vault-Token", s.token.Load().(string))
	return http.DefaultTransport.RoundTrip(r)
}

const badgeSeal = `
seal "transit" {
  badge         = "warden-seal"
  key_name      = "warden-unseal"
  mount_path    = "team/transit/"
  key_id_prefix = "a/"
}
`

// A seal with a badge goes where its custodian says, as whom it says, and
// follows the token as it changes. No environment variable has a say, though
// the library's wrapper and its client read all of these.
func TestTransitBadge_IgnoresTheEnvironment(t *testing.T) {
	other := newFakeTransit(t)
	for name, value := range map[string]string{
		"ADDR": other.URL, "AGENT_ADDR": other.URL, "PROXY_ADDR": other.URL, "TOKEN": "s.env", "NAMESPACE": "env",
		"CACERT": "/no/such/file", "SKIP_VERIFY": "true", "MAX_RETRIES": "not a number",
	} {
		t.Setenv("VAULT_"+name, value)
		t.Setenv("BAO_"+name, value)
	}
	for name, value := range map[string]string{
		"ADDR": other.URL, "TOKEN": "s.env", "KEY_NAME": "env", "MOUNT_PATH": "env", "DISABLE_RENEWAL": "false",
	} {
		t.Setenv("TRANSIT_WRAPPER_"+name, value)
		t.Setenv("VAULT_TRANSIT_SEAL_"+name, value)
	}

	kms := newFakeTransit(t)
	s := &fakeSession{address: kms.URL}
	s.token.Store("s.1")
	info, keys := map[string]string{}, []string(nil)
	w, err := ConfigureWrapper(t.Context(), loadSeal(t, badgeSeal), s, &keys, &info, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"Transit Address": kms.URL, "Transit Mount Path": "team/transit/", "Transit Key Name": "warden-unseal",
	}, info)
	assert.Len(t, keys, 3)

	sealed, err := w.Encrypt(t.Context(), []byte("the root key"))
	require.NoError(t, err)
	s.token.Store("s.2")
	plain, err := w.Decrypt(t.Context(), sealed)
	require.NoError(t, err)
	assert.Equal(t, "the root key", string(plain))
	assert.Equal(t, []string{
		"/v1/team/transit/encrypt/warden-unseal ns= token=s.1", // the probe
		"/v1/team/transit/encrypt/warden-unseal ns= token=s.1",
		"/v1/team/transit/decrypt/warden-unseal ns= token=s.2",
	}, kms.requests)
	assert.Empty(t, other.requests)

	s.namespace = "team/warden"
	_, err = ConfigureWrapper(t.Context(), loadSeal(t, badgeSeal), s, &keys, &info, nil)
	require.NoError(t, err)
	assert.Equal(t, "team/warden", info["Transit Namespace"])
	assert.Contains(t, kms.requests[3], "ns=team/warden ")
}

// What a seal with a badge and one with a token seal is the same: a badge is
// added to a running server's seal, or taken away, with nothing to seal again.
func TestTransitBadge_SealsAsTheLibraryDoes(t *testing.T) {
	clearTransitEnv(t)
	ctx := t.Context()
	kms := newFakeTransit(t)
	s := &fakeSession{address: kms.URL}
	s.token.Store("s.1")
	badged, err := ConfigureWrapper(ctx, loadSeal(t, badgeSeal), s, nil, nil, nil)
	require.NoError(t, err)
	library, err := ConfigureWrapper(ctx, loadSeal(t, strings.Replace(badgeSeal, `badge         = "warden-seal"`,
		fmt.Sprintf("address = %q\n  token = \"s.1\"\n  disable_renewal = \"true\"", kms.URL), 1)), nil, nil, nil, nil)
	require.NoError(t, err)
	assert.NotEqual(t, fmt.Sprintf("%T", library), fmt.Sprintf("%T", badged))

	typ := func(w wrapping.Wrapper) wrapping.WrapperType {
		typ, err := w.Type(ctx)
		require.NoError(t, err)
		return typ
	}
	assert.Equal(t, typ(library), typ(badged))
	keyID := func(w wrapping.Wrapper) string {
		id, err := w.KeyId(ctx)
		require.NoError(t, err)
		return id
	}
	assert.Equal(t, "a/v1", keyID(badged), "known at once, from the probe")

	kms.version = 2 // the key is rotated
	for _, plain := range []string{"the root key", ""} {
		fromLibrary, err := library.Encrypt(ctx, []byte(plain))
		require.NoError(t, err)
		fromBadged, err := badged.Encrypt(ctx, []byte(plain))
		require.NoError(t, err)
		assert.Equal(t, fromLibrary, fromBadged)
		opened, err := badged.Decrypt(ctx, fromLibrary)
		require.NoError(t, err)
		assert.Equal(t, plain, string(opened))
		opened, err = library.Decrypt(ctx, fromBadged)
		require.NoError(t, err)
		assert.Equal(t, plain, string(opened))
	}
	assert.Equal(t, "a/v2", keyID(badged))
	assert.Equal(t, keyID(library), keyID(badged))

	f, ok := badged.(wrapping.InitFinalizer)
	require.True(t, ok, "as the library's wrapper is")
	require.NoError(t, f.Init(ctx))
	require.NoError(t, f.Finalize(ctx))
}

func TestTransitBadge_Failures(t *testing.T) {
	kms := newFakeTransit(t)
	s := &fakeSession{address: kms.URL}
	s.token.Store("s.1")
	const prefix = `seal "transit" with badge "warden-seal": `
	configure := func(seal string, session badge.TokenSession) error {
		w, err := ConfigureWrapper(t.Context(), loadSeal(t, seal), session, nil, nil, nil)
		assert.Nil(t, w)
		return err
	}
	assert.EqualError(t, configure(strings.Replace(badgeSeal, "key_name ", "#", 1), s), prefix+"key_name is required")
	assert.EqualError(t, configure(strings.Replace(badgeSeal, "mount_path ", "#", 1), s), prefix+"mount_path is required")
	assert.EqualError(t, configure(badgeSeal, nil), `seal "transit": can't sign in with badge "warden-seal"`)
	assert.EqualError(t, configure(strings.Replace(badgeSeal, `"transit"`, `"awskms"`, 1), s), `seal "awskms": can't sign in with badge "warden-seal"`)
	assert.EqualError(t, configure(badgeSeal, &fakeSession{address: kms.URL, err: errors.New("tls_ca_cert /ca.pem: no such file")}),
		prefix+"tls_ca_cert /ca.pem: no such file")
	assert.Empty(t, kms.requests)

	for answer, want := range map[string]string{
		`{"data":{}}`:                      "transit encrypt: the answer holds no ciphertext",
		`{"data":{"ciphertext":7}}`:        "transit encrypt: the answer holds no ciphertext",
		`{"data":{"ciphertext":"sealed"}}`: "transit encrypt: the answer holds no ciphertext as transit writes it",
		`{"warnings":["x"]}`:               "transit encrypt: the answer holds no ciphertext",
	} {
		kms.answer = answer
		assert.EqualError(t, configure(badgeSeal, s), prefix+want, answer)
	}

	kms.answer = ""
	w, err := ConfigureWrapper(t.Context(), loadSeal(t, badgeSeal), s, nil, nil, nil)
	require.NoError(t, err)
	kms.answer = `{"data":{"plaintext":"not base64!"}}`
	_, err = w.Decrypt(t.Context(), &wrapping.BlobInfo{Ciphertext: []byte("vault:v1:x")})
	assert.EqualError(t, err, "transit decrypt: the plaintext is not base64")
}
