package session

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/dpop"
)

const testAddr = "https://warden.example:8400"

// memKeystore is a Keystore in memory; setErr makes every Set fail.
type memKeystore struct {
	items  map[string]string
	setErr error
}

func (m *memKeystore) Get(item string) (string, error) {
	v, ok := m.items[item]
	if !ok {
		return "", ErrKeyNotFound
	}
	return v, nil
}

func (m *memKeystore) Set(item, value string) error {
	if m.setErr != nil {
		return m.setErr
	}
	if m.items == nil {
		m.items = map[string]string{}
	}
	m.items[item] = value
	return nil
}

func (m *memKeystore) Delete(item string) error {
	if _, ok := m.items[item]; !ok {
		return ErrKeyNotFound
	}
	delete(m.items, item)
	return nil
}

// A key goes to the keystore when the store has one; to the session file when
// the store keeps keys in files, or when the keystore can't be written, which
// StoreKey returns without failing. A key kept in the keystore loads back.
func TestStore_StoreKey(t *testing.T) {
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	s := testSession(testAddr, "team-a")

	ks := &memKeystore{}
	st := &Store{Dir: t.TempDir(), Keystore: ks}
	kerr, err := st.StoreKey(s, key)
	require.NoError(t, err)
	require.NoError(t, kerr)
	assert.Equal(t, KeyStoreOS, s.KeyStore)
	assert.Empty(t, s.Key, "nothing of the key in the file")
	assert.Contains(t, ks.items, KeyItem(testAddr, "team-a"))

	loaded := &Session{Addr: testAddr, Namespace: "team-a", KeyStore: KeyStoreOS}
	require.NoError(t, st.loadKey(loaded))
	assert.Equal(t, key.Thumbprint(), loaded.key.Thumbprint())
	require.NoError(t, st.DeleteKey(loaded))
	assert.Empty(t, ks.items)

	inFiles := &Store{Dir: t.TempDir(), Keystore: &memKeystore{}, KeysInFiles: true}
	kerr, err = inFiles.StoreKey(s, key)
	require.NoError(t, err)
	require.NoError(t, kerr)
	assert.Equal(t, KeyStoreFile, s.KeyStore)
	assert.NotEmpty(t, s.Key)

	locked := &Store{Dir: t.TempDir(), Keystore: &memKeystore{setErr: errors.New("locked")}}
	kerr, err = locked.StoreKey(s, key)
	require.NoError(t, err)
	assert.ErrorContains(t, kerr, "locked")
	assert.Equal(t, KeyStoreFile, s.KeyStore, "the key falls back to the file")
	assert.NotEmpty(t, s.Key)
}

// Attach refuses, with an error a caller can tell apart, a session it can't
// present; and presents one it can: its ticket, with a proof on every request.
func TestStore_Attach(t *testing.T) {
	st := &Store{Dir: t.TempDir(), Keystore: &memKeystore{}}
	client, err := api.NewClient(&api.Config{Address: testAddr})
	require.NoError(t, err)

	assert.ErrorIs(t, st.Attach(client, nil), ErrNoSession)

	elsewhere := testSession("https://other.example:443", "")
	assert.ErrorIs(t, st.Attach(client, elsewhere), ErrInvalid, "a ticket is never sent to another server")
	assert.Empty(t, client.Token())

	bad := testSession(testAddr, "")
	bad.Token = "wdt.ticket\nX-Injected: 1"
	err = st.Attach(client, bad)
	assert.ErrorIs(t, err, ErrInvalid)
	assert.NotContains(t, err.Error(), "wdt.ticket", "the ticket is never echoed")

	expired := testSession(testAddr, "")
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	assert.ErrorIs(t, st.Attach(client, expired), ErrExpired)

	lost := testSession(testAddr, "")
	lost.KeyStore = KeyStoreOS
	assert.ErrorIs(t, st.Attach(client, lost), ErrKeyUnavailable)
	assert.Empty(t, client.Token(), "nothing is attached on a refusal")

	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	good := testSession(testAddr, "")
	_, err = st.StoreKey(good, key)
	require.NoError(t, err)
	require.NoError(t, st.Attach(client, good))
	assert.Equal(t, good.Token, client.Token())
}

// The signer proves the key over each attempt as it is sent: its method, its
// path relative to the address's own (as the server behind a prefix-stripping
// load balancer sees it), the ticket, the selectors, the query and the body;
// a retry is signed afresh. A request carrying another credential is not
// signed.
func TestProofSigner_SignsEachAttemptAsSent(t *testing.T) {
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	const ticket = "wdt.bound"
	var (
		mu     sync.Mutex
		proofs []string
		errs   []error
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		values := r.Header.Values(dpop.HeaderName)
		if r.Header.Get(api.TokenHeaderName) != ticket {
			errs = append(errs, nil)
			assert.Empty(t, values, "a request without the ticket carries no proof")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, err := dpop.Verify(values, &dpop.Want{
			JKT: key.Thumbprint(), Method: r.Method, Now: time.Now(), Body: true,
			Path: strings.TrimPrefix(r.URL.EscapedPath(), "/warden"),
			ATH:  dpop.Hash([]byte(ticket)),
			Context: &dpop.Context{
				Role:      r.Header.Get(api.RoleHeaderName),
				Namespace: r.Header.Get(api.NamespaceHeaderName),
				Query:     dpop.Hash([]byte(r.URL.RawQuery)),
				Body:      dpop.Hash(body),
			},
		})
		proofs, errs = append(proofs, values...), append(errs, err)
		if len(proofs) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL + "/warden"
	cfg.MaxRetries = 1
	cfg.MinRetryWait, cfg.MaxRetryWait = time.Millisecond, time.Millisecond
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	client.SetToken(ticket)
	client.SetRole("operator")
	client.SetNamespace("team-a")
	client.SetRequestSigner(ProofSigner(cfg.Address, key, ticket))

	req := client.NewRequest(http.MethodPut, "/v1/sys/policies/acl/team-read")
	req.Params.Set("cas", "1")
	require.NoError(t, req.SetJSONBody(map[string]any{"policy": `path "x" {}`}))
	_, err = client.RawRequestWithContext(context.Background(), req)
	require.NoError(t, err)

	mu.Lock()
	require.Len(t, proofs, 2, "the first attempt and its retry")
	assert.NoError(t, errs[0])
	assert.NoError(t, errs[1])
	assert.NotEqual(t, proofs[0], proofs[1], "the retry is signed afresh")
	mu.Unlock()

	client.SetToken("wdt.another")
	_, err = client.RawRequestWithContext(context.Background(), client.NewRequest(http.MethodGet, "/v1/sys/mounts"))
	require.NoError(t, err)
}

// A seekable body reaches the server whole on every attempt, and each proof
// covers it: the signer reads it before the attempt's rewind, not after, which
// would leave the attempt an empty body.
func TestProofSigner_SeekableBodySentWhole(t *testing.T) {
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	const ticket = "wdt.bound"
	const payload = `{"policy":"path \"x\" {}"}`
	var (
		mu     sync.Mutex
		bodies []string
		errs   []error
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, err := dpop.Verify(r.Header.Values(dpop.HeaderName), &dpop.Want{
			JKT: key.Thumbprint(), Method: r.Method, Now: time.Now(), Body: true,
			Path: r.URL.EscapedPath(),
			ATH:  dpop.Hash([]byte(ticket)),
			Context: &dpop.Context{
				Role:        r.Header.Get(api.RoleHeaderName),
				Namespace:   r.Header.Get(api.NamespaceHeaderName),
				ContentType: r.Header.Get("Content-Type"),
				Query:       dpop.Hash([]byte(r.URL.RawQuery)),
				Body:        dpop.Hash(body),
			},
		})
		mu.Lock()
		defer mu.Unlock()
		bodies, errs = append(bodies, string(body)), append(errs, err)
		if len(bodies) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	cfg.MaxRetries = 1
	cfg.MinRetryWait, cfg.MaxRetryWait = time.Millisecond, time.Millisecond
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	client.SetSession(ticket, ProofSigner(cfg.Address, key, ticket))

	req := client.NewRequest(http.MethodPut, "/v1/sys/policies/cbp/team-read")
	req.Body = strings.NewReader(payload)
	_, err = client.RawRequestWithContext(context.Background(), req)
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, bodies, 2, "the first attempt and its retry")
	for i := range bodies {
		assert.Equal(t, payload, bodies[i], "attempt %d carries the whole body", i+1)
		assert.NoError(t, errs[i], "attempt %d's proof covers its body", i+1)
	}
}

// A body the signer can't read is an error, so the client sends nothing,
// rather than a request with no proof.
func TestProofSigner_UnreadableBodyIsAnError(t *testing.T) {
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	const ticket = "wdt.bound"
	req, err := http.NewRequest(http.MethodPut, testAddr+"/v1/sys/policies/cbp/p", io.NopCloser(strings.NewReader("x")))
	require.NoError(t, err)
	req.GetBody = nil
	req.Header.Set(api.TokenHeaderName, ticket)

	require.Error(t, ProofSigner(testAddr, key, ticket)(req))
	assert.Empty(t, req.Header.Values(dpop.HeaderName))
}
