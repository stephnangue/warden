package helpers

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/dpop"
	"github.com/stephnangue/warden/api/session"
)

const clientTestAddr = "https://warden.example:8400"

// useHome gives the test a home directory of its own, so the store warden
// keeps sessions in, ~/.warden/sessions, is the test's, and returns it.
func useHome(t *testing.T) *session.Store {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv(session.EnvDir, "")
	t.Setenv(session.EnvKeystore, "")
	st, err := session.DefaultStore()
	require.NoError(t, err)
	return st
}

// newSessionClient builds Client() afresh under env, with sessions in a
// temporary directory, and returns it and what it wrote on stderr.
func newSessionClient(t *testing.T, env map[string]string) (*api.Client, string) {
	t.Helper()
	for _, k := range []string{api.EnvWardenToken, api.EnvWardenRole, api.EnvWardenNamespace, session.EnvKeystore, session.EnvDir} {
		t.Setenv(k, "")
	}
	t.Setenv(api.EnvWardenAddress, clientTestAddr)
	for k, v := range env {
		t.Setenv(k, v)
	}
	stderr := &bytes.Buffer{}
	SetErrorWriter(stderr)
	SetTestClient(nil)
	t.Cleanup(func() {
		SetTestClient(nil)
		ResetWriters()
	})
	client, err := Client()
	require.NoError(t, err)
	return client, stderr.String()
}

// saveTestSession saves a session for clientTestAddr in the store of the
// test's home (useHome).
func saveTestSession(t *testing.T, ns, role string, ttl time.Duration) *session.Session {
	t.Helper()
	addr, err := session.NormalizeAddr(clientTestAddr)
	require.NoError(t, err)
	s := &session.Session{Addr: addr, Namespace: ns, Mount: "auth/oidc/", Token: "wdt.session-" + ns, Role: role,
		ExpiresAt: time.Now().Add(ttl)}
	st, err := session.DefaultStore()
	require.NoError(t, err)
	require.NoError(t, st.Save(s))
	return s
}

func TestClient_SessionPrecedence(t *testing.T) {
	useHome(t)
	saveTestSession(t, "", "operator", time.Hour)

	t.Run("the session's ticket and role", func(t *testing.T) {
		client, _ := newSessionClient(t, nil)
		assert.Equal(t, "wdt.session-", client.Token())
		assert.Equal(t, "operator", client.Headers().Get(api.RoleHeaderName))
		require.NotNil(t, CurrentSession())
	})

	t.Run("WARDEN_ROLE beats the session's role", func(t *testing.T) {
		client, _ := newSessionClient(t, map[string]string{api.EnvWardenRole: "auditor"})
		assert.Equal(t, "wdt.session-", client.Token())
		assert.Equal(t, "auditor", client.Headers().Get(api.RoleHeaderName))
	})

	t.Run("WARDEN_TOKEN beats the session, whose role is then never sent", func(t *testing.T) {
		client, _ := newSessionClient(t, map[string]string{api.EnvWardenToken: "wds.root"})
		assert.Equal(t, "wds.root", client.Token())
		assert.Empty(t, client.Headers().Get(api.RoleHeaderName))
		assert.Nil(t, CurrentSession())
	})

	t.Run("a JWT in WARDEN_TOKEN beats the session too", func(t *testing.T) {
		client, _ := newSessionClient(t, map[string]string{api.EnvWardenToken: "eyJhbGciOiJSUzI1NiJ9.e30.sig"})
		assert.Empty(t, client.Token())
		assert.Equal(t, "Bearer eyJhbGciOiJSUzI1NiJ9.e30.sig", client.Headers().Get("Authorization"))
		assert.Empty(t, client.Headers().Get(api.RoleHeaderName))
	})
}

func TestClient_ExpiredSessionNotSent(t *testing.T) {
	useHome(t)
	saveTestSession(t, "", "operator", -time.Minute)
	client, stderr := newSessionClient(t, nil)
	assert.Empty(t, client.Token())
	assert.Empty(t, client.Headers().Get(api.RoleHeaderName))
	assert.Contains(t, stderr, "session expired; run warden login")
	assert.Nil(t, CurrentSession())
}

func TestClient_ParentSessionFallback(t *testing.T) {
	useHome(t)
	saveTestSession(t, "team-a", "operator", time.Hour)

	client, stderr := newSessionClient(t, map[string]string{api.EnvWardenNamespace: "team-a/dev"})
	assert.Equal(t, "wdt.session-team-a", client.Token())
	assert.Equal(t, "team-a/dev", client.Namespace(), "the request keeps its own namespace")
	assert.Contains(t, stderr, "using session from namespace team-a")

	saveTestSession(t, "team-a/dev", "auditor", time.Hour)
	client, stderr = newSessionClient(t, map[string]string{api.EnvWardenNamespace: "team-a/dev"})
	assert.Equal(t, "wdt.session-team-a/dev", client.Token(), "an exact session wins")
	assert.NotContains(t, stderr, "using session from")

	client, _ = newSessionClient(t, map[string]string{api.EnvWardenNamespace: "team-b"})
	assert.Empty(t, client.Token(), "never a sibling's session")
}

// A session store that cannot be used never fails a command: it is skipped,
// with a warning when there is something to warn about.
func TestClient_BrokenSessionStore(t *testing.T) {
	t.Run("no home directory", func(t *testing.T) {
		t.Setenv("HOME", "")
		client, stderr := newSessionClient(t, nil)
		assert.Empty(t, client.Token())
		assert.Empty(t, stderr, "nothing to warn about")
	})

	t.Run("a relative session directory", func(t *testing.T) {
		client, stderr := newSessionClient(t, map[string]string{session.EnvDir: "sessions"})
		assert.Empty(t, client.Token())
		assert.Contains(t, stderr, `session not used: WARDEN_SESSION_DIR must be an absolute path, not "sessions"`)
	})

	t.Run("a corrupt ancestor session", func(t *testing.T) {
		st := useHome(t)
		saveTestSession(t, "", "operator", time.Hour)
		files, err := filepath.Glob(filepath.Join(st.Dir, "*.json"))
		require.NoError(t, err)
		require.Len(t, files, 1)
		require.NoError(t, os.WriteFile(files[0], []byte("{not json"), 0o600))
		client, stderr := newSessionClient(t, map[string]string{api.EnvWardenNamespace: "team-a/dev"})
		assert.Empty(t, client.Token())
		assert.Contains(t, stderr, "session not used")
	})

	t.Run("a symlinked session directory", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(home, ".warden"), 0o700))
		require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(home, ".warden", "sessions")))
		t.Setenv("HOME", home)
		client, stderr := newSessionClient(t, nil)
		assert.Empty(t, client.Token())
		assert.Contains(t, stderr, "symbolic link")
	})

	t.Run("a session that cannot be sent as a header", func(t *testing.T) {
		useHome(t)
		saveTestSession(t, "", "oper\nator", time.Hour)
		client, stderr := newSessionClient(t, nil)
		assert.Empty(t, client.Token())
		assert.Contains(t, stderr, "control character")
	})
}

// A configured client certificate is an explicit credential: the session is
// not added beside it.
func TestClient_ClientCertBeatsSession(t *testing.T) {
	useHome(t)
	saveTestSession(t, "", "operator", time.Hour)
	client := mustBareClient(t)
	t.Setenv(api.EnvWardenToken, "")
	t.Setenv(api.EnvWardenClientCert, filepath.Join(t.TempDir(), "cert.pem"))
	assert.NoError(t, attachSession(client))
	assert.Nil(t, CurrentSession())
	assert.Empty(t, client.Token())

	t.Setenv(api.EnvWardenClientCert, "")
	assert.NoError(t, attachSession(client))
	assert.NotNil(t, CurrentSession(), "without the certificate, the session is used")
}

func mustBareClient(t *testing.T) *api.Client {
	t.Helper()
	t.Setenv(api.EnvWardenAddress, clientTestAddr)
	cfg := api.DefaultConfig()
	cfg.Address = clientTestAddr
	c, err := api.NewClient(cfg)
	require.NoError(t, err)
	attached = nil
	t.Cleanup(func() { attached = nil })
	return c
}

func TestRequireSession(t *testing.T) {
	useHome(t)
	_, _ = newSessionClient(t, map[string]string{api.EnvWardenNamespace: "team-a/dev"})
	_, _, _, err := RequireSession()
	assert.ErrorIs(t, err, session.ErrNoSession)

	saveTestSession(t, "team-a", "operator", time.Hour)
	stderr := &bytes.Buffer{}
	SetErrorWriter(stderr)
	c, st, s, err := RequireSession()
	require.NoError(t, err)
	require.NotNil(t, st)
	assert.Equal(t, "team-a", s.Namespace)
	assert.Equal(t, "wdt.session-team-a", c.Token())
	assert.Empty(t, c.Headers().Get(api.RoleHeaderName), "no role is sent")
	assert.Contains(t, stderr.String(), "using session from namespace team-a")

	saveTestSession(t, "team-a/dev", "operator", -time.Minute)
	_, _, _, err = RequireSession()
	assert.ErrorIs(t, err, session.ErrExpired)
}

// A session whose key cannot be loaded fails the command, naming why, rather
// than send a ticket that is refused without its key.
func TestClient_UnreadableSessionKeyFails(t *testing.T) {
	keyring.MockInit()
	st := useHome(t)
	s := saveTestSession(t, "", "operator", time.Hour)
	s.KeyStore = session.KeyStoreOS
	require.NoError(t, st.Save(s))
	for _, k := range []string{api.EnvWardenToken, api.EnvWardenRole, api.EnvWardenNamespace, session.EnvKeystore, session.EnvDir} {
		t.Setenv(k, "")
	}
	t.Setenv(api.EnvWardenAddress, clientTestAddr)
	SetTestClient(nil)
	t.Cleanup(func() { SetTestClient(nil) })

	_, err := Client()
	assert.ErrorContains(t, err, "could not be read from the OS keystore")
	_, _, _, err = RequireSession()
	assert.ErrorContains(t, err, "could not be read from the OS keystore")

	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	kerr, err := st.StoreKey(s, key)
	require.NoError(t, err)
	require.NoError(t, kerr)
	require.Equal(t, session.KeyStoreOS, s.KeyStore)
	client, err := Client()
	require.NoError(t, err, "with the key in the keystore, the session is used")
	assert.Equal(t, s.Token, client.Token())
}

func TestProofRefusal(t *testing.T) {
	refusal := func(challenge, date string) error {
		h := http.Header{}
		h.Set("WWW-Authenticate", challenge)
		if date != "" {
			h.Set("Date", date)
		}
		return &api.ResponseError{StatusCode: http.StatusUnauthorized, Header: h}
	}
	now := time.Now().UTC()
	t.Setenv(api.EnvWardenToken, "")

	assert.Contains(t, ProofRefusal(refusal(`DPoP error="invalid_token", algs="ES256"`, "")), "refused as a bearer token")
	assert.Contains(t, ProofRefusal(refusal(`DPoP error="invalid_dpop_proof", algs="ES256"`, now.Format(http.TimeFormat))), "warden login -force")
	assert.Contains(t, ProofRefusal(refusal(`DPoP error="invalid_dpop_proof", algs="ES256"`, now.Add(-time.Minute).Format(http.TimeFormat))), "clock")
	assert.Empty(t, ProofRefusal(refusal(`Bearer error="invalid_token"`, "")))
	assert.Empty(t, ProofRefusal(errors.New("other")))

	_, skewed := session.ProofClockSkew(refusal(`DPoP error="invalid_dpop_proof"`, now.Add(10*time.Second).Format(http.TimeFormat)))
	assert.False(t, skewed, "within the window")

	// A bound ticket in WARDEN_TOKEN rides X-Warden-Token with no proof.
	t.Setenv(api.EnvWardenToken, "wdt.bound")
	assert.Contains(t, ProofRefusal(refusal(`DPoP error="invalid_dpop_proof", algs="ES256"`, now.Format(http.TimeFormat))), "unset WARDEN_TOKEN")
}

// A session the server refuses (its mount's mfa_options were tightened, or the
// mount is gone) is answered with a hint to sign in again, on a sys path's 403
// as on an identity path's 401; the command's own hint, or a proof's, wins.
func TestSessionRefusal(t *testing.T) {
	refused := func(status int) error {
		return fmt.Errorf("failed to list from sys/providers: %w", &api.ResponseError{
			StatusCode: status, Errors: []string{"the presented ticket is not valid here"}})
	}
	for _, status := range []int{http.StatusForbidden, http.StatusUnauthorized} {
		assert.Contains(t, SessionRefusal(refused(status)), "sign in again with warden login", "status %d", status)
	}
	assert.Empty(t, SessionRefusal(&api.ResponseError{StatusCode: http.StatusForbidden, Errors: []string{"permission denied"}}))
	assert.Empty(t, SessionRefusal(errors.New("the presented ticket is not valid here")), "only the server's answer")

	_, stderr := setupCapture(t)
	t.Cleanup(func() { SetOutputFormat("") })
	SetOutputFormat("table")
	RenderError(refused(http.StatusForbidden))
	assert.Contains(t, stderr.String(), "(the server no longer accepts this session")

	stderr.Reset()
	RenderError(WithHint(refused(http.StatusForbidden), "the command's own"))
	assert.Contains(t, stderr.String(), "(the command's own)")
	assert.NotContains(t, stderr.String(), "warden login")
}

// A role that needs a key proof, refused to a saved session bound to no key
// (one from before the server bound them), is answered with warden login
// -force: warden login alone would keep the session, which is still valid.
func TestSessionRefusal_UnboundSession(t *testing.T) {
	useHome(t)
	s := saveTestSession(t, "", "warden-admin", time.Hour)
	refused := fmt.Errorf("failed to list from sys/auth: %w", &api.ResponseError{StatusCode: http.StatusForbidden, Errors: []string{
		`role "warden-admin" requires proof of key possession: present a DPoP-bound ticket, or a client certificate over direct mTLS`}})

	newSessionClient(t, nil)
	assert.Contains(t, SessionRefusal(refused), "warden login -force")
	assert.Empty(t, SessionRefusal(&api.ResponseError{StatusCode: http.StatusForbidden, Errors: []string{"permission denied"}}))

	newSessionClient(t, map[string]string{api.EnvWardenToken: "wds.agent"})
	assert.Empty(t, SessionRefusal(refused), "the credential is not the session")

	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	t.Setenv(api.EnvWardenToken, "")
	t.Setenv(session.EnvKeystore, "file")
	st, err := session.DefaultStore()
	require.NoError(t, err)
	_, err = st.StoreKey(s, key)
	require.NoError(t, err)
	require.NoError(t, st.Save(s))
	newSessionClient(t, map[string]string{session.EnvKeystore: "file"})
	require.True(t, CurrentSession().Bound())
	assert.Empty(t, SessionRefusal(refused), "signing in again would not bind it any better")
}
