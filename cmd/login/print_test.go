package login

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/dpop"
	"github.com/stephnangue/warden/api/session"
	"github.com/stephnangue/warden/cmd/helpers"
)

func TestPrintToken(t *testing.T) {
	useSessions(t)
	setSessionEnv(t, "team-a/dev")
	out := &bytes.Buffer{}
	printTokenCmd.SetOut(out)

	err := printTokenCmd.RunE(printTokenCmd, nil)
	assert.ErrorContains(t, err, "run warden login", "no session")

	saveSession(t, "team-a", time.Hour)
	require.NoError(t, printTokenCmd.RunE(printTokenCmd, nil))
	assert.Equal(t, "wdt.t-team-a\n", out.String(), "the parent's session serves the child")

	saveSession(t, "team-a/dev", -time.Minute)
	err = printTokenCmd.RunE(printTokenCmd, nil)
	assert.ErrorIs(t, err, session.ErrExpired)
}

// A bound session's token still prints, with a note on stderr that it is
// refused without the session's key.
func TestPrintToken_BoundSession(t *testing.T) {
	useSessions(t)
	setSessionEnv(t, "")
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	s := &session.Session{Addr: sessionAddr, Mount: "auth/oidc/", Token: "wdt.bound", ExpiresAt: time.Now().Add(time.Hour)}
	t.Setenv(session.EnvKeystore, "file")
	st := sessionStore(t)
	_, err = st.StoreKey(s, key)
	require.NoError(t, err)
	require.NoError(t, st.Save(s))

	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	printTokenCmd.SetOut(out)
	printTokenCmd.SetErr(errOut)
	require.NoError(t, printTokenCmd.RunE(printTokenCmd, nil))
	assert.Equal(t, "wdt.bound\n", out.String(), "stdout carries the token alone")
	assert.Contains(t, errOut.String(), "bound to the key")

	saveSession(t, "", time.Hour)
	errOut.Reset()
	require.NoError(t, printTokenCmd.RunE(printTokenCmd, nil))
	assert.Empty(t, errOut.String(), "a bearer session gets no note")
}

func TestPrintToken_CorruptFile(t *testing.T) {
	useSessions(t)
	setSessionEnv(t, "")
	saveSession(t, "", time.Hour)
	dir := sessionStore(t).Dir
	entries, _ := os.ReadDir(dir)
	require.Len(t, entries, 1)
	require.NoError(t, os.WriteFile(filepath.Join(dir, entries[0].Name()), []byte("{not json"), 0o600))
	err := printTokenCmd.RunE(printTokenCmd, nil)
	assert.ErrorContains(t, err, "reading the session")
}

// captureStdout runs fn with os.Stdout redirected, as the table printers
// write there, and returns what it wrote.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = w
	fn()
	_ = w.Close()
	os.Stdout = orig
	raw, _ := io.ReadAll(r)
	return string(raw)
}

// warden whoami reads sys/introspect/self with the command's credential and
// role, and prints it: a table, or the same fields with -o json.
func TestWhoami(t *testing.T) {
	var role string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/sys/introspect/self", r.URL.Path)
		role = r.Header.Get(api.RoleHeaderName)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"credential":"jwt","namespace":"team-a/","principal":"agent-1","kind":"agent",
			"entity":{"name":"deployer","id":"6f1c","state":"active","governed":true},
			"role":{"name":"deploy","granted":true}}}`))
	}))
	t.Cleanup(srv.Close)
	useSessions(t)
	setSessionEnv(t, "")
	t.Setenv(api.EnvWardenAddress, srv.URL)
	t.Setenv(api.EnvWardenToken, "eyJ.agent.jwt")
	t.Setenv(api.EnvWardenRole, "deploy")
	helpers.SetTestClient(nil)
	stdout := &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	t.Cleanup(func() { helpers.SetTestClient(nil); helpers.SetOutputFormat(""); helpers.ResetWriters() })

	helpers.SetOutputFormat("table")
	table := captureStdout(t, func() { require.NoError(t, WhoamiCmd.RunE(WhoamiCmd, nil)) })
	assert.Equal(t, "deploy", role, "the role is asked about")
	for _, want := range []string{"jwt", "team-a", "agent-1", "deployer (active, governed)", "deploy (granted)"} {
		assert.Contains(t, table, want)
	}

	stdout.Reset()
	helpers.SetOutputFormat("json")
	require.NoError(t, WhoamiCmd.RunE(WhoamiCmd, nil))
	var got map[string]any
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got))
	assert.Equal(t, "team-a/", got["namespace"])
	assert.Equal(t, map[string]any{"name": "deploy", "granted": true}, got["role"])
	assert.NotContains(t, got, "expires_at", "a ticket's alone")
}

// A 403, from a namespace whose built-in policy predates sys/introspect/self,
// names the line an operator adds; a refused session keeps its own hint.
func TestWhoami_GrantMissingHint(t *testing.T) {
	body := `{"errors":["permission denied"]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	useSessions(t)
	setSessionEnv(t, "")
	t.Setenv(api.EnvWardenAddress, srv.URL)
	t.Setenv(api.EnvWardenToken, "eyJ.agent.jwt")
	helpers.SetTestClient(nil)
	stderr := &bytes.Buffer{}
	helpers.SetErrorWriter(stderr)
	helpers.SetOutputFormat("table")
	t.Cleanup(func() { helpers.SetTestClient(nil); helpers.SetOutputFormat(""); helpers.ResetWriters() })

	helpers.RenderError(WhoamiCmd.RunE(WhoamiCmd, nil))
	assert.Contains(t, stderr.String(), `path "sys/introspect/self" { capabilities = ["read"] }`)

	body = `{"errors":["the presented ticket is not valid here"]}`
	stderr.Reset()
	helpers.RenderError(WhoamiCmd.RunE(WhoamiCmd, nil))
	assert.NotContains(t, stderr.String(), "default-cbp")
	assert.Contains(t, stderr.String(), "sign in again with warden login")
}
