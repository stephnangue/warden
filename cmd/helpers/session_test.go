package helpers

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"

	"github.com/stephnangue/warden/api/dpop"
)

func useSessionDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "sessions")
	SetSessionDir(dir)
	t.Cleanup(func() { SetSessionDir("") })
	return dir
}

func testSession(addr, ns string) *Session {
	return &Session{Addr: addr, Namespace: ns, Mount: "auth/oidc/", Token: "wdt.token-" + ns,
		Role: "operator", ExpiresAt: time.Now().Add(time.Hour).Truncate(time.Second)}
}

func TestNormalizeAddr(t *testing.T) {
	for in, want := range map[string]string{
		"HTTPS://Warden.Example:443/":  "https://warden.example:443",
		"https://warden.example":       "https://warden.example:443",
		"http://127.0.0.1:8400":        "http://127.0.0.1:8400",
		"http://127.0.0.1:8400/":       "http://127.0.0.1:8400",
		"http://[::1]:8400":            "http://[::1]:8400",
		"https://warden.example/base/": "https://warden.example:443/base",
	} {
		got, err := NormalizeAddr(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	_, err := NormalizeAddr("warden.example")
	assert.Error(t, err)
}

func TestNormalizeNamespace(t *testing.T) {
	assert.Equal(t, "", NormalizeNamespace(""))
	assert.Equal(t, "", NormalizeNamespace("/"))
	assert.Equal(t, "team-a/dev", NormalizeNamespace("/team-a/dev/"))
}

func TestSession_SaveLoad(t *testing.T) {
	dir := useSessionDir(t)
	a := testSession("https://a.example:443", "")
	b := testSession("https://b.example:443", "")
	child := testSession("https://a.example:443", "team-a")
	for _, s := range []*Session{a, b, child} {
		require.NoError(t, SaveSession(s))
	}

	for _, s := range []*Session{a, b, child} {
		got, err := LoadSession(s.Addr, s.Namespace)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, s.Token, got.Token, "two clusters and namespaces side by side")
		assert.True(t, s.ExpiresAt.Equal(got.ExpiresAt))
		assert.Equal(t, "operator", got.Role)
	}

	fi, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), fi.Mode().Perm())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 3, "no temporary file is left behind")
	for _, e := range entries {
		info, err := e.Info()
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), e.Name())
	}

	// Replacing a session rewrites its one file.
	a.Role = "auditor"
	require.NoError(t, SaveSession(a))
	got, err := LoadSession(a.Addr, "")
	require.NoError(t, err)
	assert.Equal(t, "auditor", got.Role)
	entries, _ = os.ReadDir(dir)
	assert.Len(t, entries, 3)

	none, err := LoadSession("https://c.example:443", "")
	require.NoError(t, err)
	assert.Nil(t, none)

	require.NoError(t, DeleteSession(a.Addr, ""))
	got, err = LoadSession(a.Addr, "")
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.NoError(t, DeleteSession(a.Addr, ""), "deleting a missing session is not an error")
}

func TestSession_NoSessionDir(t *testing.T) {
	useSessionDir(t)
	s, err := FindSession("https://a.example:443", "team-a")
	require.NoError(t, err)
	assert.Nil(t, s)
}

func TestSession_RefusesSymlinks(t *testing.T) {
	dir := useSessionDir(t)
	s := testSession("https://a.example:443", "")
	require.NoError(t, SaveSession(s))
	path := sessionPath(dir, s.Addr, s.Namespace)

	// A symlinked file.
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	require.NoError(t, os.Rename(path, target))
	require.NoError(t, os.Symlink(target, path))
	_, err := LoadSession(s.Addr, "")
	assert.ErrorContains(t, err, "symbolic link")

	// A symlinked directory.
	real := t.TempDir()
	linked := filepath.Join(t.TempDir(), "sessions")
	require.NoError(t, os.Symlink(real, linked))
	SetSessionDir(linked)
	assert.ErrorContains(t, SaveSession(s), "symbolic link")
	_, err = LoadSession(s.Addr, "")
	assert.ErrorContains(t, err, "symbolic link")
}

// A file whose address is not the one it is filed under (hand-edited, or a
// collision) is refused, so a ticket is never sent to another server.
func TestSession_AddrMismatchRefused(t *testing.T) {
	dir := useSessionDir(t)
	s := testSession("https://evil.example:443", "")
	require.NoError(t, SaveSession(s))
	require.NoError(t, os.Rename(sessionPath(dir, s.Addr, ""), sessionPath(dir, "https://a.example:443", "")))
	_, err := LoadSession("https://a.example:443", "")
	assert.ErrorContains(t, err, "is for https://evil.example:443")
}

// A session file names its format. One written before files carried a format
// reads as format 1; one in a newer format is refused, naming an upgrade, since
// its fields may mean what this version doesn't know.
func TestSession_FormatVersion(t *testing.T) {
	dir := useSessionDir(t)
	s := testSession("https://a.example:443", "")
	require.NoError(t, SaveSession(s))
	path := sessionPath(dir, s.Addr, "")

	rewrite := func(version any) {
		t.Helper()
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		var raw map[string]any
		require.NoError(t, json.Unmarshal(data, &raw))
		if version == nil {
			delete(raw, "version")
		} else {
			raw["version"] = version
		}
		data, err = json.Marshal(raw)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, data, 0o600))
	}

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(data), `"version": 1`, "a saved session names its format")

	rewrite(nil)
	got, err := LoadSession(s.Addr, "")
	require.NoError(t, err)
	assert.Equal(t, 1, got.Version, "a file without a version is format 1")
	assert.Equal(t, s.Token, got.Token)

	rewrite(SessionVersion + 1)
	_, err = LoadSession(s.Addr, "")
	assert.ErrorIs(t, err, ErrSessionNewer)
	assert.ErrorContains(t, err, "upgrade")

	rewrite(-1)
	_, err = LoadSession(s.Addr, "")
	assert.ErrorContains(t, err, "run warden login")
}

// The nearest ancestor's session serves a namespace without one; never a
// sibling's nor a descendant's, and an exact session wins.
func TestFindSession_Ancestors(t *testing.T) {
	useSessionDir(t)
	addr := "https://a.example:443"
	for _, ns := range []string{"", "team-a", "team-b", "team-a/dev/x"} {
		require.NoError(t, SaveSession(testSession(addr, ns)))
	}
	for ns, want := range map[string]string{
		"team-a/dev":   "team-a",
		"team-a":       "team-a",
		"team-a/dev/x": "team-a/dev/x",
		"team-b/qa":    "team-b",
		"team-c":       "",
		"":             "",
	} {
		s, err := FindSession(addr, ns)
		require.NoError(t, err, ns)
		require.NotNil(t, s, ns)
		assert.Equal(t, want, s.Namespace, ns)
	}

	useSessionDir(t)
	require.NoError(t, SaveSession(testSession(addr, "team-a/dev")))
	s, err := FindSession(addr, "team-a")
	require.NoError(t, err)
	assert.Nil(t, s, "a child's session never serves its parent")
	s, err = FindSession(addr, "team-b/dev")
	require.NoError(t, err)
	assert.Nil(t, s, "nor a sibling")
}

func TestSession_Expired(t *testing.T) {
	s := &Session{ExpiresAt: time.Now()}
	assert.True(t, s.Expired(time.Now()))
	assert.False(t, s.Expired(time.Now().Add(-time.Minute)))
}

// A session directory that already exists with a looser mode is restricted
// to its owner.
func TestSession_TightensExistingDir(t *testing.T) {
	dir := useSessionDir(t)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, SaveSession(testSession("https://a.example:443", "")))
	fi, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), fi.Mode().Perm())
}

// WARDEN_SESSION_DIR gives a shell sessions of its own: two directories hold
// two sessions for one address, and neither is the user's. Unset, sessions
// are the user's, in ~/.warden/sessions. A relative path is refused.
func TestSessionDir_PerShell(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(EnvSessionDir, "")
	dir, err := SessionDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, ".warden", "sessions"), dir)

	addr := "https://a.example:443"
	shells := []string{filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")}
	for _, d := range shells {
		t.Setenv(EnvSessionDir, d)
		s := testSession(addr, "")
		s.Token = "wdt.token-" + filepath.Base(d)
		require.NoError(t, SaveSession(s))
	}
	for _, d := range shells {
		t.Setenv(EnvSessionDir, d)
		s, err := FindSession(addr, "team-a")
		require.NoError(t, err)
		require.NotNil(t, s)
		assert.Equal(t, "wdt.token-"+filepath.Base(d), s.Token)
	}
	t.Setenv(EnvSessionDir, "")
	s, err := FindSession(addr, "")
	require.NoError(t, err)
	assert.Nil(t, s, "the user's directory holds neither")

	t.Setenv(EnvSessionDir, "sessions")
	_, err = SessionDir()
	assert.ErrorContains(t, err, `WARDEN_SESSION_DIR must be an absolute path, not "sessions"`)
	assert.ErrorContains(t, CheckSessionDir(), "must be an absolute path")
}

// A directory WARDEN_SESSION_DIR names must be the user's alone: one open to
// others is refused, never chmodded, for writes and reads, and before a
// sign-in; so is a session file in it that others may write. One that
// doesn't exist yet is made 0700.
func TestSessionDir_PerShellIsPrivate(t *testing.T) {
	addr := "https://a.example:443"
	fresh := filepath.Join(t.TempDir(), "fresh")
	t.Setenv(EnvSessionDir, fresh)
	require.NoError(t, CheckSessionDir(), "not made yet")
	require.NoError(t, SaveSession(testSession(addr, "")))
	fi, err := os.Stat(fresh)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), fi.Mode().Perm())

	shared := t.TempDir()
	require.NoError(t, os.Chmod(shared, 0o755))
	t.Setenv(EnvSessionDir, shared)
	assert.ErrorContains(t, CheckSessionDir(), "not yours alone")
	assert.ErrorContains(t, SaveSession(testSession(addr, "")), "not yours alone")
	_, err = LoadSession(addr, "")
	assert.ErrorContains(t, err, "not yours alone")
	fi, err = os.Stat(shared)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), fi.Mode().Perm(), "left as it was")

	t.Setenv(EnvSessionDir, fresh)
	path := sessionPath(fresh, addr, "")
	require.NoError(t, os.Chmod(path, 0o666))
	_, err = LoadSession(addr, "")
	assert.ErrorContains(t, err, "writable by others")
}

// With WARDEN_SESSION_DIR set the OS keystore, whose items are the user's, is
// left alone: a key is kept in the session file, no item is removed, and a
// session naming the keystore is refused rather than read with the user's key.
func TestSessionDir_PerShellLeavesTheKeystore(t *testing.T) {
	keyring.MockInit()
	addr := "https://a.example:443"
	require.NoError(t, keyring.Set(keyringService, sessionKeyItem(addr, ""), "the user's key"))
	t.Setenv(EnvSessionKeystore, "")
	t.Setenv(EnvSessionDir, t.TempDir())

	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	s := testSession(addr, "")
	require.NoError(t, StoreSessionKey(s, key, io.Discard))
	assert.Equal(t, KeyStoreFile, s.KeyStore)
	assert.NotEmpty(t, s.Key)

	require.NoError(t, DeleteSessionKey(&Session{Addr: addr, KeyStore: KeyStoreOS}))
	v, err := keyring.Get(keyringService, sessionKeyItem(addr, ""))
	require.NoError(t, err)
	assert.Equal(t, "the user's key", v)

	err = (&Session{Addr: addr, KeyStore: KeyStoreOS}).loadKey()
	assert.ErrorContains(t, err, "a session directory of WARDEN_SESSION_DIR never reads")
}
