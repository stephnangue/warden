package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/api/dpop"
)

// newStore returns a store in a directory of its own, as under a user's home:
// not a shell's, and with no keystore.
func newStore(t *testing.T) *Store {
	t.Helper()
	return &Store{Dir: filepath.Join(t.TempDir(), "sessions")}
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
	st := newStore(t)
	dir := st.Dir
	a := testSession("https://a.example:443", "")
	b := testSession("https://b.example:443", "")
	child := testSession("https://a.example:443", "team-a")
	for _, s := range []*Session{a, b, child} {
		require.NoError(t, st.Save(s))
	}

	for _, s := range []*Session{a, b, child} {
		got, err := st.Load(s.Addr, s.Namespace)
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
	require.NoError(t, st.Save(a))
	got, err := st.Load(a.Addr, "")
	require.NoError(t, err)
	assert.Equal(t, "auditor", got.Role)
	entries, _ = os.ReadDir(dir)
	assert.Len(t, entries, 3)

	none, err := st.Load("https://c.example:443", "")
	require.NoError(t, err)
	assert.Nil(t, none)

	require.NoError(t, st.Delete(a.Addr, ""))
	got, err = st.Load(a.Addr, "")
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.NoError(t, st.Delete(a.Addr, ""), "deleting a missing session is not an error")
}

func TestSession_NoSessionDir(t *testing.T) {
	s, err := newStore(t).Find("https://a.example:443", "team-a")
	require.NoError(t, err)
	assert.Nil(t, s)
}

func TestSession_RefusesSymlinks(t *testing.T) {
	st := newStore(t)
	s := testSession("https://a.example:443", "")
	require.NoError(t, st.Save(s))
	path := st.path(s.Addr, s.Namespace)

	// A symlinked file.
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	require.NoError(t, os.Rename(path, target))
	require.NoError(t, os.Symlink(target, path))
	_, err := st.Load(s.Addr, "")
	assert.ErrorContains(t, err, "symbolic link")

	// A symlinked directory.
	real := t.TempDir()
	linked := &Store{Dir: filepath.Join(t.TempDir(), "sessions")}
	require.NoError(t, os.Symlink(real, linked.Dir))
	assert.ErrorContains(t, linked.Save(s), "symbolic link")
	_, err = linked.Load(s.Addr, "")
	assert.ErrorContains(t, err, "symbolic link")
}

// A file whose address is not the one it is filed under (hand-edited, or a
// collision) is refused, so a ticket is never sent to another server.
func TestSession_AddrMismatchRefused(t *testing.T) {
	st := newStore(t)
	s := testSession("https://evil.example:443", "")
	require.NoError(t, st.Save(s))
	require.NoError(t, os.Rename(st.path(s.Addr, ""), st.path("https://a.example:443", "")))
	_, err := st.Load("https://a.example:443", "")
	assert.ErrorContains(t, err, "is for https://evil.example:443")
}

// A session file names its format. One written before files carried a format
// reads as format 1; one in a newer format is refused, naming an upgrade, since
// its fields may mean what this version doesn't know.
func TestSession_FormatVersion(t *testing.T) {
	st := newStore(t)
	s := testSession("https://a.example:443", "")
	require.NoError(t, st.Save(s))
	path := st.path(s.Addr, "")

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
	got, err := st.Load(s.Addr, "")
	require.NoError(t, err)
	assert.Equal(t, 1, got.Version, "a file without a version is format 1")
	assert.Equal(t, s.Token, got.Token)

	rewrite(Version + 1)
	_, err = st.Load(s.Addr, "")
	assert.ErrorIs(t, err, ErrNewer)
	assert.ErrorContains(t, err, "upgrade")

	rewrite(-1)
	_, err = st.Load(s.Addr, "")
	assert.ErrorContains(t, err, "run warden login")
}

// The nearest ancestor's session serves a namespace without one; never a
// sibling's nor a descendant's, and an exact session wins. Find normalizes the
// address and namespace it is given.
func TestFindSession_Ancestors(t *testing.T) {
	st := newStore(t)
	addr := "https://a.example:443"
	for _, ns := range []string{"", "team-a", "team-b", "team-a/dev/x"} {
		require.NoError(t, st.Save(testSession(addr, ns)))
	}
	for ns, want := range map[string]string{
		"team-a/dev":   "team-a",
		"team-a":       "team-a",
		"team-a/dev/x": "team-a/dev/x",
		"team-b/qa":    "team-b",
		"team-c":       "",
		"":             "",
	} {
		s, err := st.Find(addr, ns)
		require.NoError(t, err, ns)
		require.NotNil(t, s, ns)
		assert.Equal(t, want, s.Namespace, ns)
	}

	s, err := st.Find("HTTPS://A.example/", "/team-a/dev/")
	require.NoError(t, err)
	require.NotNil(t, s, "an address and namespace written another way")
	assert.Equal(t, "team-a", s.Namespace)
	s, err = st.Load("HTTPS://A.example/", "/team-a/")
	require.NoError(t, err)
	require.NotNil(t, s, "Load normalizes too")
	require.NoError(t, st.Delete("HTTPS://A.example/", "/team-a/"), "and Delete")
	s, err = st.Load(addr, "team-a")
	require.NoError(t, err)
	assert.Nil(t, s)

	st = newStore(t)
	require.NoError(t, st.Save(testSession(addr, "team-a/dev")))
	s, err = st.Find(addr, "team-a")
	require.NoError(t, err)
	assert.Nil(t, s, "a child's session never serves its parent")
	s, err = st.Find(addr, "team-b/dev")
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
	st := newStore(t)
	dir := st.Dir
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, st.Save(testSession("https://a.example:443", "")))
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
	t.Setenv(EnvDir, "")
	user := defaultStore(t)
	assert.Equal(t, filepath.Join(home, ".warden", "sessions"), user.Dir)
	assert.False(t, user.PerShell)
	assert.Equal(t, OSKeystore{}, user.Keystore)

	addr := "https://a.example:443"
	shells := []string{filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")}
	for _, d := range shells {
		t.Setenv(EnvDir, d)
		st := defaultStore(t)
		assert.True(t, st.PerShell)
		assert.Nil(t, st.Keystore, "a shell's store leaves the OS keystore alone")
		s := testSession(addr, "")
		s.Token = "wdt.token-" + filepath.Base(d)
		require.NoError(t, st.Save(s))
	}
	for _, d := range shells {
		t.Setenv(EnvDir, d)
		s, err := defaultStore(t).Find(addr, "team-a")
		require.NoError(t, err)
		require.NotNil(t, s)
		assert.Equal(t, "wdt.token-"+filepath.Base(d), s.Token)
	}
	s, err := user.Find(addr, "")
	require.NoError(t, err)
	assert.Nil(t, s, "the user's directory holds neither")

	t.Setenv(EnvDir, "sessions")
	_, err = DefaultStore()
	assert.ErrorContains(t, err, `WARDEN_SESSION_DIR must be an absolute path, not "sessions"`)
}

// defaultStore returns DefaultStore for the environment the test set.
func defaultStore(t *testing.T) *Store {
	t.Helper()
	st, err := DefaultStore()
	require.NoError(t, err)
	return st
}

// A directory WARDEN_SESSION_DIR names must be the user's alone: one open to
// others is refused, never chmodded, for writes and reads, and before a
// sign-in; so is a session file in it that others may write. One that
// doesn't exist yet is made 0700.
func TestSessionDir_PerShellIsPrivate(t *testing.T) {
	addr := "https://a.example:443"
	fresh := &Store{Dir: filepath.Join(t.TempDir(), "fresh"), PerShell: true}
	require.NoError(t, fresh.CheckDir(), "not made yet")
	require.NoError(t, fresh.Save(testSession(addr, "")))
	fi, err := os.Stat(fresh.Dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), fi.Mode().Perm())

	shared := &Store{Dir: t.TempDir(), PerShell: true}
	require.NoError(t, os.Chmod(shared.Dir, 0o755))
	assert.ErrorContains(t, shared.CheckDir(), "not yours alone")
	assert.ErrorContains(t, shared.Save(testSession(addr, "")), "not yours alone")
	_, err = shared.Load(addr, "")
	assert.ErrorContains(t, err, "not yours alone")
	fi, err = os.Stat(shared.Dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), fi.Mode().Perm(), "left as it was")

	require.NoError(t, os.Chmod(fresh.path(addr, ""), 0o666))
	_, err = fresh.Load(addr, "")
	assert.ErrorContains(t, err, "writable by others")
}

// A shell's store leaves the OS keystore, whose items are the user's, alone:
// a key is kept in the session file, no item is removed, and a session naming
// the keystore is refused rather than read with the user's key.
func TestSessionDir_PerShellLeavesTheKeystore(t *testing.T) {
	addr := "https://a.example:443"
	t.Setenv(EnvKeystore, "")
	t.Setenv(EnvDir, t.TempDir())
	st := defaultStore(t)
	require.Nil(t, st.Keystore)

	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	s := testSession(addr, "")
	kerr, err := st.StoreKey(s, key)
	require.NoError(t, err)
	require.NoError(t, kerr)
	assert.Equal(t, KeyStoreFile, s.KeyStore)
	assert.NotEmpty(t, s.Key)

	require.NoError(t, st.DeleteKey(&Session{Addr: addr, KeyStore: KeyStoreOS}))

	err = st.loadKey(&Session{Addr: addr, KeyStore: KeyStoreOS})
	assert.ErrorIs(t, err, ErrKeyUnavailable)
	assert.ErrorContains(t, err, "a session directory of WARDEN_SESSION_DIR never reads")
}
