package roles

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/session"
	"github.com/stephnangue/warden/cmd/helpers"
)

// loadSession reads the root namespace's session saved for addr.
func loadSession(addr string) (*session.Session, error) {
	st, err := session.DefaultStore()
	if err != nil {
		return nil, err
	}
	return st.Load(addr, "")
}

// useEnv is a fake Warden granting roles to the session ticket, and a session
// for it in namespace ns.
func useEnv(t *testing.T, ns string, ttl time.Duration, roles ...string) (addr string, seen *http.Header) {
	t.Helper()
	return useEnvAnswering(t, ns, ttl, http.StatusOK, roles...)
}

// useEnvAnswering is useEnv whose sys/introspect/roles answers status: the
// roles on 200, a refusal otherwise.
func useEnvAnswering(t *testing.T, ns string, ttl time.Duration, status int, roles ...string) (addr string, seen *http.Header) {
	t.Helper()
	seen = &http.Header{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = r.Header.Clone()
		if status != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
			return
		}
		list := make([]map[string]any, len(roles))
		for i, n := range roles {
			list[i] = map[string]any{"name": n, "description": "the " + n + " role"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"roles": list}})
	}))
	t.Cleanup(srv.Close)

	t.Setenv("HOME", t.TempDir())
	t.Setenv(session.EnvDir, "")
	t.Setenv(api.EnvWardenAddress, srv.URL)
	t.Setenv(api.EnvWardenToken, "")
	t.Setenv(api.EnvWardenRole, "")
	t.Setenv(api.EnvWardenNamespace, ns)
	addr, err := session.NormalizeAddr(srv.URL)
	require.NoError(t, err)
	if ttl != 0 {
		st, err := session.DefaultStore()
		require.NoError(t, err)
		require.NoError(t, st.Save(&session.Session{Addr: addr, Namespace: "", Mount: "auth/oidc/",
			Token: "wdt.session", Role: "operator", ExpiresAt: time.Now().Add(ttl)}))
	}
	helpers.SetTestClient(nil)
	interactive := helpers.Interactive
	helpers.Interactive = func() bool { return false }
	t.Cleanup(func() {
		helpers.SetTestClient(nil)
		helpers.ResetWriters()
		helpers.Interactive = interactive
	})
	return addr, seen
}

func runUseCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	helpers.SetTestClient(nil)
	stderr := &bytes.Buffer{}
	helpers.SetErrorWriter(stderr)
	UseCmd.SetErr(stderr)
	err := runUse(UseCmd, args)
	return stderr.String(), err
}

func TestRoleUse_WithName(t *testing.T) {
	addr, seen := useEnv(t, "team-a", time.Hour, "operator", "auditor")
	out, err := runUseCmd(t, "auditor")
	require.NoError(t, err)
	assert.Contains(t, out, `Using role "auditor"`)
	assert.Contains(t, out, "namespace root", "the session in use is the parent's, and is named")
	assert.Equal(t, "wdt.session", seen.Get("X-Warden-Token"))
	assert.Empty(t, seen.Get(api.RoleHeaderName), "discovery is asked with no role")

	s, err := loadSession(addr)
	require.NoError(t, err)
	assert.Equal(t, "auditor", s.Role, "no new login: the session is updated")

	_, err = runUseCmd(t, "admin")
	assert.ErrorContains(t, err, `role "admin" is not one you can assume here`)
	s, _ = loadSession(addr)
	assert.Equal(t, "auditor", s.Role, "unchanged")
}

func TestRoleUse_NoName(t *testing.T) {
	addr, _ := useEnv(t, "", time.Hour, "operator")
	_, err := runUseCmd(t)
	require.NoError(t, err)
	s, _ := loadSession(addr)
	assert.Equal(t, "operator", s.Role, "one role is chosen without asking")

	useEnv(t, "", time.Hour, "operator", "auditor")
	out, err := runUseCmd(t)
	require.NoError(t, err)
	assert.Contains(t, out, "several roles", "no terminal: the roles are listed")
}

// A role asked for by name is kept when listing the roles is refused (403),
// as a deny in the built-in policies refuses it to everyone: the break-glass
// sign-in must still end with warden-root in force. With no role asked for,
// or with another refusal, the error stands and no role is saved.
func TestRoleUse_KeepsARoleItCannotCheck(t *testing.T) {
	addr, _ := useEnvAnswering(t, "", time.Hour, http.StatusForbidden)
	out, err := runUseCmd(t, "warden-root")
	require.NoError(t, err)
	assert.Contains(t, out, `could not check role "warden-root"`)
	assert.Contains(t, out, `Using role "warden-root"`)
	s, err := loadSession(addr)
	require.NoError(t, err)
	assert.Equal(t, "warden-root", s.Role)

	addr, _ = useEnvAnswering(t, "", time.Hour, http.StatusForbidden)
	_, err = runUseCmd(t)
	assert.ErrorContains(t, err, "failed to list the roles you can assume", "no role asked for")
	s, _ = loadSession(addr)
	assert.Equal(t, "operator", s.Role, "unchanged")

	addr, _ = useEnvAnswering(t, "", time.Hour, http.StatusInternalServerError)
	_, err = runUseCmd(t, "warden-root")
	assert.ErrorContains(t, err, "failed to list the roles you can assume", "only a 403 keeps the role")
	s, _ = loadSession(addr)
	assert.Equal(t, "operator", s.Role, "unchanged")

	useEnv(t, "", time.Hour, "operator")
	_, err = runUseCmd(t, "warden-root")
	assert.ErrorContains(t, err, `role "warden-root" is not one you can assume here`, "a 200 without the role still refuses it")
}

func TestRoleUse_NoSession(t *testing.T) {
	useEnv(t, "", 0, "operator")
	_, err := runUseCmd(t, "operator")
	assert.ErrorContains(t, err, "run warden login")

	useEnv(t, "", -time.Minute, "operator")
	_, err = runUseCmd(t, "operator")
	assert.ErrorIs(t, err, session.ErrExpired)

	useEnv(t, "", time.Hour, "operator")
	t.Setenv(api.EnvWardenToken, "wds.root")
	_, err = runUseCmd(t, "operator")
	assert.ErrorContains(t, err, "with WARDEN_TOKEN set")
}
