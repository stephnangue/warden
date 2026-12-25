//go:build e2e

package githttp

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	h "github.com/stephnangue/warden/e2e/helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRealGitClone drives an actual git client through the mount against a real
// bare repository served by git-http-backend.
//
// Every other test in this package shapes the HTTP itself, which pins what
// Warden does but cannot show that git accepts the exchange. This one covers the
// part only a real client can: that it reads the challenge, retries with the
// credential in the Basic slots, and completes the transfer. That is precisely
// the step that regressed, and it was found by hand rather than by CI because
// nothing here drove git.
//
// The agent rides X-Warden-Agent-Token rather than a certificate: mTLS to the
// node would need the agent cert to chain to the listener's configured client
// CA, which is a different fixture, and the challenge-and-retry cycle under test
// is identical on both agent channels.
func TestRealGitClone(t *testing.T) {
	ensureEnv(t)
	realUpstream := realGitUpstream(t)

	defer restoreEnv(t)
	h.SetGitAgentPath(t, leaderPort, realUpstream, "auth/jwt/", h.GitUserAuthMount, "")

	dest := filepath.Join(t.TempDir(), "clone")
	cloneURL := fmt.Sprintf("%s/v1/%s/gateway/%s.git",
		h.NodeURL(leaderPort), h.GitMount, h.GitRepo)

	// The credential goes in the URL only because a test cannot answer a
	// prompt. Real users should not: git writes the remote verbatim into
	// .git/config, which is why the provider help says to let git ask.
	withCreds := strings.Replace(cloneURL, "https://",
		fmt.Sprintf("https://%s:%s@", h.GitAgentJWTRole, h.UserJWT(t)), 1)

	cmd := exec.Command("git",
		"-c", "http.sslVerify=false",
		"-c", "credential.helper=",
		"-c", "http.extraHeader=X-Warden-Agent-Token: "+h.GetDefaultJWT(t),
		"clone", "--quiet", withCreds, dest,
	)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")

	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git clone through the mount failed:\n%s", out)

	// A clone that produced no working tree would pass on exit code alone.
	body, err := os.ReadFile(filepath.Join(dest, "README.md"))
	require.NoError(t, err, "the clone produced no working tree")
	assert.Equal(t, "warden e2e fixture\n", string(body))
}

// TestRealGit_OneStanzaCoversEveryURL drives clone, push and fetch with the role
// as git's user name and with the role in the remote's URL. One policy stanza on
// <mount>/gateway grants both, and one deny on the push path refuses the push on
// both while the fetch goes on.
func TestRealGit_OneStanzaCoversEveryURL(t *testing.T) {
	ensureEnv(t)
	realUpstream := realGitUpstream(t)

	defer restoreEnv(t)
	h.SetGitAgentPath(t, leaderPort, realUpstream, "auth/jwt/", h.GitUserAuthMount, "")
	agentJWT, userJWT := h.GetDefaultJWT(t), h.UserJWT(t)

	git := func(dir string, args ...string) (string, error) {
		cmd := exec.Command("git", append([]string{
			"-c", "http.sslVerify=false",
			"-c", "credential.helper=",
			"-c", "http.extraHeader=X-Warden-Agent-Token: " + agentJWT,
			"-c", "user.name=e2e", "-c", "user.email=e2e@example.com",
		}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	mustGit := func(dir string, args ...string) string {
		t.Helper()
		out, err := git(dir, args...)
		require.NoError(t, err, "git %s:\n%s", args[0], out)
		return strings.TrimSpace(out)
	}
	commit := func(dir, message string) string {
		t.Helper()
		mustGit(dir, "commit", "--quiet", "--allow-empty", "-m", message)
		return mustGit(dir, "rev-parse", "HEAD")
	}

	// In the second URL the user name is no role, so only the path names one.
	remote := func(user, path string) string {
		return strings.Replace(h.NodeURL(leaderPort), "https://", fmt.Sprintf("https://%s:%s@", user, userJWT), 1) +
			fmt.Sprintf("/v1/%s/%s/%s.git", h.GitMount, path, h.GitRepo)
	}
	clones := []struct{ name, url, dir string }{
		{name: "role as the user name", url: remote(h.GitAgentJWTRole, "gateway")},
		{name: "role in the URL", url: remote("git", "role/"+h.GitAgentJWTRole+"/gateway")},
	}
	for i := range clones {
		clones[i].dir = filepath.Join(t.TempDir(), "clone")
		mustGit(t.TempDir(), "clone", "--quiet", clones[i].url, clones[i].dir)
	}

	// Each pushes a commit that the other then fetches.
	for i, c := range clones {
		other := clones[1-i]
		pushed := commit(c.dir, "pushed with the "+c.name)
		mustGit(c.dir, "push", "--quiet", "origin", "main")
		mustGit(other.dir, "pull", "--quiet", "--ff-only", "origin", "main")
		assert.Equal(t, pushed, mustGit(other.dir, "rev-parse", "HEAD"), "%s: the push is fetched with the %s", c.name, other.name)
	}

	noPush := h.GitMount + "-no-push"
	h.MustNS(t, leaderPort, "", "POST", "sys/policies/cbp/"+noPush, h.JSON(t, map[string]string{
		"policy": fmt.Sprintf("path \"%s/gateway/%s.git/git-receive-pack\" {\n  capabilities = [\"deny\"]\n}\n", h.GitMount, h.GitRepo),
	}))
	access := h.Role{Policies: []string{h.GitMount + "-access"}, CredSpec: "git-e2e-pat"}
	t.Cleanup(func() {
		h.WriteRoleInNS(t, leaderPort, "", h.GitAgentJWTRole, access)
		h.NSRequestBestEffort(leaderPort, "", "DELETE", "sys/policies/cbp/"+noPush)
	})
	guarded := access
	guarded.Policies = append([]string{noPush}, access.Policies...)
	h.WriteRoleInNS(t, leaderPort, "", h.GitAgentJWTRole, guarded)

	for _, c := range clones {
		commit(c.dir, "refused with the "+c.name)
		out, err := git(c.dir, "push", "origin", "main")
		require.Error(t, err, "%s: the push must be refused:\n%s", c.name, out)
		assert.Contains(t, out, "403", c.name)
		mustGit(c.dir, "fetch", "--quiet", "origin")
	}
}

// realGitUpstream starts a bare repository served by git-http-backend and
// returns its URL, after checking that git itself is installed.
//
// Skipping is right on a machine without them, but in CI it would quietly
// drop the only coverage of a real client acting on the challenge — the
// blind spot that let the regression ship. It fails there instead.
func realGitUpstream(t *testing.T) string {
	t.Helper()
	unavailable := func(reason string) {
		t.Helper()
		if os.Getenv("CI") != "" {
			t.Fatalf("%s — CI must not lose real-client coverage", reason)
		}
		t.Skip(reason)
	}

	if _, err := exec.LookPath("git"); err != nil {
		unavailable("git is not installed")
	}
	realUpstream := h.StartRealGitUpstream(t)
	if realUpstream == "" {
		unavailable("git-http-backend is unavailable")
	}
	return realUpstream
}

// TestRealGitCloneCertAgentNoPassword drives a real git client the way a
// certificate agent runs it: its certificate on the TLS handshake, its role in
// the clone URL's path, and no user name or password anywhere. Git sends no
// credentials until it is challenged, and it has none to send, so the clone
// works only if Warden authenticates the certificate on git's first request.
//
// The handshake is with the node's direct listener, which trusts no proxy, so
// it proves the key, and a cert mount trusting the CA that listener verifies
// handshakes against admits it. The mount is off the user leg: there the
// challenge is what brings the user, so a certificate agent is still
// challenged.
func TestRealGitCloneCertAgentNoPassword(t *testing.T) {
	ensureEnv(t)
	realUpstream := realGitUpstream(t)

	mount := h.UniqueMount("git-mtls-cert")
	caPEM, caKey := h.LoadMTLSClientCA(t)
	h.EnableAuth(t, leaderPort, "", mount, "cert", map[string]any{"trusted_ca_pem": caPEM})
	h.GrantInNS(t, leaderPort, "", mount, h.GitAgentCertRole, h.Rule{"cn": {"agent-*"}})
	t.Cleanup(func() {
		h.NSRequestBestEffort(leaderPort, "", "DELETE",
			"sys/identity/group/"+h.GrantGroup(mount, h.GitAgentCertRole)+"?type=virtual")
	})

	defer restoreEnv(t)
	h.SetGitAgentPath(t, leaderPort, realUpstream, h.AuthMountPath(mount), "", "")

	certPEM, keyPEM := h.GenerateClientCert(t, caPEM, caKey, "agent-git-mtls")
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "agent.crt"), filepath.Join(dir, "agent.key")
	require.NoError(t, os.WriteFile(certFile, []byte(certPEM), 0o600))
	require.NoError(t, os.WriteFile(keyFile, []byte(keyPEM), 0o600))

	dest := filepath.Join(t.TempDir(), "clone")
	cloneURL := fmt.Sprintf("%s/v1/%s/role/%s/gateway/%s.git",
		h.NodeURL(h.DirectPort(leaderPort)), h.GitMount, h.GitAgentCertRole, h.GitRepo)

	cmd := exec.Command("git",
		"-c", "http.sslVerify=false",
		"-c", "credential.helper=",
		"-c", "http.sslCert="+certFile,
		"-c", "http.sslKey="+keyFile,
		"clone", "--quiet", cloneURL, dest,
	)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")

	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "a certificate agent with its role in the path must clone with no password:\n%s", out)

	body, err := os.ReadFile(filepath.Join(dest, "README.md"))
	require.NoError(t, err, "the clone produced no working tree")
	assert.Equal(t, "warden e2e fixture\n", string(body))
}
