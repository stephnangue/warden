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
