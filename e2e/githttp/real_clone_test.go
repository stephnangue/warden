//go:build e2e

package githttp

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stephnangue/warden/audit"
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
	git, mustGit := gitClient(t)
	commit := func(dir, message string) string {
		t.Helper()
		mustGit(dir, "commit", "--quiet", "--allow-empty", "-m", message)
		return mustGit(dir, "rev-parse", "HEAD")
	}
	clones := cloneBothWays(t, mustGit)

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

// TestRealGit_GitPolicy pushes with a git policy attached: what it allows lands,
// and one refused ref or option refuses the whole push and changes nothing, with
// the role as git's user name and with the role in the remote's URL.
func TestRealGit_GitPolicy(t *testing.T) {
	ensureEnv(t)
	realUpstream := realGitUpstream(t)

	defer restoreEnv(t)
	h.SetGitAgentPath(t, leaderPort, realUpstream, "auth/jwt/", h.GitUserAuthMount, "")
	git, mustGit := gitClient(t)
	clones := cloneBothWays(t, mustGit)

	agentsOnly := h.GitMount + "-agents-only"
	h.MustNS(t, leaderPort, "", "POST", "sys/policies/git/"+agentsOnly, h.JSON(t, map[string]string{
		"policy": fmt.Sprintf(`path "%s/gateway/%s.git/git-receive-pack" {
  branch "agent/*" {
    allowed = ["create", "update"]
  }
  push_options {
    allowed = ["ci.*"]
    denied  = ["ci.skip"]
  }
}
`, h.GitMount, h.GitRepo),
	}))
	access := h.Role{Policies: []string{h.GitMount + "-access"}, CredSpec: "git-e2e-pat"}
	t.Cleanup(func() {
		h.WriteRoleInNS(t, leaderPort, "", h.GitAgentJWTRole, access)
		h.NSRequestBestEffort(leaderPort, "", "DELETE", "sys/policies/git/"+agentsOnly)
	})
	guarded := access
	guarded.Policies = append([]string{agentsOnly}, access.Policies...)
	h.WriteRoleInNS(t, leaderPort, "", h.GitAgentJWTRole, guarded)

	for i, c := range clones {
		t.Run(c.name, func(t *testing.T) {
			refs := func() string {
				t.Helper()
				return mustGit(c.dir, "ls-remote", "origin")
			}
			lands := func(branch string, args ...string) {
				t.Helper()
				mustGit(c.dir, append(args, "push", "--quiet", "origin", "HEAD:refs/heads/"+branch)...)
				assert.Contains(t, refs(), mustGit(c.dir, "rev-parse", "HEAD")+"\trefs/heads/"+branch)
			}
			commit := func(size int) {
				t.Helper()
				// Random, so that the pack is as large.
				content := make([]byte, size)
				_, _ = rand.Read(content)
				require.NoError(t, os.WriteFile(filepath.Join(c.dir, "file"), content, 0o600))
				mustGit(c.dir, "add", "file")
				mustGit(c.dir, "commit", "--quiet", "-m", "a commit")
			}

			branch := fmt.Sprintf("agent/%d", i)
			commit(10)
			lands(branch)
			commit(10)
			lands(branch, "-c", "protocol.version=2")
			// Over the buffer git probes with an empty push, then sends the pack in
			// chunks.
			commit(4 << 20)
			lands(branch, "-c", "http.postBuffer=65536")

			commit(10)
			before := refs()
			for name, args := range map[string][]string{
				"another branch":                 {"push", "origin", "HEAD:refs/heads/main"},
				"a new branch":                   {"push", "origin", "HEAD:refs/heads/other"},
				"one of two":                     {"push", "origin", "HEAD:refs/heads/" + branch, "HEAD:refs/heads/main"},
				"a deletion":                     {"push", "origin", "--delete", branch},
				"a tag":                          {"push", "origin", "HEAD:refs/tags/v1"},
				"a branch's name on another ref": {"push", "origin", "HEAD:refs/agent/x"},
				"a denied option":                {"push", "-o", "ci.skip", "origin", "HEAD:refs/heads/" + branch},
				"an option no rule allows":       {"push", "-o", "another", "origin", "HEAD:refs/heads/" + branch},
				"a large push":                   {"-c", "http.postBuffer=65536", "push", "origin", "HEAD:refs/heads/big"},
			} {
				if name == "a large push" {
					commit(4 << 20)
				}
				out, err := git(c.dir, args...)
				require.Error(t, err, "%s must be refused:\n%s", name, out)
				assert.Contains(t, out, "403", name)
				assert.Equal(t, before, refs(), "%s changed the repository", name)
			}
			// The refusals did not end the use of the remote.
			mustGit(c.dir, "push", "--quiet", "-o", "ci.variable=A=not-to-be-recorded", "origin", "HEAD:refs/heads/"+branch)
			assert.NotEqual(t, before, refs())
		})
	}

	// The audit entries of those pushes name each ref with its answer, and the
	// options without a value.
	audited := func(of string) *audit.PolicyResults {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			for _, e := range h.ReadAuditEntries(t, h.NodeNumberForPort(leaderPort), of) {
				if e.Type == "response" && e.Auth != nil && e.Auth.PolicyResults != nil && e.Auth.PolicyResults.GitPush != nil {
					return e.Auth.PolicyResults
				}
			}
		}
		require.Fail(t, "no response entry", "holds %s", of)
		return nil
	}
	refused := audited(`{"ref":"refs/heads/other",`)
	assert.False(t, refused.Allowed)
	assert.Equal(t, "ref_not_allowed", refused.GitDecision.RuleType)
	assert.Equal(t, "refs/heads/other", refused.GitDecision.Ref)
	assert.Equal(t, "deny", refused.GitPush.Updates[0].Decision)
	taken := audited(`"push_options":["ci.variable"]`)
	assert.True(t, taken.Allowed)
	assert.Equal(t, "allow", taken.GitDecision.Decision)
	require.Len(t, taken.GitPush.Updates, 1)
	assert.Equal(t, agentsOnly, taken.GitPush.Updates[0].PolicyName)
	assert.Equal(t, `branch "agent/*"`, taken.GitPush.Updates[0].MatchedRule)
	assert.Empty(t, h.ReadAuditEntries(t, h.NodeNumberForPort(leaderPort), "not-to-be-recorded"))

	// Git prints the status alone, so what a client reads is asked for by hand.
	line := strings.Repeat("0", 40) + " " + strings.Repeat("1", 40) + " refs/heads/main\x00 report-status"
	body := fmt.Sprintf("%04x%s0000", len(line)+4, line)
	push := func(port int, path string, headers map[string]string) (int, string, http.Header) {
		headers["Content-Type"] = "application/x-git-receive-pack-request"
		status, answer, respHeaders := h.DoRequestWithResponseHeaders(t, "POST",
			fmt.Sprintf("%s/v1/%s/gateway/%s", h.NodeURL(port), h.GitMount, path), headers, body)
		return status, string(answer), respHeaders
	}
	agent := func() map[string]string {
		return map[string]string{
			"X-Warden-Agent-Token": h.GetDefaultJWT(t),
			"Authorization":        basicAuth(h.GitAgentJWTRole, h.UserJWT(t)),
		}
	}
	for _, port := range []int{leaderPort, h.GetStandbyPort(t)} {
		status, answer, _ := push(port, h.GitRepo+".git/git-receive-pack", agent())
		assert.Equal(t, http.StatusForbidden, status)
		assert.JSONEq(t, `{"errors": ["Warden git policy: creation of branch main is not allowed"]}`, answer)

		status, answer, _ = push(port, h.GitRepo+"/git-receive-pack", agent())
		assert.Equal(t, http.StatusBadRequest, status, answer)

		status, answer, headers := push(port, h.GitRepo+".git/git-receive-pack", map[string]string{})
		assert.Equal(t, http.StatusUnauthorized, status, answer)
		assert.Equal(t, `Basic realm="warden"`, headers.Get("WWW-Authenticate"))
	}
}

// gitClient returns a git that runs as the JWT agent and gives its output, and
// one that fails the test when git does.
func gitClient(t *testing.T) (git func(dir string, args ...string) (string, error), mustGit func(dir string, args ...string) string) {
	t.Helper()
	agentJWT := h.GetDefaultJWT(t)
	git = func(dir string, args ...string) (string, error) {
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
	mustGit = func(dir string, args ...string) string {
		t.Helper()
		out, err := git(dir, args...)
		require.NoError(t, err, "git %s:\n%s", strings.Join(args, " "), out)
		return strings.TrimSpace(out)
	}
	return git, mustGit
}

type gitClone struct{ name, dir string }

// cloneBothWays clones the repository with the role as git's user name and with
// the role in the remote's URL. In the second the user name is no role, so only
// the path names one.
func cloneBothWays(t *testing.T, mustGit func(dir string, args ...string) string) []gitClone {
	t.Helper()
	userJWT := h.UserJWT(t)
	clone := func(name, user, path string) gitClone {
		url := strings.Replace(h.NodeURL(leaderPort), "https://", fmt.Sprintf("https://%s:%s@", user, userJWT), 1) +
			fmt.Sprintf("/v1/%s/%s/%s.git", h.GitMount, path, h.GitRepo)
		dir := filepath.Join(t.TempDir(), "clone")
		mustGit(t.TempDir(), "clone", "--quiet", url, dir)
		return gitClone{name, dir}
	}
	return []gitClone{
		clone("role as the user name", h.GitAgentJWTRole, "gateway"),
		clone("role in the URL", "git", "role/"+h.GitAgentJWTRole+"/gateway"),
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
