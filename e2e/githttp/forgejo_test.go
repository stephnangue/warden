//go:build e2e

package githttp

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	h "github.com/stephnangue/warden/e2e/helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	forgejoMount = "forgejo-git"
	forgejoRole  = "e2e-forgejo-git-agent"
)

// setupForgejoGit builds a forgejo mount on upstreamURL with a stored token, and
// a role on it that may call the whole mount and push under gitPolicy.
func setupForgejoGit(t *testing.T, upstreamURL, gitPolicy string) {
	t.Helper()
	write := func(method, path string, body any) {
		t.Helper()
		h.MustNS(t, leaderPort, "", method, path, h.JSON(t, body))
	}
	remove := func() {
		h.RevokeRoleBestEffort(leaderPort, "auth/jwt/", forgejoRole)
		for _, path := range []string{
			"sys/policies/cbp/" + forgejoMount + "-access",
			"sys/policies/git/" + forgejoMount + "-push",
			"sys/cred/specs/" + forgejoMount,
			"sys/cred/sources/" + forgejoMount,
			"sys/providers/" + forgejoMount,
		} {
			h.NSRequestBestEffort(leaderPort, "", "DELETE", path)
		}
	}
	remove()
	t.Cleanup(remove)

	write("POST", "sys/providers/"+forgejoMount, map[string]any{"type": "forgejo", "description": "Forgejo git for the e2e platform team"})
	time.Sleep(time.Second)
	write("PUT", forgejoMount+"/config", map[string]any{
		"forgejo_url": upstreamURL, "tls_skip_verify": true, "auto_auth_path": "auth/jwt/", "user_auth_path": h.GitUserAuthMount,
	})
	write("POST", "sys/cred/sources/"+forgejoMount, map[string]any{"type": "local"})
	write("POST", "sys/cred/specs/"+forgejoMount, map[string]any{
		"type": "api_key", "source": forgejoMount, "config": map[string]string{"api_key": "e2e-forgejo-not-a-real-token"},
	})
	write("POST", "sys/policies/cbp/"+forgejoMount+"-access", map[string]string{
		"policy": fmt.Sprintf(`path "%s/gateway/*" { capabilities = ["read", "create"] }`, forgejoMount),
	})
	write("POST", "sys/policies/git/"+forgejoMount+"-push", map[string]string{"policy": gitPolicy})
	h.GrantRole(t, leaderPort, "auth/jwt/", forgejoRole, h.Role{
		Policies: []string{forgejoMount + "-access", forgejoMount + "-push"}, CredSpec: forgejoMount,
	}, nil)
}

// TestRealGit_Forgejo clones and pushes through a forgejo mount: a push to
// refs/for/<branch>, which opens a pull request, has its own rule, and a push
// option is judged by the value Forgejo acts on. The repository is a plain one,
// so what lands there is the ref as it was pushed.
func TestRealGit_Forgejo(t *testing.T) {
	ensureEnv(t)
	setupForgejoGit(t, realGitUpstream(t), fmt.Sprintf(`path "%s/gateway/*" {
  branch "agent/*" {
    allowed = ["create", "update"]
  }
  ref "refs/for/main" {
    allowed = ["create"]
  }
  ref "refs/pull/*" {
    denied = ["create", "update", "delete"]
  }
  push_options {
    allowed = ["topic", "title=Fix *"]
    denied  = ["repo.*", "force-push"]
  }
}
`, forgejoMount))

	git, mustGit := gitClient(t)
	remote := strings.Replace(h.NodeURL(leaderPort), "https://", fmt.Sprintf("https://%s:%s@", forgejoRole, h.UserJWT(t)), 1) +
		fmt.Sprintf("/v1/%s/gateway/%s", forgejoMount, h.GitRepo)
	dir := filepath.Join(t.TempDir(), "clone")
	mustGit(t.TempDir(), "clone", "--quiet", remote+".git", dir)
	commitRandom(t, mustGit, dir, 10)
	head := mustGit(dir, "rev-parse", "HEAD")

	mustGit(dir, "push", "--quiet", "origin", "HEAD:refs/heads/agent/x")
	mustGit(dir, "push", "--quiet", "-o", "topic=x", "-o", "title=Fix login", "origin", "HEAD:refs/for/main")
	refs := mustGit(dir, "ls-remote", "origin")
	assert.Contains(t, refs, head+"\trefs/heads/agent/x")
	assert.Contains(t, refs, head+"\trefs/for/main")

	// {base64} marks a value that Forgejo decodes: these are "Fix it" and "Other".
	mustGit(dir, "push", "--quiet", "-o", "title={base64}Rml4IGl0", "origin", "HEAD:refs/heads/agent/y")
	refs = mustGit(dir, "ls-remote", "origin")

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"main":                         {[]string{"HEAD:refs/heads/main"}, "update of branch main is not allowed"},
		"a pull request elsewhere":     {[]string{"HEAD:refs/for/release"}, "creation of ref refs/for/release is not allowed"},
		"an existing pull request":     {[]string{"HEAD:refs/pull/1/head"}, "creation of ref refs/pull/1/head is not allowed"},
		"a title in base64":            {[]string{"-o", "title={base64}T3RoZXI=", "HEAD:refs/heads/agent/z"}, "push option title is not allowed"},
		"force-push, whatever it says": {[]string{"-o", "force-push=false", "HEAD:refs/heads/agent/z"}, "push option force-push is not allowed"},
		"a repository setting":         {[]string{"-o", "repo.private=false", "HEAD:refs/heads/agent/z"}, "push option repo.private is not allowed"},
		"an option Forgejo ignores":    {[]string{"-o", "Topic=x", "HEAD:refs/heads/agent/z"}, "push option Topic is not one this host is known to take"},
	} {
		at := len(tc.args) - 1
		args := append([]string{"push"}, tc.args[:at]...)
		out, err := git(dir, append(args, "origin", tc.args[at])...)
		require.Error(t, err, "%s must be refused:\n%s", name, out)
		assert.Contains(t, out, "(Warden git policy: "+tc.want+")", name)
	}
	assert.Equal(t, refs, mustGit(dir, "ls-remote", "origin"), "a refused push changed the repository")

	// Forgejo also serves Git at the path without .git. The mount does not.
	out, err := git(dir, "ls-remote", remote)
	require.Error(t, err, out)
	assert.Contains(t, out, "400")
}
