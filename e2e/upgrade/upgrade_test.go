//go:build e2e

// Package upgrade drives a cluster holding what an earlier release left in
// storage: auth roles, a provider config naming user_auth_role, a service
// token in the old value format, policies whose paths name a role. None of
// these can be written through today's API, so the test writes them into
// storage the way the earlier release did (helpers.ClusterStorage), restarts
// every node, and checks what this release makes of them.
package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/core"
	h "github.com/stephnangue/warden/e2e/helpers"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
)

const (
	agentMount   = "auth/e2e-upgrade-jwt/"
	userMount    = "auth/e2e-upgrade-user/"
	provider     = "e2e-upgrade-vault"
	userProvider = "e2e-upgrade-vault-ul"
	policy       = "e2e-upgrade-access"
	agentRole    = "e2e-upgrade-agent"

	// The auth roles the earlier release stored on agentMount.
	legacyReader   = "legacy-reader"
	legacyDeployer = "legacy-deployer"

	secretPath = "v1/secret/data/e2e/app-config"
)

// legacyRole is an auth role as the earlier release stored it under the
// mount's role/ prefix.
func legacyRole(name string) map[string]any {
	return map[string]any{
		"name":            name,
		"bound_audiences": []string{h.HydraAudience},
		"bound_subject":   "e2e-agent",
		"token_policies":  []string{policy},
		"token_ttl":       "1h",
		"user_claim":      "sub",
		"cred_spec_name":  "vault-token-reader",
		"provider_path":   provider + "/",
	}
}

// storedRoot is a root token written straight into storage, as a release
// stored it. The suite seeds its own: a cluster that initializes from a
// bootstrap block holds none.
type storedRoot struct {
	value, id, accessor, typ string
}

// newLegacyRoot is a root token as the earlier release stored it: an old type
// name, a cws. value, and an ID under the old wtkn_ prefix.
func newLegacyRoot() storedRoot {
	value := "cws." + strings.Repeat("e2eLegacyRoot", 5)[:64]
	sum := sha256.Sum256([]byte(value))
	return storedRoot{
		value:    value,
		id:       "wtkn_" + hex.EncodeToString(sum[:])[:32],
		accessor: "e2e-legacy-root-accessor",
		typ:      "warden_token",
	}
}

// newCurrentRoot is a root token as this release stores one: a wds. value
// under a wds_ ID.
func newCurrentRoot() storedRoot {
	value := "wds." + strings.Repeat("e2eCurrentRoot", 5)[:64]
	sum := sha256.Sum256([]byte(value))
	return storedRoot{
		value:    value,
		id:       "wds_" + hex.EncodeToString(sum[:])[:32],
		accessor: "e2e-current-root-accessor",
		typ:      logical.TokenTypeService,
	}
}

func (r storedRoot) seed(t *testing.T, s *h.ClusterStorage) {
	t.Helper()
	s.PutJSON(t, "core/token/id/"+r.id, &logical.TokenEntry{
		ID:            r.id,
		Accessor:      r.accessor,
		Type:          r.typ,
		NamespaceID:   namespace.RootNamespaceID,
		NamespacePath: "",
		CreatedAt:     time.Now().Add(-24 * time.Hour),
		PrincipalID:   namespace.RootNamespaceUUID,
		Policies:      []string{"root"},
		Data:          map[string]string{"token": r.value},
	})
	s.Put(t, "core/token/accessor/"+r.accessor, []byte(r.id))
}

func (r storedRoot) remove(t *testing.T, s *h.ClusterStorage) {
	t.Helper()
	s.Delete(t, "core/token/id/"+r.id)
	s.Delete(t, "core/token/accessor/"+r.accessor)
}

// storedPolicy is a policy as the earlier release stored it, with paths on
// <mount>/role/<role>/gateway, and the role of the same name that carries it. It
// grants the provider's gateway and denies deniedPath.
type storedPolicy struct {
	name, body string
	// onRolePath is whether an allowed request is allowed on the role path
	// alone, which its audit entry then says.
	onRolePath bool
}

const deniedPath = "v1/secret/data/e2e/database"

func policyStanza(path, capability string) string {
	return fmt.Sprintf("path %q {\n  capabilities = [%q]\n}\n", path, capability)
}

func storedPolicies() []storedPolicy {
	grant := policyStanza(provider+"/role/+/gateway*", "read")
	deny := policyStanza(provider+"/role/+/gateway/"+deniedPath, "deny")
	return []storedPolicy{
		{name: "e2e-upgrade-role-path", body: grant + deny, onRolePath: true},
		{name: "e2e-upgrade-both-paths", body: grant + policyStanza(provider+"/gateway*", "read") + deny},
	}
}

// seed puts the policy in storage, then grants its role through the API.
func (p storedPolicy) seed(t *testing.T, s *h.ClusterStorage, port int) {
	t.Helper()
	s.PutJSON(t, "sys/policy/cbp/"+p.name, &core.PolicyEntry{Version: 2, DataVersion: 1, Raw: p.body, Type: core.PolicyTypeCBP})
	h.GrantRole(t, port, agentMount, p.name, h.Role{Policies: []string{p.name}, CredSpec: "vault-token-reader"}, nil)
	t.Cleanup(func() {
		h.RevokeRoleBestEffort(port, agentMount, p.name)
		h.NSRequestBestEffort(port, "", "DELETE", "sys/policies/cbp/"+p.name)
	})
}

// checkTraffic sends an allowed and a denied request under p's role, with the
// role in the URL and in X-Warden-Role, and checks which path each of the audit
// entries says decided.
func (p storedPolicy) checkTraffic(t *testing.T, port int, allowedForm, deniedForm string) {
	t.Helper()
	start := time.Now()
	jwt := h.GetDefaultJWT(t)
	for url, send := range map[string]struct {
		prefix  string
		headers map[string]string
	}{
		"role in the URL":       {"/role/" + p.name, map[string]string{"Authorization": "Bearer " + jwt}},
		"role in X-Warden-Role": {"", map[string]string{"Authorization": "Bearer " + jwt, "X-Warden-Role": p.name}},
	} {
		for path, want := range map[string]int{secretPath: http.StatusOK, deniedPath: http.StatusForbidden} {
			status, body := h.DoRequest(t, "GET", h.NodeURL(port)+"/v1/"+provider+send.prefix+"/gateway/"+path, send.headers, "")
			if status != want {
				t.Errorf("%s, %s, %s: status %d, want %d: %s", p.name, url, path, status, want, body)
			}
		}
	}
	// Two entries of each outcome p decided: one for each URL.
	for allowed, want := range map[bool]string{true: allowedForm, false: deniedForm} {
		entries := h.AwaitAuditEntries(t, h.NodeNumberForPort(port), p.name, 2, func(e audit.LogEntry) bool {
			if e.Type != "response" || e.Timestamp.Before(start) || e.Auth == nil || e.Auth.PolicyResults == nil {
				return false
			}
			r := e.Auth.PolicyResults
			return r.Allowed == allowed && (r.DenyingPolicy == p.name || slices.Contains(r.GrantingPolicies, p.name))
		})
		for _, e := range entries {
			if got := e.Auth.PolicyResults.PolicyPathForm; got != want {
				t.Errorf("%s, %s: policy_path_form %q, want %q: %+v", p.name, e.Request.Path, got, want, e.Auth.PolicyResults)
			}
		}
	}
}

// restartCluster stops every node and starts them again, as an upgrade does,
// and returns the new active node's port and the offset in its log at which
// this start began.
func restartCluster(t *testing.T) (int, int) {
	t.Helper()
	offsets := map[int]int{}
	for n := 1; n <= 3; n++ {
		offsets[n] = h.NodeLogSize(t, n)
		h.KillNode(t, n, "TERM")
	}
	time.Sleep(5 * time.Second)
	for n := 1; n <= 3; n++ {
		h.RestartNode(t, n)
		time.Sleep(2 * time.Second)
	}
	h.WaitForCluster(t, 30, 2*time.Second)
	leader := h.GetLeaderPort(t)
	return leader, offsets[h.NodeNumberForPort(leader)]
}

// logLine returns the first line of lines that contains every one of parts.
func logLine(lines []string, parts ...string) string {
	for _, l := range lines {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(l, p)
		}
		if ok {
			return l
		}
	}
	return ""
}

func warningsOf(t *testing.T, body []byte) []string {
	t.Helper()
	var out struct {
		Warnings []string `json:"warnings"`
		Data     struct {
			Warnings []string `json:"warnings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return append(out.Warnings, out.Data.Warnings...)
}

func containsWarning(warnings []string, part string) bool {
	for _, w := range warnings {
		if strings.Contains(w, part) {
			return true
		}
	}
	return false
}

// setupMounts builds what the earlier release's operator had: an agent JWT
// mount, a human user mount, a provider for each leg shape, and a policy.
func setupMounts(t *testing.T, port int) {
	t.Helper()
	for _, m := range []string{agentMount, userMount} {
		sys := "sys/" + strings.TrimSuffix(m, "/")
		h.APIRequest(t, "DELETE", sys, port, "")
		h.MustNS(t, port, "", "POST", sys, `{"type":"jwt"}`)
		t.Cleanup(func() { h.APIRequest(t, "DELETE", sys, port, "") })
	}
	kinds := map[string]string{agentMount: "agent", userMount: "human"}
	for m, kind := range kinds {
		h.MustNS(t, port, "", "PUT", strings.TrimSuffix(m, "/")+"/config", fmt.Sprintf(
			`{"mode":"oidc","oidc_discovery_url":%q,"bound_issuer":%q,"bound_audiences":[%q],"user_claim":"sub","entity_kind":%q}`,
			h.HydraIssuer, h.HydraIssuer, h.HydraAudience, kind))
	}

	for p, userAuth := range map[string]string{provider: "", userProvider: userMount} {
		h.APIRequest(t, "DELETE", "sys/providers/"+p, port, "")
		h.MustNS(t, port, "", "POST", "sys/providers/"+p, `{"type":"vault"}`)
		t.Cleanup(func() { h.APIRequest(t, "DELETE", "sys/providers/"+p, port, "") })
		writeProviderConfig(t, port, p, userAuth)
	}

	h.MustNS(t, port, "", "POST", "sys/policies/cbp/"+policy, fmt.Sprintf(
		`{"policy":"path \"%s/gateway*\" {\n  capabilities = [\"read\"]\n}\npath \"%s/gateway*\" {\n  capabilities = [\"read\"]\n}"}`,
		provider, userProvider))
	t.Cleanup(func() { h.APIRequest(t, "DELETE", "sys/policies/cbp/"+policy, port, "") })

	h.GrantRole(t, port, agentMount, agentRole,
		h.Role{Policies: []string{policy}, CredSpec: "vault-token-reader"}, nil)
	t.Cleanup(func() { h.RevokeRoleBestEffort(port, agentMount, agentRole) })
}

// writeProviderConfig writes p's whole config: the upstream, the agent mount, and
// userAuth as the user leg when set. The write names no user_auth_role, so it
// also removes one the stored config still names.
func writeProviderConfig(t *testing.T, port int, p, userAuth string) {
	t.Helper()
	cfg := map[string]any{
		"vault_address":   "http://127.0.0.1:8200",
		"tls_skip_verify": true,
		"timeout":         "30s",
		"auto_auth_path":  agentMount,
	}
	if userAuth != "" {
		cfg["user_auth_path"] = userAuth
	}
	b, _ := json.Marshal(cfg)
	h.MustNS(t, port, "", "POST", p+"/config", string(b))
}

// seedLegacyAutoAuthPath writes value as the auto_auth_path key of namespace
// ns's custom_metadata, beside a label, in the record root's storage holds
// for it: where the earlier release kept it, which the API refuses now.
func seedLegacyAutoAuthPath(t *testing.T, s *h.ClusterStorage, port int, ns, value string) {
	t.Helper()
	var read struct {
		Data struct {
			UUID string `json:"uuid"`
		} `json:"data"`
	}
	if err := json.Unmarshal(h.MustNS(t, port, "", "GET", "sys/namespaces/"+ns, ""), &read); err != nil || read.Data.UUID == "" {
		t.Fatalf("read namespace %s: %v", ns, err)
	}
	key := "core/namespaces/" + read.Data.UUID
	var record map[string]any
	if err := json.Unmarshal(s.Get(t, key), &record); err != nil {
		t.Fatalf("decode the stored record of %s: %v", ns, err)
	}
	record["custom_metadata"] = map[string]string{"auto_auth_path": value, "team": "platform"}
	s.PutJSON(t, key, record)
}

// operateIn lists the providers of namespace ns with the suites' Hydra JWT
// as a raw credential, under role.
func operateIn(t *testing.T, port int, ns, role string) (int, []byte) {
	t.Helper()
	return h.DoRequest(t, "GET", fmt.Sprintf("%s/v1/%s/sys/providers?warden-list=true", h.NodeURL(port), ns),
		map[string]string{"Authorization": "Bearer " + h.GetDefaultJWT(t), "X-Warden-Role": role}, "")
}

func gateway(t *testing.T, port int, p, role string, headers map[string]string) (int, []byte) {
	t.Helper()
	return h.DoRequest(t, "GET", fmt.Sprintf("%s/v1/%s/role/%s/gateway/%s", h.NodeURL(port), p, role, secretPath), headers, "")
}

const (
	gitProvider  = "e2e-upgrade-git"
	gitPusher    = "e2e-upgrade-git-pusher"
	gitUncovered = "e2e-upgrade-git-uncovered"
)

// seedGitPolicy puts in storage a git policy as the release that first stored them
// did, and builds the rest through the API: a github mount before the returned
// host, and two roles that may call all of it. Only gitPusher has the git policy.
func seedGitPolicy(t *testing.T, s *h.ClusterStorage, port int) *h.GitUpstream {
	t.Helper()
	host := h.StartGitUpstream(t)
	t.Cleanup(host.Close)

	const access, pushes, source = "e2e-upgrade-git-access", "e2e-upgrade-git-pushes", "e2e-upgrade-git"
	for _, r := range []struct{ path, body string }{
		{"sys/providers/" + gitProvider, `{"type":"github"}`},
		{gitProvider + "/config", h.JSON(t, map[string]any{"github_url": host.URL, "tls_skip_verify": true, "auto_auth_path": agentMount})},
		{"sys/cred/sources/" + source, h.JSON(t, map[string]any{"type": "github", "config": map[string]string{"github_url": host.URL, "tls_skip_verify": "true"}})},
		{"sys/cred/specs/" + source, h.JSON(t, map[string]any{"type": "github_token", "source": source,
			"config": map[string]string{"mint_method": "pat", "token": h.GitPAT}})},
		{"sys/policies/cbp/" + access, h.JSON(t, map[string]string{"policy": policyStanza(gitProvider+"/gateway/*", "create")})},
	} {
		if strings.HasPrefix(r.path, "sys/") {
			h.NSRequestBestEffort(port, "", "DELETE", r.path)
			t.Cleanup(func() { h.NSRequestBestEffort(port, "", "DELETE", r.path) })
		}
		h.MustNS(t, port, "", "POST", r.path, r.body)
	}

	s.PutJSON(t, "sys/policy/git/"+pushes, &core.PolicyEntry{Version: 2, DataVersion: 1, Type: core.PolicyTypeGit, Raw: fmt.Sprintf(
		"path %q {\n  branch \"agent/*\" {\n    allowed = [\"create\"]\n  }\n  push_options {\n    allowed = [\"ci.*\"]\n    denied = [\"ci.skip\"]\n  }\n}\n",
		gitProvider+"/gateway/*")})
	t.Cleanup(func() { h.NSRequestBestEffort(port, "", "DELETE", "sys/policies/git/"+pushes) })
	for role, policies := range map[string][]string{gitPusher: {access, pushes}, gitUncovered: {access}} {
		h.GrantRole(t, port, agentMount, role, h.Role{Policies: policies, CredSpec: source}, nil)
		t.Cleanup(func() { h.RevokeRoleBestEffort(port, agentMount, role) })
	}
	return host
}

// push creates branch under role, as git asks for it, with a push option.
func push(t *testing.T, port int, role, branch string) (int, []byte) {
	t.Helper()
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	body := pkt(strings.Repeat("0", 40)+" "+strings.Repeat("1", 40)+" refs/heads/"+branch+"\x00 report-status push-options") +
		"0000" + pkt("ci.variable=A=1") + "0000"
	return h.DoRequest(t, "POST", fmt.Sprintf("%s/v1/%s/role/%s/gateway/%s.git/git-receive-pack", h.NodeURL(port), gitProvider, role, h.GitRepo),
		map[string]string{"Authorization": "Bearer " + h.GetDefaultJWT(t), "Content-Type": "application/x-git-receive-pack-request"}, body)
}

// TestUpgrade_StoredStateAfterRestart seeds what an earlier release left
// behind, restarts the whole cluster, and checks each piece:
//
//   - auth roles stored on a mount: the new active node warns once at unseal,
//     sys/auth warns on list and read, the role paths answer 410, and an old
//     role grants nothing until it is recreated as a role and a group;
//   - a provider config still naming user_auth_role: every user credential is
//     refused (403) and the config read says why, until a config write drops
//     it;
//   - a root token in the old cws. format: it survives the restart, is
//     recognised as the root token at load, and authorizes; so does one in
//     this release's wds. format;
//   - a namespace's auto_auth_path in its custom_metadata: read by nothing
//     before the restart, moved into the namespace's identity config at it
//     when it names an auth mount, so the agent is admitted again and the
//     record keeps only its other labels; one naming no mount is left, and
//     the namespace's read says why;
//   - policies whose paths name a role: they grant and refuse on every URL, the
//     log, the policy's read and warden policy check say what to write, writing
//     them again as they are is refused, and written on <mount>/gateway they
//     decide the same;
//   - a git policy: the pushes of the role that has it answer to it, and those
//     of a role with none are refused.
func TestUpgrade_StoredStateAfterRestart(t *testing.T) {
	port := h.GetLeaderPort(t)
	setupMounts(t, port)

	storage := h.OpenClusterStorage(t)
	authUUID := storage.AuthMountUUID(t, agentMount)
	for _, name := range []string{legacyReader, legacyDeployer} {
		storage.PutJSON(t, h.AuthMountStorage(authUUID)+"role/"+name, legacyRole(name))
	}

	providerConfigKey := h.ProviderMountStorage(storage.ProviderMountUUID(t, userProvider)) + "config"
	var stored map[string]any
	if err := json.Unmarshal(storage.Get(t, providerConfigKey), &stored); err != nil {
		t.Fatalf("decode the stored provider config: %v", err)
	}
	stored["user_auth_role"] = "legacy-user"
	storage.PutJSON(t, providerConfigKey, stored)

	// Two namespaces whose records name their auto_auth_path the old way: one
	// an agent jwt mount granting a role, one no mount at all.
	movedNS, leftNS := h.UniqueMount("e2e-upgrade-ns"), h.UniqueMount("e2e-upgrade-ns-left")
	const nsMount, nsRole, nsPolicy = "auth/jwt/", "ns-reader", "ns-reader"
	for _, ns := range []string{movedNS, leftNS} {
		h.MustNS(t, port, "", "POST", "sys/namespaces/"+ns, "")
		t.Cleanup(func() { h.NSRequestBestEffort(port, "", "DELETE", "sys/namespaces/"+ns) })
	}
	h.EnableAuth(t, port, movedNS, nsMount, "jwt", h.HydraJWTConfig(nil))
	h.MustNS(t, port, movedNS, "POST", "sys/policies/cbp/"+nsPolicy,
		`{"policy":"path \"sys/*\" {\n  capabilities = [\"read\", \"list\"]\n}"}`)
	h.WriteRoleInNS(t, port, movedNS, nsRole, h.Role{Policies: []string{nsPolicy}})
	h.WriteGroupInNS(t, port, movedNS, nsRole, h.Group{Roles: []string{nsRole},
		Rules: []map[string][]string{{"mount": {nsMount}, "sub": {"e2e-agent"}}}})
	seedLegacyAutoAuthPath(t, storage, port, movedNS, nsMount)
	seedLegacyAutoAuthPath(t, storage, port, leftNS, "auth/nope/")
	if status, body := operateIn(t, port, movedNS, nsRole); status != http.StatusForbidden {
		t.Fatalf("before the restart, this release reads no auto_auth_path in custom_metadata: status %d, want 403: %s", status, body)
	}

	// Two root tokens, so storage holds more than one whether or not init
	// issued one: the earlier release's, and one of this release's format.
	root, current := newLegacyRoot(), newCurrentRoot()
	root.seed(t, storage)
	current.seed(t, storage)
	t.Cleanup(func() {
		// The node that loaded the tokens keeps them until it seals; stepping
		// down seals the active node's token cache, and the next one loads
		// storage without them.
		root.remove(t, storage)
		current.remove(t, storage)
		h.StepDown(t, h.GetLeaderPort(t))
		h.WaitForCluster(t, 30, 2*time.Second)
	})

	for _, p := range storedPolicies() {
		p.seed(t, storage, port)
	}

	gitHost := seedGitPolicy(t, storage, port)

	port, offset := restartCluster(t)
	lines := h.NodeLogSince(t, h.NodeNumberForPort(port), offset)

	t.Run("git policy written before pushes answered to one", func(t *testing.T) {
		for _, tc := range []struct{ role, branch, refused string }{
			{gitPusher, "agent/a", ""},
			{gitPusher, "main", "Warden git policy: creation of branch main is not allowed"},
			{gitUncovered, "agent/a", "Warden git policy: no git policy covers this path"},
		} {
			gitHost.Reset()
			status, body := push(t, port, tc.role, tc.branch)
			if status != 200 {
				t.Errorf("%s pushes %s: status %d: %s", tc.role, tc.branch, status, body)
			}
			forwarded := len(gitHost.Requests())
			if tc.refused == "" {
				if forwarded != 1 {
					t.Errorf("%s pushes %s: the host got %d requests, want 1: %s", tc.role, tc.branch, forwarded, body)
				}
				continue
			}
			if forwarded != 0 || !strings.Contains(string(body), "ng refs/heads/"+tc.branch+" "+tc.refused+"\n") {
				t.Errorf("%s pushes %s: the host got %d requests, want none and a report with %q: %s", tc.role, tc.branch, forwarded, tc.refused, body)
			}
		}
	})

	t.Run("auth roles left in storage", func(t *testing.T) {
		const warning = "auth/e2e-upgrade-jwt/: 2 auth roles are no longer used; recreate them as roles and groups"
		if logLine(lines, warning) == "" {
			t.Errorf("the active node did not warn at unseal: want a line containing %q", warning)
		}

		status, body := h.APIRequest(t, "GET", "sys/auth?warden-list=true", port, "")
		if status != 200 || !containsWarning(warningsOf(t, body), warning) {
			t.Errorf("sys/auth list: status %d, want the warning %q: %s", status, warning, body)
		}
		status, body = h.APIRequest(t, "GET", "sys/"+strings.TrimSuffix(agentMount, "/"), port, "")
		if status != 200 || !containsWarning(warningsOf(t, body), warning) {
			t.Errorf("sys/auth read: status %d, want the warning %q: %s", status, warning, body)
		}
		status, body = h.APIRequest(t, "GET", "sys/auth/jwt", port, "")
		if status != 200 || containsWarning(warningsOf(t, body), "auth roles are no longer used") {
			t.Errorf("sys/auth read of a mount holding no auth roles warns: %s", body)
		}

		for _, method := range []string{"GET", "POST"} {
			status, body := h.APIRequest(t, method, agentMount+"role/"+legacyReader, port, `{"token_policies":["x"]}`)
			if status != http.StatusGone {
				t.Errorf("%s %srole/%s: status %d, want 410: %s", method, agentMount, legacyReader, status, body)
			}
			if strings.Contains(string(body), "bound_subject") || strings.Contains(string(body), policy) {
				t.Errorf("%s %srole/%s reads the stored role back: %s", method, agentMount, legacyReader, body)
			}
		}

		// The old role, as a request selects it: nothing grants it.
		jwt := h.GetDefaultJWT(t)
		bearer := map[string]string{"Authorization": "Bearer " + jwt}
		status, body = gateway(t, port, provider, legacyReader, bearer)
		if status != http.StatusForbidden || !strings.Contains(h.ErrorText(body), `role "`+legacyReader+`" not found`) {
			t.Errorf("a request under the stored auth role: status %d, want 403 role not found: %s", status, body)
		}
		// The mount itself admits: a role granted the new way works.
		if status, body := gateway(t, port, provider, agentRole, bearer); status != 200 {
			t.Fatalf("a request under a granted role: status %d: %s", status, body)
		}

		// Recreated as a role and a group, the same name serves traffic on
		// the next request of the same credential.
		h.GrantRole(t, port, agentMount, legacyReader,
			h.Role{Policies: []string{policy}, CredSpec: "vault-token-reader", ProviderPath: provider + "/"},
			h.Rule{"sub": {"e2e-agent"}})
		t.Cleanup(func() { h.RevokeRoleBestEffort(port, agentMount, legacyReader) })
		if status, body := gateway(t, port, provider, legacyReader, bearer); status != 200 {
			t.Errorf("the recreated role: status %d: %s", status, body)
		}
	})

	t.Run("user_auth_role left in a provider config", func(t *testing.T) {
		headers := map[string]string{
			"X-Warden-Agent-Token": h.GetDefaultJWT(t),
			"Authorization":        "Bearer " + h.UserJWT(t),
		}
		status, body := gateway(t, port, userProvider, agentRole, headers)
		if status != http.StatusForbidden || !strings.Contains(h.ErrorText(body), "user_auth_role was removed") {
			t.Fatalf("a user credential under a stored user_auth_role: status %d, want 403 naming user_auth_role: %s", status, body)
		}

		status, body = h.APIRequest(t, "GET", userProvider+"/config", port, "")
		if status != 200 || !containsWarning(warningsOf(t, body), "user credentials are refused: user_auth_role was removed") {
			t.Errorf("config read: status %d, want a warning that user credentials are refused: %s", status, body)
		}

		writeProviderConfig(t, port, userProvider, userMount)
		if status, body := gateway(t, port, userProvider, agentRole, headers); status != 200 {
			t.Errorf("after a config write without user_auth_role: status %d: %s", status, body)
		}
	})

	t.Run("cws. root token", func(t *testing.T) {
		line := logLine(lines, "more than one root token in storage", root.id)
		if line == "" {
			t.Errorf("the active node did not load %s as the root token: no load warning naming it", root.id)
		}

		u := h.NodeURL(port) + "/v1/sys/auth?warden-list=true"
		for name, token := range map[string]string{"cws. root": root.value, "wds. root": current.value} {
			status, body := h.DoRequest(t, "GET", u, map[string]string{"X-Warden-Token": token}, "")
			if status != 200 {
				t.Errorf("%s token after the restart: status %d: %s", name, status, body)
			}
		}
		// Through a standby too, which forwards it to the active node.
		standby := h.GetStandbyPort(t)
		status, body := h.DoRequest(t, "GET", h.NodeURL(standby)+"/v1/sys/auth?warden-list=true",
			map[string]string{"X-Warden-Token": root.value}, "")
		if status != 200 {
			t.Errorf("cws. root token through a standby: status %d: %s", status, body)
		}
	})

	t.Run("auto_auth_path left in a namespace's custom_metadata", func(t *testing.T) {
		if logLine(lines, "moved the namespace's auto_auth_path from its custom_metadata into its identity config", movedNS) == "" {
			t.Errorf("the active node did not log the move of %s's auto_auth_path", movedNS)
		}
		if logLine(lines, "is not moved into its identity config", leftNS) == "" {
			t.Errorf("the active node did not warn that %s's auto_auth_path is not moved", leftNS)
		}

		status, body := h.NSAPIRequest(t, "GET", "sys/identity/config", movedNS, port, "")
		if status != 200 || !strings.Contains(string(body), `"auto_auth_path":"`+nsMount+`"`) {
			t.Errorf("%s's identity config after the restart: status %d, want auto_auth_path %s: %s", movedNS, status, nsMount, body)
		}
		var read struct {
			Data struct {
				CustomMetadata map[string]string `json:"custom_metadata"`
			} `json:"data"`
		}
		status, body = h.APIRequest(t, "GET", "sys/namespaces/"+movedNS, port, "")
		if err := json.Unmarshal(body, &read); err != nil || status != 200 {
			t.Fatalf("read %s: status %d: %v", movedNS, status, err)
		}
		if len(read.Data.CustomMetadata) != 1 || read.Data.CustomMetadata["team"] != "platform" || len(warningsOf(t, body)) != 0 {
			t.Errorf("%s's record after the move: %s, want only its label and no warning", movedNS, body)
		}
		if status, body := operateIn(t, port, movedNS, nsRole); status != 200 {
			t.Errorf("the agent in %s after the restart: status %d: %s", movedNS, status, body)
		}

		status, body = h.APIRequest(t, "GET", "sys/namespaces/"+leftNS, port, "")
		const left = `custom_metadata.auto_auth_path "auth/nope/" has no effect`
		if status != 200 || !containsWarning(warningsOf(t, body), left) || !containsWarning(warningsOf(t, body), "could not be moved") {
			t.Errorf("%s's read: status %d, want the warning %q with the reason: %s", leftNS, status, left, body)
		}
	})

	t.Run("policies whose paths name a role", func(t *testing.T) {
		const deprecated = "is deprecated and stops working in v0.25.0"
		advice := fmt.Sprintf("path %q: write path %q", provider+"/role/+/gateway*", provider+"/gateway*")
		for _, p := range storedPolicies() {
			allowedForm := ""
			if p.onRolePath {
				allowedForm = audit.PolicyPathFormRole
			}
			p.checkTraffic(t, port, allowedForm, audit.PolicyPathFormRole)

			status, body := h.APIRequest(t, "GET", "sys/policies/cbp/"+p.name, port, "")
			if warnings := warningsOf(t, body); status != 200 || !containsWarning(warnings, deprecated) || !containsWarning(warnings, advice) {
				t.Errorf("read of %s: status %d, want warnings %q and %q: %s", p.name, status, deprecated, advice, body)
			}
			logged := 0
			for _, line := range h.NodeLogSince(t, h.NodeNumberForPort(port), offset) {
				if logLine([]string{line}, "stored policy: ", deprecated, "policy="+p.name+" ") != "" {
					logged++
				}
			}
			if logged != 1 {
				t.Errorf("%s: %d log lines say it is deprecated, want 1 for its one load", p.name, logged)
			}

			status, body = h.APIRequest(t, "POST", "sys/policies/cbp/"+p.name, port, h.JSON(t, map[string]string{"policy": p.body}))
			if status != http.StatusBadRequest || !strings.Contains(h.ErrorText(body), advice) {
				t.Errorf("writing %s again as it is: status %d, want 400 with %q: %s", p.name, status, advice, body)
			}
		}
		if found := policyCheck(t, port); found["e2e-upgrade-role-path"] != 2 || found["e2e-upgrade-both-paths"] != 2 {
			t.Errorf("warden policy check: %v paths to rewrite, want 2 in each stored policy", found)
		}

		for _, p := range storedPolicies() {
			h.MustNS(t, port, "", "POST", "sys/policies/cbp/"+p.name, h.JSON(t, map[string]string{
				"policy": policyStanza(provider+"/gateway*", "read") + policyStanza(provider+"/gateway/"+deniedPath, "deny"),
			}))
			p.checkTraffic(t, port, "", "")
			if status, body := h.APIRequest(t, "GET", "sys/policies/cbp/"+p.name, port, ""); status != 200 || len(warningsOf(t, body)) != 0 {
				t.Errorf("read of %s once rewritten: status %d, want no warning: %s", p.name, status, body)
			}
		}
		if found := policyCheck(t, port); found["e2e-upgrade-role-path"] != 0 || found["e2e-upgrade-both-paths"] != 0 {
			t.Errorf("warden policy check once rewritten: %v paths to rewrite, want none in either policy", found)
		}
	})
}

// policyCheck runs warden policy check against the node at port and returns, by
// policy, the number of paths and conditions it says to rewrite.
func policyCheck(t *testing.T, port int) map[string]int {
	t.Helper()
	stdout, stderr, err := h.WardenCLISplitWithPort(t, port, h.OperatorCLIEnv(), "policy", "check", "-o", "json")
	var items []struct {
		Policy     string `json:"policy"`
		Deprecated bool   `json:"deprecated"`
	}
	if jsonErr := json.Unmarshal([]byte(stdout), &items); jsonErr != nil {
		t.Fatalf("warden policy check: %v (%v): %s%s", jsonErr, err, stdout, stderr)
	}
	found := map[string]int{}
	for _, item := range items {
		if item.Deprecated {
			found[item.Policy]++
		}
	}
	if (err != nil) != (len(found) > 0) {
		t.Errorf("warden policy check ended with %v having found %v", err, found)
	}
	return found
}
