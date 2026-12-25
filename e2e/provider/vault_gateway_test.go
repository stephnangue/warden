//go:build e2e

package provider

import (
	"testing"

	h "github.com/stephnangue/warden/e2e/helpers"
)

// TestNSVaultTransparentLeaderAndStandby verifies transparent vault gateway works in a namespace
// on both leader and standby (T29).
func TestNSVaultTransparentLeaderAndStandby(t *testing.T) {
	leader := h.GetLeaderPort(t)

	// Clean up any stale environment
	h.TeardownNSVaultEnv(t, leader)

	// Setup full vault env in namespace
	h.SetupNSVaultEnv(t, leader)

	jwt := h.GetDefaultJWT(t)

	// Request through leader
	leaderStatus, _ := h.NSVaultTransparentRequest(t, "GET", "secret/data/e2e/app-config", "e2e-reader", h.NSVaultNS, leader, jwt)
	if leaderStatus != 200 {
		t.Fatalf("leader: expected 200, got %d", leaderStatus)
	}

	// Request through standby
	standby := h.GetStandbyPort(t)
	standbyStatus, _ := h.NSVaultTransparentRequest(t, "GET", "secret/data/e2e/app-config", "e2e-reader", h.NSVaultNS, standby, jwt)
	if standbyStatus != 200 {
		t.Fatalf("standby: expected 200, got %d", standbyStatus)
	}

	// Leave setup for TestNSVaultTransparent
}

// TestNSVaultTransparent verifies transparent vault gateway works in a namespace (T30).
func TestNSVaultTransparent(t *testing.T) {
	leader := h.GetLeaderPort(t)

	// Ensure namespace vault env exists (idempotent)
	h.SetupNSVaultEnv(t, leader)

	jwt := h.GetDefaultJWT(t)

	// Request through leader
	leaderStatus, _ := h.NSVaultTransparentRequest(t, "GET", "secret/data/e2e/app-config", "e2e-reader", h.NSVaultNS, leader, jwt)
	if leaderStatus != 200 {
		t.Fatalf("leader: expected 200, got %d", leaderStatus)
	}

	// Request through standby
	standby := h.GetStandbyPort(t)
	standbyStatus, _ := h.NSVaultTransparentRequest(t, "GET", "secret/data/e2e/app-config", "e2e-reader", h.NSVaultNS, standby, jwt)
	if standbyStatus != 200 {
		t.Fatalf("standby: expected 200, got %d", standbyStatus)
	}

	// Teardown
	h.TeardownNSVaultEnv(t, leader)
}

// TestNSVaultTransparentHeaderRole verifies transparent vault gateway works with X-Warden-Role header (T31).
func TestNSVaultTransparentHeaderRole(t *testing.T) {
	leader := h.GetLeaderPort(t)

	// Ensure namespace vault env exists (idempotent)
	h.SetupNSVaultEnv(t, leader)

	jwt := h.GetDefaultJWT(t)

	// Request using X-Warden-Role header instead of role in URL path
	status, _ := h.NSVaultTransparentHeaderRequest(t, "GET", "secret/data/e2e/app-config", "e2e-reader", h.NSVaultNS, leader, jwt)
	if status != 200 {
		t.Fatalf("header role: expected 200, got %d", status)
	}

	// URL-routed transparent ops still work without any X-Warden-Role header
	// (role is read from the URL path). This is the path-routing fallback
	// when the header is absent; precedence-when-both-present is covered
	// by core/request_handler_test.go.
	status2, _ := h.NSVaultTransparentRequest(t, "GET", "secret/data/e2e/app-config", "e2e-reader", h.NSVaultNS, leader, jwt)
	if status2 != 200 {
		t.Fatalf("URL-routed: expected 200, got %d", status2)
	}

	// Teardown
	h.TeardownNSVaultEnv(t, leader)
}

// TestNSVaultRoleHeaderOverridesURLRole exercises the new precedence: when
// both a URL-embedded role and an X-Warden-Role header are present, the
// header wins. The URL carries a bogus role; if the header overrides it,
// the request succeeds (200) because the real role is in the header. If
// the old URL-wins behavior persists, the bogus URL role causes the auth
// flow to reject with 4xx.
func TestNSVaultRoleHeaderOverridesURLRole(t *testing.T) {
	leader := h.GetLeaderPort(t)

	h.SetupNSVaultEnv(t, leader)
	defer h.TeardownNSVaultEnv(t, leader)

	jwt := h.GetDefaultJWT(t)

	status, _ := h.NSVaultTransparentRequestWithHeaderRole(t, "GET", "secret/data/e2e/app-config", "nonexistent-role-in-url", "e2e-reader", h.NSVaultNS, leader, jwt)
	if status != 200 {
		t.Fatalf("header role should override URL role: expected 200, got %d", status)
	}
}

// TestNSVaultTransparentProviderHeader verifies that a request carrying
// X-Warden-Provider (and X-Warden-Role) reaches the same Vault gateway
// backend as the path-routed equivalent. The URL is the literal upstream
// API path (v1/secret/data/...); the mount and role come from headers.
func TestNSVaultTransparentProviderHeader(t *testing.T) {
	leader := h.GetLeaderPort(t)

	h.SetupNSVaultEnv(t, leader)
	defer h.TeardownNSVaultEnv(t, leader)

	jwt := h.GetDefaultJWT(t)

	// Header-routing mode: provider in header, role in header, URL is the
	// literal Vault path. Same upstream call as the path-routed test above.
	status, _ := h.NSVaultTransparentProviderRequest(t, "GET", "secret/data/e2e/app-config", "e2e-reader", h.NSVaultNS, leader, jwt)
	if status != 200 {
		t.Fatalf("provider header: expected 200, got %d", status)
	}
}

// TestNSVaultOneStanzaCoversEveryRoleSource verifies, in a namespace, that one
// stanza on vault/gateway grants a request however it names its role, and that
// one deny refuses it however it names its role, on the leader and through a
// standby.
func TestNSVaultOneStanzaCoversEveryRoleSource(t *testing.T) {
	leader, standby := h.GetLeaderPort(t), h.GetStandbyPort(t)

	h.SetupNSVaultEnv(t, leader)
	t.Cleanup(func() { h.TeardownNSVaultEnv(t, leader) })
	h.MustNS(t, leader, h.NSVaultNS, "PUT", "vault/config",
		`{"vault_address":"http://127.0.0.1:8200","tls_skip_verify":true,"timeout":"30s","auto_auth_path":"auth/jwt/","default_role":"e2e-reader"}`)

	const role, open, guarded = "e2e-reader", "secret/data/e2e/app-config", "secret/data/e2e/database"
	jwt := h.GetDefaultJWT(t)
	sources := []struct {
		name string
		get  func(port int, path string) (int, []byte)
	}{
		{"the URL", func(port int, path string) (int, []byte) {
			return h.NSVaultTransparentRequest(t, "GET", path, role, h.NSVaultNS, port, jwt)
		}},
		{"X-Warden-Role", func(port int, path string) (int, []byte) {
			return h.NSVaultTransparentHeaderRequest(t, "GET", path, role, h.NSVaultNS, port, jwt)
		}},
		{"X-Warden-Role over the URL", func(port int, path string) (int, []byte) {
			return h.NSVaultTransparentRequestWithHeaderRole(t, "GET", path, "nonexistent-role-in-url", role, h.NSVaultNS, port, jwt)
		}},
		{"X-Warden-Role with X-Warden-Provider", func(port int, path string) (int, []byte) {
			return h.NSVaultTransparentProviderRequest(t, "GET", path, role, h.NSVaultNS, port, jwt)
		}},
		{"default_role", func(port int, path string) (int, []byte) {
			return h.DoRequest(t, "GET", h.NodeURL(port)+"/v1/vault/gateway/v1/"+path,
				map[string]string{"Authorization": "Bearer " + jwt, "X-Warden-Namespace": h.NSVaultNS}, "")
		}},
	}
	check := func(when, path string, want int) {
		t.Helper()
		for _, source := range sources {
			for node, port := range map[string]int{"the leader": leader, "a standby": standby} {
				if status, body := source.get(port, path); status != want {
					t.Errorf("%s, role from %s, %s on %s: status %d, want %d: %s", when, source.name, path, node, status, want, body)
				}
			}
		}
	}

	check("one grant", open, 200)
	check("one grant", guarded, 200)

	h.MustNS(t, leader, h.NSVaultNS, "POST", "sys/policies/cbp/vault-gateway-access", h.JSON(t, map[string]string{
		"policy": "path \"vault/gateway*\" {\n  capabilities = [\"read\"]\n}\n" +
			"path \"vault/gateway/v1/" + guarded + "\" {\n  capabilities = [\"deny\"]\n}\n",
	}))
	check("one grant and one deny", open, 200)
	check("one grant and one deny", guarded, 403)
}
