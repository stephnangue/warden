//go:build e2e

package seal

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	h "github.com/stephnangue/warden/e2e/helpers"
)

// TestKillAndRestartStandbyAutoUnseal verifies a standby killed with SIGKILL
// auto-unseals after restart and rejoins the cluster (T-089).
func TestKillAndRestartStandbyAutoUnseal(t *testing.T) {
	standby := h.GetStandbyPort(t)
	nodeNum := h.NodeNumberForPort(standby)

	h.KillNode(t, nodeNum, "KILL")
	time.Sleep(3 * time.Second)

	h.RestartNode(t, nodeNum)

	h.WaitForNodeStatus(t, standby, 429, 15, 2*time.Second)

	status, _ := h.TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", h.NodeURL(standby)), nil, "")
	if status != 429 && status != 200 {
		h.WaitForNodeStatus(t, standby, 200, 5, 2*time.Second)
	}

	h.WaitForCluster(t, 15, 2*time.Second)
}

// TestFullClusterKillIncrementalRestart verifies the cluster reforms correctly
// after all nodes are killed and restarted one by one (T-092).
func TestFullClusterKillIncrementalRestart(t *testing.T) {
	h.KillNode(t, 1, "TERM")
	h.KillNode(t, 2, "TERM")
	h.KillNode(t, 3, "TERM")
	time.Sleep(5 * time.Second)

	h.RestartNode(t, 1)
	time.Sleep(3 * time.Second)
	h.RestartNode(t, 2)
	time.Sleep(3 * time.Second)
	h.RestartNode(t, 3)

	h.WaitForCluster(t, 20, 3*time.Second)

	leaders := 0
	standbys := 0
	for _, port := range h.NodePorts {
		status, _ := h.TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", h.NodeURL(port)), nil, "")
		switch status {
		case 200:
			leaders++
		case 429:
			standbys++
		}
	}

	if leaders != 1 {
		t.Fatalf("expected 1 leader, got %d", leaders)
	}
	if standbys != 2 {
		t.Fatalf("expected 2 standbys, got %d", standbys)
	}
}

// TestTransitSealAndSignerBadges runs a cluster whose seal and issuer's signer
// are a transit engine each node signs in to with a badge: no node's config
// holds a token. Both go on working past the life of the token they began
// with, neither can do what the other's badge allows, and a node that stops
// being active leaves no token of the signer's behind.
func TestTransitSealAndSignerBadges(t *testing.T) {
	const (
		transit, unsealKey   = "e2e-badges-transit", "warden-unseal"
		sealRole, signerRole = "warden-seal", "warden-signer"
	)
	h.FreshVaultMount(t, "sys/mounts/"+transit, "transit")
	h.VaultRoot(t, "POST", transit+"/keys/"+unsealKey, map[string]any{})
	platform := h.NewVaultPlatform(t, "e2e-badges-platform")
	signerPolicy := `path "` + transit + `/keys/warden-oidc-*" { capabilities = ["create", "update", "read"] }
path "` + transit + `/sign/warden-oidc-*" { capabilities = ["update"] }`
	platform.Role(sealRole, `path "`+transit+`/encrypt/`+unsealKey+`" { capabilities = ["update"] }
path "`+transit+`/decrypt/`+unsealKey+`" { capabilities = ["update"] }`, "10s")
	platform.Role(signerRole, signerPolicy, "1h")

	certFile, keyFile := h.OperatorCertFiles()
	operator, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load the operator's certificate: %v", err)
	}
	c := h.NewBootstrapCluster(t, &h.BootstrapBlock{
		Auths: []h.BootstrapAuth{{Type: "cert", Path: "operators", Config: map[string]any{
			"trusted_ca_pem": "file://" + filepath.Join(filepath.Dir(certFile), "client-ca.crt"),
		}}},
		AutoAuthPath: "auth/operators/",
		Groups: []h.BootstrapGroup{{Name: "operators", Roles: []string{"warden-admin"},
			Rules: []map[string][]string{{"mount": {"auth/operators/"}, "cn": {"e2e-operator"}}}}},
	})
	c.SetSeal(platform.Custodian(`  badge "token" "unseal" { auth_role = "`+sealRole+`" }
  badge "token" "signer" { auth_role = "`+signerRole+`" }`) + `
seal "transit" {
  badge      = "unseal"
  key_name   = "` + unsealKey + `"
  mount_path = "` + transit + `/"
}

signer "transit" {
  badge      = "signer"
  mount_path = "` + transit + `"
}`)
	c.Start()
	c.WaitUnsealed()
	for _, line := range []string{
		`token "unseal" (auth role: warden-seal, used by: seal "transit")`,
		`token "signer" (auth role: warden-signer, used by: signer "transit")`,
	} {
		if !strings.Contains(c.Log(1), line) {
			t.Errorf("the banner doesn't hold %s", line)
		}
	}
	if n := platform.LiveTokens(signerRole); n != 0 {
		t.Errorf("%d tokens of the signer's before the issuer is enabled, want 0", n)
	}

	issuer := func(port int, config string) {
		t.Helper()
		status, body := h.DoMTLSRequest(t, "POST", h.NodeURL(h.BootstrapDirectPort(port))+"/v1/sys/oidc-issuer/config",
			map[string]string{"X-Warden-Role": "warden-admin"}, config, operator)
		if status != 200 {
			t.Fatalf("configure the issuer: %d: %s", status, body)
		}
	}
	// The issuer's active key, "" while it has none.
	activeKid := func(port int) string {
		t.Helper()
		_, body := h.TryRequest("GET", h.NodeURL(port)+"/oidc/jwks", nil, "")
		var doc struct {
			Keys []struct{ Kid, Alg string }
		}
		_ = json.Unmarshal(body, &doc)
		for _, k := range doc.Keys {
			if k.Alg == "RS256" {
				return k.Kid
			}
		}
		return ""
	}
	leader := c.WaitActive()
	issuer(leader, `{"enabled":true,"issuer_url":"https://issuer.example.com"}`)
	first := activeKid(leader)
	if first == "" {
		t.Fatal("the issuer has no key")
	}
	if n := platform.LiveTokens(signerRole); n != 1 {
		t.Errorf("%d tokens of the signer's, want the active node's alone", n)
	}

	// Each badge's role opens its own path and not the other's.
	for role, paths := range map[string][2]string{
		sealRole:   {transit + "/encrypt/" + unsealKey, transit + "/sign/warden-oidc-rs256"},
		signerRole: {transit + "/sign/warden-oidc-rs256", transit + "/encrypt/" + unsealKey},
	} {
		headers := map[string]string{"X-Vault-Token": platform.Login(role)}
		for i, want := range []int{200, 403} {
			body := `{"plaintext":"YQ==","input":"YQ=="}`
			if status, resp := h.DoRequest(t, "POST", "http://127.0.0.1:8200/v1/"+paths[i], headers, body); status != want {
				t.Errorf("%s at %s: %d, want %d: %s", role, paths[i], status, want, resp)
			}
		}
		h.DoRequest(t, "POST", "http://127.0.0.1:8200/v1/auth/token/revoke-self", headers, "")
	}

	// Every token the nodes' seals began with has expired. A standby becomes
	// active, and seals the stored keys again: the unseal key has a new version.
	for deadline := time.Now().Add(30 * time.Second); platform.LiveTokens(sealRole) > 0; time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatal("the seals' tokens don't expire")
		}
	}
	h.VaultRoot(t, "POST", transit+"/keys/"+unsealKey+"/rotate", nil)
	stopped := c.Node(leader)
	c.Stop(stopped)
	if n := platform.LiveTokens(signerRole); n != 0 {
		t.Errorf("%d tokens of the signer's once the active node has stopped, want 0", n)
	}
	leader = c.WaitActive()
	c.WaitLog(c.Node(leader), "upgrading stored keys", 0)

	// So a node unseals with the old version gone.
	h.VaultRoot(t, "POST", transit+"/keys/"+unsealKey+"/config", map[string]any{"min_decryption_version": 2, "min_encryption_version": 2})
	c.Start(stopped)
	c.WaitUnsealed(stopped)

	// The new active node has the same keys, and rotates them, each time later
	// than its last token lives.
	if kid := activeKid(leader); kid != first {
		t.Errorf("the active key changed with the node: %q, then %q", first, kid)
	}
	platform.Role(signerRole, signerPolicy, "5s")
	issuer(leader, `{"jwks_cache_ttl":"5s","key_rotation_period":"15s"}`)
	kid := first
	for range 2 {
		before := kid
		for deadline := time.Now().Add(60 * time.Second); kid == before || kid == ""; time.Sleep(500 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("the issuer's key %s isn't rotated in 60s", before)
			}
			kid = activeKid(leader)
		}
	}
	for n := 1; n <= 3; n++ {
		for _, bad := range []string{"hvs.", "post-unseal upgrade seal keys failed", "sign-in failed"} {
			if strings.Contains(c.Log(n), bad) {
				t.Errorf("node %d logged %q", n, bad)
			}
		}
	}
}

// TestHealthStatusAccuracy verifies health endpoints return accurate status
// codes for leader, standby, and killed nodes (T-094).
func TestHealthStatusAccuracy(t *testing.T) {
	leader := h.GetLeaderPort(t)
	standby := h.GetStandbyPort(t)
	standbyNode := h.NodeNumberForPort(standby)

	leaderStatus, _ := h.TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", h.NodeURL(leader)), nil, "")
	if leaderStatus != 200 {
		t.Fatalf("expected leader health 200, got %d", leaderStatus)
	}

	standbyStatus, _ := h.TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", h.NodeURL(standby)), nil, "")
	if standbyStatus != 429 {
		t.Fatalf("expected standby health 429, got %d", standbyStatus)
	}

	h.KillNode(t, standbyNode, "TERM")
	time.Sleep(3 * time.Second)

	killedStatus, _ := h.TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", h.NodeURL(standby)), nil, "")
	if killedStatus != 0 {
		t.Fatalf("expected status 0 (down) from killed standby, got %d", killedStatus)
	}

	h.RestartNode(t, standbyNode)

	var finalStatus int
	for i := 0; i < 15; i++ {
		s, _ := h.TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", h.NodeURL(standby)), nil, "")
		if s == 429 || s == 200 {
			finalStatus = s
			break
		}
		time.Sleep(2 * time.Second)
	}

	if finalStatus != 429 && finalStatus != 200 {
		t.Fatalf("expected restarted node to report 429 or 200, got %d", finalStatus)
	}

	h.WaitForCluster(t, 15, 2*time.Second)
}
