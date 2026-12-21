//go:build e2e

package loadbalancer

import (
	"sync"
	"testing"

	h "github.com/stephnangue/warden/e2e/helpers"
)

// TestLBJWTTransparentRead verifies JWT transparent vault read through the
// nginx load balancer (HTTPS, no client cert).
func TestLBJWTTransparentRead(t *testing.T) {
	h.SkipWithoutLB(t)

	jwt := h.GetDefaultJWT(t)
	status, body := h.VaultTransparentRequestViaLB(t, "GET",
		"secret/data/e2e/app-config", "e2e-reader", jwt)
	if status != 200 {
		t.Fatalf("expected 200, got %d: %s", status, string(body))
	}

	apiKey := h.JSONString(t, body, "data.data.api_key")
	if apiKey == "" {
		t.Fatal("expected api_key in response")
	}
}

// TestLBJWTTransparentReadAlternate verifies JWT transparent gateway read
// through the load balancer with a fresh JWT.
func TestLBJWTTransparentReadAlternate(t *testing.T) {
	h.SkipWithoutLB(t)

	jwt := h.GetDefaultJWT(t)

	status, body := h.VaultTransparentRequestViaLB(t, "GET",
		"secret/data/e2e/app-config", "e2e-reader", jwt)
	if status != 200 {
		t.Fatalf("expected 200, got %d: %s", status, string(body))
	}
}

// TestLBCertTransparentRead verifies cert transparent vault read through the
// load balancer. The client presents a TLS certificate to nginx, which
// validates it against the LB CA and forwards it via X-SSL-Client-Cert.
func TestLBCertTransparentRead(t *testing.T) {
	h.SkipWithoutLB(t)

	port := h.GetLeaderPort(t)
	caCertPEM, caKey := h.LoadLBCA(t)
	h.SetupCertVaultEnvWithCA(t, port, caCertPEM)
	defer h.TeardownCertVaultEnv(t, port)

	clientCertPEM, clientKeyPEM := h.GenerateClientCert(t, caCertPEM, caKey, "agent-cert-lb")

	status, body := h.VaultCertTransparentRequestViaLB(t, "GET",
		"secret/data/e2e/app-config", "e2e-cert-reader", clientCertPEM, clientKeyPEM)
	if status != 200 {
		t.Fatalf("expected 200, got %d: %s", status, string(body))
	}

	apiKey := h.JSONString(t, body, "data.data.api_key")
	if apiKey == "" {
		t.Fatal("expected api_key in response")
	}
}

// TestLBCertTransparentReadAlternate verifies cert transparent vault read
// through the load balancer with a fresh client cert.
func TestLBCertTransparentReadAlternate(t *testing.T) {
	h.SkipWithoutLB(t)

	port := h.GetLeaderPort(t)
	caCertPEM, caKey := h.LoadLBCA(t)
	h.SetupCertVaultEnvWithCA(t, port, caCertPEM)
	defer h.TeardownCertVaultEnv(t, port)

	clientCertPEM, clientKeyPEM := h.GenerateClientCert(t, caCertPEM, caKey, "agent-cert-lb-alt")

	status, body := h.VaultCertTransparentRequestViaLB(t, "GET",
		"secret/data/e2e/app-config", "e2e-cert-reader", clientCertPEM, clientKeyPEM)
	if status != 200 {
		t.Fatalf("expected 200, got %d: %s", status, string(body))
	}
}

// TestLBCertHeaderForwarding verifies that TLS client certificates presented
// to the LB are properly forwarded to Warden for transparent gateway auth.
// client TLS cert -> nginx validates against CA -> X-SSL-Client-Cert header
// -> Warden trusted_proxies allows Docker bridge CIDR -> implicit cert auth -> gateway.
func TestLBCertHeaderForwarding(t *testing.T) {
	h.SkipWithoutLB(t)

	port := h.GetLeaderPort(t)
	caCertPEM, caKey := h.LoadLBCA(t)
	h.SetupCertVaultEnvWithCA(t, port, caCertPEM)
	defer h.TeardownCertVaultEnv(t, port)

	clientCertPEM, clientKeyPEM := h.GenerateClientCert(t, caCertPEM, caKey, "agent-cert-lb-fwd")

	// Transparent gateway through LB — exercises the full trusted_proxies + TLS forwarding path
	status, body := h.VaultCertTransparentRequestViaLB(t, "GET",
		"secret/data/e2e/app-config", "e2e-cert-reader", clientCertPEM, clientKeyPEM)
	if status != 200 {
		t.Fatalf("cert transparent gateway through LB failed (status %d): %s — "+
			"this may indicate trusted_proxies doesn't include Docker bridge CIDR",
			status, string(body))
	}
}

// TestLBCertInXFCCNotRead verifies that Warden reads only the header the
// listener names for nginx, X-SSL-Client-Cert, which nginx sets from the
// handshake. nginx passes a client's own X-Forwarded-Client-Cert on, and
// Warden removes it unread: the handshake certificate decides the role, and a
// certificate in X-Forwarded-Client-Cert alone is no credential.
func TestLBCertInXFCCNotRead(t *testing.T) {
	h.SkipWithoutLB(t)

	port := h.GetLeaderPort(t)
	caCertPEM, caKey := h.LoadLBCA(t)
	h.SetupCertVaultEnvWithCA(t, port, caCertPEM)
	defer h.TeardownCertVaultEnv(t, port)

	// The role is granted to agent-* certificates; both come from the CA
	// nginx and the cert mount trust.
	grantedPEM, grantedKey := h.GenerateClientCert(t, caCertPEM, caKey, "agent-cert-lb-xfcc")
	otherPEM, otherKey := h.GenerateClientCert(t, caCertPEM, caKey, "lb-not-granted")
	granted := h.ClientTLSCert(t, grantedPEM, grantedKey)
	other := h.ClientTLSCert(t, otherPEM, otherKey)
	u := h.LBNodeURL() + "/v1/vault-cert/role/" + h.CertReaderRole + "/gateway/v1/secret/data/e2e/app-config"
	xfcc := func(certPEM string) map[string]string {
		return map[string]string{"X-Forwarded-Client-Cert": h.BuildXFCCHeader(certPEM)}
	}

	status, body := h.DoLBRequest(t, "GET", u, xfcc(otherPEM), "", &granted)
	if status != 200 {
		t.Fatalf("granted handshake certificate with another in XFCC: expected 200, got %d: %s", status, body)
	}
	status, body = h.DoLBRequest(t, "GET", u, xfcc(grantedPEM), "", &other)
	if status != 403 {
		t.Fatalf("handshake certificate not granted, a granted one in XFCC: expected 403, got %d: %s", status, body)
	}
	status, body = h.DoLBRequest(t, "GET", u, xfcc(grantedPEM), "", nil)
	if status != 401 {
		t.Fatalf("a granted certificate in XFCC alone: expected 401, got %d: %s", status, body)
	}
}

// TestLBKeyProofOnlyCertRefused verifies that a certificate the load balancer
// forwards in a header is not granted a key_proof_only role: nginx did the
// handshake, not Warden. The flag takes effect on the next request.
func TestLBKeyProofOnlyCertRefused(t *testing.T) {
	h.SkipWithoutLB(t)

	port := h.GetLeaderPort(t)
	caCertPEM, caKey := h.LoadLBCA(t)
	h.SetupCertVaultEnvWithCA(t, port, caCertPEM)
	defer h.TeardownCertVaultEnv(t, port)

	clientCertPEM, clientKeyPEM := h.GenerateClientCert(t, caCertPEM, caKey, "agent-cert-lb-proof")

	status, body := h.VaultCertTransparentRequestViaLB(t, "GET",
		"secret/data/e2e/app-config", h.CertReaderRole, clientCertPEM, clientKeyPEM)
	if status != 200 {
		t.Fatalf("expected 200 before the flag, got %d: %s", status, string(body))
	}

	h.MustNS(t, port, "", "PUT", "sys/roles/"+h.CertReaderRole, `{"key_proof_only":true}`)
	status, body = h.VaultCertTransparentRequestViaLB(t, "GET",
		"secret/data/e2e/app-config", h.CertReaderRole, clientCertPEM, clientKeyPEM)
	if status != 403 {
		t.Fatalf("expected 403 with the flag, got %d: %s", status, string(body))
	}
}

// TestLBKeyProofOnlyJWTRefused verifies that a JWT, a bearer credential, is not
// granted a key_proof_only role.
func TestLBKeyProofOnlyJWTRefused(t *testing.T) {
	h.SkipWithoutLB(t)

	port := h.GetLeaderPort(t)
	role := h.UniqueMount("e2e-lb-key-proof")
	h.GrantRole(t, port, "auth/jwt/", role, h.Role{
		Policies:     []string{"vault-gateway-access"},
		CredSpec:     "vault-token-reader",
		ProviderPath: "vault/",
	}, nil)
	t.Cleanup(func() { h.RevokeRoleBestEffort(port, "auth/jwt/", role) })

	jwt := h.GetDefaultJWT(t)
	status, body := h.VaultTransparentRequestViaLB(t, "GET", "secret/data/e2e/app-config", role, jwt)
	if status != 200 {
		t.Fatalf("expected 200 before the flag, got %d: %s", status, string(body))
	}

	h.MustNS(t, port, "", "PUT", "sys/roles/"+role, `{"key_proof_only":true}`)
	status, body = h.VaultTransparentRequestViaLB(t, "GET", "secret/data/e2e/app-config", role, jwt)
	if status != 403 {
		t.Fatalf("expected 403 with the flag, got %d: %s", status, string(body))
	}
}

// TestLBConcurrentJWTTransparent verifies that multiple concurrent JWT
// transparent requests through the load balancer all succeed.
func TestLBConcurrentJWTTransparent(t *testing.T) {
	h.SkipWithoutLB(t)

	jwt := h.GetDefaultJWT(t)

	const n = 10
	var wg sync.WaitGroup
	results := make([]int, n)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			status, _ := h.VaultTransparentRequestViaLB(t, "GET",
				"secret/data/e2e/app-config", "e2e-reader", jwt)
			results[idx] = status
		}(i)
	}
	wg.Wait()

	for i, status := range results {
		if status != 200 {
			t.Fatalf("request %d: expected 200, got %d", i, status)
		}
	}
}

// TestLBHealthRouting verifies that the LB routes to healthy nodes even when
// one node is temporarily unreachable. We test this by killing a standby node,
// sending requests through the LB, and verifying they still succeed (routed to
// remaining healthy nodes).
func TestLBHealthRouting(t *testing.T) {
	h.SkipWithoutLB(t)

	// Find a standby to kill
	standbyPort := h.GetStandbyPort(t)
	nodeNum := h.NodeNumberForPort(standbyPort)

	// Kill the standby
	h.KillNode(t, nodeNum, "TERM")
	defer func() {
		h.RestartNode(t, nodeNum)
		h.WaitForCluster(t, 30, 1e9) // 1s delay
	}()

	// Wait a moment for the node to go down
	h.WaitForNodeStatus(t, standbyPort, 0, 10, 500e6) // expect unreachable (status 0)

	// Requests through LB should still succeed (routed to healthy nodes)
	jwt := h.GetDefaultJWT(t)
	status, body := h.VaultTransparentRequestViaLB(t, "GET",
		"secret/data/e2e/app-config", "e2e-reader", jwt)
	if status != 200 {
		t.Fatalf("expected 200 through LB with one node down, got %d: %s", status, string(body))
	}
}
