//go:build e2e

// Package helpers provides shared utilities for e2e tests.
package helpers

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stephnangue/warden/audit"
)

// Node ports for the 3-node cluster.
var NodePorts = []int{8500, 8510, 8520}

// E2EDir returns the absolute path to the e2e/ directory.
func E2EDir() string {
	// Walk up from the test binary to find the e2e directory.
	// Tests run from their own package dir (e2e/cluster/, e2e/vault/, etc.)
	wd, _ := os.Getwd()
	for d := wd; d != "/"; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "e2e", "setup.sh")); err == nil {
			return filepath.Join(d, "e2e")
		}
		// Also check if we're inside e2e/ already
		if _, err := os.Stat(filepath.Join(d, "setup.sh")); err == nil {
			return d
		}
	}
	// Fallback: assume we're in a subdir of e2e/
	return filepath.Join(wd, "..")
}

// The e2e operator. The cluster initializes from a bootstrap block
// (setup.sh) and mints no root token: its operator is a client certificate,
// CN e2e-operator, issued by the e2e client CA, which the block's cert mount
// auth/e2e-operator/ trusts and its group e2e-operator grants warden-root
// until a date six days after setup (warden-root's cap is seven).
// teardown.sh, then setup.sh, renews it.
const (
	// OperatorRole is the role the operator acts under.
	OperatorRole = "warden-root"
	// OperatorMount is the cert mount the bootstrap block declares for the
	// operator, and root's auto_auth_path.
	OperatorMount = "auth/e2e-operator/"
	// operatorHeader marks a request DoRequest and TryRequest send as the
	// operator (OperatorHeaders). It never goes out.
	operatorHeader = "X-E2e-Operator"
)

// OperatorCertFiles returns the e2e operator's certificate and key files.
func OperatorCertFiles() (cert, key string) {
	d := filepath.Join(E2EDir(), ".certs")
	return filepath.Join(d, "operator.crt"), filepath.Join(d, "operator.key")
}

// RenderedConfigsDir is where setup.sh writes the nodes' configs, each the
// tracked e2e/configs/node<N>.hcl plus the bootstrap block, with the
// operator group's date and the CA's absolute path: a node starts from it,
// and a helper that changes a node's config edits it there.
func RenderedConfigsDir() string { return filepath.Join(E2EDir(), ".configs") }

// operatorValidUntilFile holds the operator group's valid_until, as setup.sh
// declared it.
func operatorValidUntilFile() string {
	return filepath.Join(RenderedConfigsDir(), "operator-valid-until")
}

// errOperatorExpired names the cause of the 403 every operator request gets
// once the group's date has passed.
var errOperatorExpired = fmt.Errorf("the e2e operator's group has expired; run teardown.sh, then setup.sh")

// operatorExpired reports whether the operator group's date has passed.
func operatorExpired() bool {
	b, err := os.ReadFile(operatorValidUntilFile())
	if err != nil {
		return false
	}
	until, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	return err == nil && time.Now().After(until)
}

// operatorCert loads the operator's certificate once.
var operatorCert = sync.OnceValues(func() (tls.Certificate, error) {
	cert, key := OperatorCertFiles()
	return tls.LoadX509KeyPair(cert, key)
})

// OperatorHeaders returns headers that make DoRequest and TryRequest send a
// request as the e2e operator: over the node's direct listener (DirectPort),
// where the handshake's certificate proves its key, with the operator's
// certificate, under warden-root, authenticated in the root namespace
// whatever namespace the request names. extra is merged over them.
func OperatorHeaders(extra map[string]string) map[string]string {
	h := map[string]string{
		operatorHeader:            "1",
		"X-Warden-Role":           OperatorRole,
		"X-Warden-Auth-Namespace": "/",
	}
	for k, v := range extra {
		h[k] = v
	}
	return h
}

// OperatorCLIEnv is the environment that makes the warden CLI act as the e2e
// operator. The CLI helpers point it at the direct listener.
func OperatorCLIEnv() map[string]string {
	cert, key := OperatorCertFiles()
	return map[string]string{
		"WARDEN_CLIENT_CERT":    cert,
		"WARDEN_CLIENT_KEY":     key,
		"WARDEN_ROLE":           OperatorRole,
		"WARDEN_AUTH_NAMESPACE": "/",
		"WARDEN_TOKEN":          "",
	}
}

// directURL returns rawURL with a node's API port replaced by its direct
// listener's; any other URL as it is.
func directURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() != "127.0.0.1" {
		return rawURL
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return rawURL
	}
	for _, p := range NodePorts {
		if p == port {
			u.Host = fmt.Sprintf("127.0.0.1:%d", DirectPort(port))
			return u.String()
		}
	}
	return rawURL
}

// NodeURL returns the base URL for a given port (HTTPS, self-signed cert).
func NodeURL(port int) string {
	return fmt.Sprintf("https://127.0.0.1:%d", port)
}

// DirectPort is the port of the second listener of the node whose API port
// is port (e2e/configs/node*.hcl). It has no trusted_proxies, so a client
// certificate from the TLS handshake proves its key there; on the first,
// which trusts 127.0.0.1, one only names the client.
func DirectPort(port int) int { return port + 3 }

// --- HTTP Helpers ---

// applyHeaders copies a header map onto req.
//
// A "Host" entry is applied to req.Host rather than to the header map. net/http
// reads the Host from that field and silently drops a "Host" header, so a caller
// asking for one would otherwise get no host and no error — the request would go
// out named after whatever the URL says. Honouring it is what lets a test present
// the foreign Host a real client sends: an Alicloud or AWS gateway request names
// its service host, and the provider resolves its target from exactly that.
//
// Every request builder in this package goes through here, so the trap cannot be
// reintroduced by adding another one.
func applyHeaders(req *http.Request, headers map[string]string) {
	for k, v := range headers {
		switch http.CanonicalHeaderKey(k) {
		case "Host":
			req.Host = v
		case operatorHeader:
			// The operator marker only tells doHTTP how to send; it never
			// goes out, whichever helper builds the request.
		default:
			req.Header.Set(k, v)
		}
	}
}

// DoRequest makes an HTTP request and returns status code and body.
// Fatals on connection errors — use TryRequest when the node may be down.
func DoRequest(t *testing.T, method, rawURL string, headers map[string]string, body string) (int, []byte) {
	t.Helper()
	status, respBody, err := doHTTP(method, rawURL, headers, body, requestTimeout)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	return status, respBody
}

// requestTimeout bounds a request the helpers send.
const requestTimeout = 30 * time.Second

// TryRequest makes an HTTP request, returning (0, nil) on connection errors
// instead of fataling. Use this when probing nodes that may be down.
func TryRequest(method, rawURL string, headers map[string]string, body string) (int, []byte) {
	return TryRequestWithin(requestTimeout, method, rawURL, headers, body)
}

// TryRequestWithin is TryRequest with the request bounded by timeout, which
// counts as a connection error. An expired operator is no connection error:
// every operator request would fail, so it panics, naming the cause, rather
// than pass for a node that is down.
func TryRequestWithin(timeout time.Duration, method, rawURL string, headers map[string]string, body string) (int, []byte) {
	status, respBody, err := doHTTP(method, rawURL, headers, body, timeout)
	if errors.Is(err, errOperatorExpired) {
		panic(err)
	}
	return status, respBody
}

func doHTTP(method, rawURL string, headers map[string]string, body string, timeout time.Duration) (int, []byte, error) {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}

	operator := headers[operatorHeader] != ""
	if operator {
		if operatorExpired() {
			return 0, nil, errOperatorExpired
		}
		rawURL = directURL(rawURL)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	applyHeaders(req, headers)
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	signBoundTicket(req)

	tlsConfig := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // self-signed e2e cert
	if operator {
		cert, err := operatorCert()
		if err != nil {
			return 0, nil, fmt.Errorf("the e2e operator's certificate (run setup.sh): %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, respBody, nil
}

// APIRequest makes an API request as the e2e operator (OperatorHeaders).
func APIRequest(t *testing.T, method, path string, port int, body string) (int, []byte) {
	t.Helper()
	u := fmt.Sprintf("%s/v1/%s", NodeURL(port), path)
	return DoRequest(t, method, u, OperatorHeaders(nil), body)
}

// NSAPIRequest makes a namespace-scoped API request as the e2e operator, who
// authenticates in the root namespace.
func NSAPIRequest(t *testing.T, method, path, namespace string, port int, body string) (int, []byte) {
	t.Helper()
	u := fmt.Sprintf("%s/v1/%s", NodeURL(port), path)
	return DoRequest(t, method, u, OperatorHeaders(map[string]string{"X-Warden-Namespace": namespace}), body)
}

// --- JSON Helpers ---

// ParseJSON unmarshals JSON body into a map.
func ParseJSON(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("failed to parse JSON: %v\nbody: %s", err, string(body))
	}
	return result
}

// JSONPath extracts a value from nested JSON using dot-separated path.
// Example: JSONPath(data, "data.path") navigates data["data"]["path"].
func JSONPath(data map[string]interface{}, path string) interface{} {
	parts := strings.Split(path, ".")
	var current interface{} = data
	for _, part := range parts {
		m, ok := current.(map[string]interface{})
		if !ok {
			return nil
		}
		current = m[part]
	}
	return current
}

// JSONString extracts a string value from nested JSON.
func JSONString(t *testing.T, body []byte, path string) string {
	t.Helper()
	data := ParseJSON(t, body)
	val := JSONPath(data, path)
	if val == nil {
		t.Fatalf("JSON path %q not found in: %s", path, string(body))
	}
	s, ok := val.(string)
	if !ok {
		t.Fatalf("JSON path %q is not a string: %v", path, val)
	}
	return s
}

// JSONBool extracts a bool value from nested JSON.
func JSONBool(t *testing.T, body []byte, path string) bool {
	t.Helper()
	data := ParseJSON(t, body)
	val := JSONPath(data, path)
	if val == nil {
		t.Fatalf("JSON path %q not found in: %s", path, string(body))
	}
	b, ok := val.(bool)
	if !ok {
		t.Fatalf("JSON path %q is not a bool: %v", path, val)
	}
	return b
}

// --- Cluster Helpers ---

// GetLeaderPort finds the leader node and returns its port.
func GetLeaderPort(t *testing.T) int {
	t.Helper()
	for _, port := range NodePorts {
		status, _ := TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", NodeURL(port)), nil, "")
		if status == 200 {
			return port
		}
	}
	t.Fatal("no leader found")
	return 0
}

// GetStandbyPort finds a standby node and returns its port.
func GetStandbyPort(t *testing.T) int {
	t.Helper()
	for _, port := range NodePorts {
		status, _ := TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", NodeURL(port)), nil, "")
		if status == 429 {
			return port
		}
	}
	t.Fatal("no standby found")
	return 0
}

// NodeNumberForPort maps port to node number (8500→1, 8510→2, 8520→3).
func NodeNumberForPort(port int) int {
	return (port-8500)/10 + 1
}

// WaitForCluster polls until cluster is healthy (1 leader + 2 standbys).
func WaitForCluster(t *testing.T, maxAttempts int, delay time.Duration) {
	t.Helper()
	for i := 0; i < maxAttempts; i++ {
		leaders, standbys := 0, 0
		for _, port := range NodePorts {
			status, _ := TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", NodeURL(port)), nil, "")
			switch status {
			case 200:
				leaders++
			case 429:
				standbys++
			}
		}
		if leaders == 1 && standbys == 2 {
			return
		}
		time.Sleep(delay)
	}
	t.Fatal("cluster did not become healthy in time")
}

// WaitForLeader polls until a leader is found and returns its port.
func WaitForLeader(t *testing.T, maxAttempts int, delay time.Duration) int {
	t.Helper()
	for i := 0; i < maxAttempts; i++ {
		for _, port := range NodePorts {
			status, _ := TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", NodeURL(port)), nil, "")
			if status == 200 {
				return port
			}
		}
		time.Sleep(delay)
	}
	t.Fatal("no leader found in time")
	return 0
}

// WaitForNodeStatus polls a specific node until it reports the expected status.
func WaitForNodeStatus(t *testing.T, port int, expectedStatus int, maxAttempts int, delay time.Duration) {
	t.Helper()
	for i := 0; i < maxAttempts; i++ {
		status, _ := TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", NodeURL(port)), nil, "")
		if status == expectedStatus {
			return
		}
		time.Sleep(delay)
	}
	t.Fatalf("node on port %d did not reach status %d in time", port, expectedStatus)
}

// KillNode sends a signal to a Warden node.
func KillNode(t *testing.T, nodeNum int, signal string) {
	t.Helper()
	script := filepath.Join(E2EDir(), "tools", "kill_node.sh")
	out, err := runScript(script, fmt.Sprintf("%d", nodeNum), signal)
	if err != nil {
		t.Fatalf("kill_node.sh failed: %v\n%s", err, out)
	}
}

// RestartNode restarts a killed Warden node.
func RestartNode(t *testing.T, nodeNum int) {
	t.Helper()
	script := filepath.Join(E2EDir(), "tools", "restart_node.sh")
	out, err := runScript(script, fmt.Sprintf("%d", nodeNum))
	if err != nil {
		t.Fatalf("restart_node.sh failed: %v\n%s", err, out)
	}
}

// StepDown forces the leader on the given port to step down.
func StepDown(t *testing.T, port int) {
	t.Helper()
	script := filepath.Join(E2EDir(), "tools", "step_down.sh")
	out, err := runScript(script, fmt.Sprintf("%d", port))
	if err != nil {
		t.Fatalf("step_down.sh failed: %v\n%s", err, out)
	}
}

// AssertClusterHealthy runs the assert_cluster_healthy.sh script.
func AssertClusterHealthy(t *testing.T) {
	t.Helper()
	script := filepath.Join(E2EDir(), "tools", "assert_cluster_healthy.sh")
	out, err := runScript(script)
	if err != nil {
		t.Fatalf("cluster is not healthy: %v\n%s", err, out)
	}
}

// --- Auth Helpers ---

// HydraAudience is the audience every Hydra token the suites mint is issued
// for, and the bound_audiences of every auth mount that admits them: a mount
// that admits agents must bind one.
const HydraAudience = "warden-e2e"

// GetJWT obtains a JWT from Hydra via client_credentials grant, issued for
// HydraAudience.
func GetJWT(t *testing.T, clientID, clientSecret string) string {
	t.Helper()
	return GetJWTForAudience(t, clientID, clientSecret, HydraAudience)
}

// GetJWTForAudience is GetJWT issued for audience; an empty audience asks for
// none, and Hydra then issues a token whose aud is empty.
func GetJWTForAudience(t *testing.T, clientID, clientSecret, audience string) string {
	t.Helper()
	data := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"scope":         {"api:read api:write"},
	}
	if audience != "" {
		data.Set("audience", audience)
	}

	resp, err := http.PostForm("http://localhost:4444/oauth2/token", data)
	if err != nil {
		t.Fatalf("failed to get JWT from Hydra: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("failed to parse Hydra response: %v\n%s", err, string(body))
	}

	token, ok := result["access_token"].(string)
	if !ok || token == "" {
		t.Fatalf("no access_token in Hydra response: %s", string(body))
	}
	return token
}

// GetDefaultJWT obtains a JWT using the default e2e-agent client.
func GetDefaultJWT(t *testing.T) string {
	t.Helper()
	return GetJWT(t, "e2e-agent", "agent-secret")
}

// --- Vault Gateway Helpers ---

// VaultTransparentRequest makes a transparent Vault gateway request.
func VaultTransparentRequest(t *testing.T, method, vaultPath, role string, port int, jwt string) (int, []byte) {
	t.Helper()
	u := fmt.Sprintf("%s/v1/vault/role/%s/gateway/v1/%s", NodeURL(port), role, vaultPath)
	headers := map[string]string{"Authorization": "Bearer " + jwt}
	return DoRequest(t, method, u, headers, "")
}

// --- Namespace Vault Gateway Helpers ---

// NSVaultTransparentRequest makes a namespace-scoped transparent Vault gateway request.
func NSVaultTransparentRequest(t *testing.T, method, vaultPath, role, namespace string, port int, jwt string) (int, []byte) {
	t.Helper()
	u := fmt.Sprintf("%s/v1/vault/role/%s/gateway/v1/%s", NodeURL(port), role, vaultPath)
	headers := map[string]string{
		"Authorization":      "Bearer " + jwt,
		"X-Warden-Namespace": namespace,
	}
	return DoRequest(t, method, u, headers, "")
}

// NSVaultTransparentHeaderRequest makes a namespace-scoped transparent Vault gateway request
// using X-Warden-Role header instead of embedding the role in the URL path.
func NSVaultTransparentHeaderRequest(t *testing.T, method, vaultPath, role, namespace string, port int, jwt string) (int, []byte) {
	t.Helper()
	u := fmt.Sprintf("%s/v1/vault/gateway/v1/%s", NodeURL(port), vaultPath)
	headers := map[string]string{
		"Authorization":      "Bearer " + jwt,
		"X-Warden-Namespace": namespace,
		"X-Warden-Role":      role,
	}
	return DoRequest(t, method, u, headers, "")
}

// NSVaultTransparentRequestWithHeaderRole sends a path-routed transparent
// request that carries one role in the URL and a different role in the
// X-Warden-Role header. Used to verify header-overrides-URL precedence:
// after this change, the header wins.
func NSVaultTransparentRequestWithHeaderRole(t *testing.T, method, vaultPath, urlRole, headerRole, namespace string, port int, jwt string) (int, []byte) {
	t.Helper()
	u := fmt.Sprintf("%s/v1/vault/role/%s/gateway/v1/%s", NodeURL(port), urlRole, vaultPath)
	headers := map[string]string{
		"Authorization":      "Bearer " + jwt,
		"X-Warden-Namespace": namespace,
		"X-Warden-Role":      headerRole,
	}
	return DoRequest(t, method, u, headers, "")
}

// NSVaultTransparentProviderRequest makes a namespace-scoped transparent Vault
// gateway request using X-Warden-Provider for mount routing and X-Warden-Role
// for the role. The URL carries only the literal upstream Vault API path
// (e.g. v1/secret/data/foo), so the on-the-wire URL ends up /v1/v1/<vault-path>:
// the outer /v1/ is Warden's prefix, the inner v1/<...> is Vault's API path.
func NSVaultTransparentProviderRequest(t *testing.T, method, vaultPath, role, namespace string, port int, jwt string) (int, []byte) {
	t.Helper()
	u := fmt.Sprintf("%s/v1/v1/%s", NodeURL(port), vaultPath)
	headers := map[string]string{
		"Authorization":      "Bearer " + jwt,
		"X-Warden-Namespace": namespace,
		"X-Warden-Provider":  "vault",
		"X-Warden-Role":      role,
	}
	return DoRequest(t, method, u, headers, "")
}

// --- Namespace Setup/Teardown ---

const NSVaultNS = "e2e-ci-ns-gw"

// SetupNSVaultEnv creates a full vault provider environment in a namespace.
func SetupNSVaultEnv(t *testing.T, port int) {
	t.Helper()
	ns := NSVaultNS

	// Create namespace
	APIRequest(t, "POST", "sys/namespaces/"+ns, port, "")

	// Vault provider
	NSAPIRequest(t, "POST", "sys/providers/vault", ns, port, `{"type":"vault"}`)
	// One write: the provider refuses a config without auto_auth_path, and a
	// refused write applies nothing.
	NSAPIRequest(t, "PUT", "vault/config", ns, port,
		`{"vault_address":"http://127.0.0.1:8200","tls_skip_verify":true,"timeout":"30s","auto_auth_path":"auth/jwt/"}`)

	// Credential source
	NSAPIRequest(t, "POST", "sys/cred/sources/vault-e2e", ns, port,
		`{"type":"hvault","rotation_period":300,"config":{"vault_address":"http://127.0.0.1:8200","tls_skip_verify":true,"auth_method":"approle","role_id":"e2e-approle-role-id-1234","secret_id":"e2e-approle-secret-id-5678","approle_mount":"e2e_approle","role_name":"warden-e2e-role"}}`)

	// Credential spec
	NSAPIRequest(t, "POST", "sys/cred/specs/vault-token-reader", ns, port,
		`{"type":"vault_token","source":"vault-e2e","config":{"mint_method":"vault_token","token_role":"e2e-secrets-reader"}}`)

	// Policies
	NSAPIRequest(t, "POST", "sys/policies/cbp/vault-gateway-access", ns, port,
		`{"policy":"path \"vault/gateway*\" {\n  capabilities = [\"read\",\"create\",\"update\",\"delete\",\"list\"]\n}\npath \"vault/role/+/gateway*\" {\n  capabilities = [\"read\",\"create\",\"update\",\"delete\",\"list\"]\n}"}`)
	// JWT auth method
	NSAPIRequest(t, "POST", "sys/auth/jwt", ns, port, `{"type":"jwt"}`)
	NSAPIRequest(t, "PUT", "auth/jwt/config", ns, port,
		`{"oidc_discovery_url":"http://localhost:4444","bound_issuer":"http://localhost:4444","bound_audiences":["`+HydraAudience+`"]}`)

	// The role, granted to every agent the namespace's JWT mount admits.
	GrantRoleInNS(t, port, ns, "auth/jwt/", "e2e-reader",
		Role{Policies: []string{"vault-gateway-access"}, CredSpec: "vault-token-reader", ProviderPath: "vault/"}, nil)
}

// TeardownNSVaultEnv removes all resources created by SetupNSVaultEnv.
func TeardownNSVaultEnv(t *testing.T, port int) {
	t.Helper()
	ns := NSVaultNS

	NSAPIRequest(t, "DELETE", "sys/providers/vault", ns, port, "")
	NSAPIRequest(t, "DELETE", "sys/cred/specs/vault-token-reader", ns, port, "")
	NSAPIRequest(t, "DELETE", "sys/cred/sources/vault-e2e", ns, port, "")
	NSAPIRequest(t, "DELETE", "sys/auth/jwt", ns, port, "")
	NSAPIRequest(t, "DELETE", "sys/policies/cbp/vault-gateway-access", ns, port, "")
	time.Sleep(1 * time.Second)

	CleanupNamespaces(t, port, ns)
}

// CleanupNamespaces deletes namespaces in order (deepest first).
func CleanupNamespaces(t *testing.T, port int, paths ...string) {
	t.Helper()
	for _, p := range paths {
		APIRequest(t, "DELETE", "sys/namespaces/"+p, port, "")
		time.Sleep(1 * time.Second)
	}
}

// --- Extended Helpers ---

// GetBothStandbyPorts returns both standby ports.
func GetBothStandbyPorts(t *testing.T) (int, int) {
	t.Helper()
	var ports []int
	for _, port := range NodePorts {
		status, _ := TryRequest("GET", fmt.Sprintf("%s/v1/sys/health", NodeURL(port)), nil, "")
		if status == 429 {
			ports = append(ports, port)
		}
	}
	if len(ports) < 2 {
		t.Fatalf("expected 2 standbys, found %d", len(ports))
	}
	return ports[0], ports[1]
}

// PortForNode maps node number to port (1→8500, 2→8510, 3→8520).
func PortForNode(nodeNum int) int {
	return 8500 + (nodeNum-1)*10
}

// GetNodePID reads the PID file for a node.
func GetNodePID(t *testing.T, nodeNum int) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(E2EDir(), ".pids", fmt.Sprintf("node%d.pid", nodeNum)))
	if err != nil {
		t.Fatalf("failed to read PID for node %d: %v", nodeNum, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatalf("invalid PID for node %d: %v", nodeNum, err)
	}
	return pid
}

// SignalNode sends a Unix signal to a node process by PID.
func SignalNode(t *testing.T, nodeNum int, sig syscall.Signal) {
	t.Helper()
	pid := GetNodePID(t, nodeNum)
	if err := syscall.Kill(pid, sig); err != nil {
		t.Fatalf("failed to send signal %v to node %d (pid %d): %v", sig, nodeNum, pid, err)
	}
}

// ReadNodeLog reads the full log file for a node.
func ReadNodeLog(t *testing.T, nodeNum int) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(E2EDir(), ".logs", fmt.Sprintf("node%d.log", nodeNum)))
	if err != nil {
		t.Fatalf("failed to read log for node %d: %v", nodeNum, err)
	}
	return string(data)
}

// NodeLogSize returns the size of a node's log, so a test can read only what
// the node logs afterwards (NodeLogSince): a restarted node appends to it.
func NodeLogSize(t *testing.T, nodeNum int) int {
	t.Helper()
	return len(ReadNodeLog(t, nodeNum))
}

// ansiEscape matches the colour codes of the standard log format.
var ansiEscape = regexp.MustCompile("\x1b\\[[0-9;]*m")

// NodeLogSince returns the lines a node logged after its log had offset bytes
// (NodeLogSize), colour codes removed.
func NodeLogSince(t *testing.T, nodeNum, offset int) []string {
	t.Helper()
	log := ReadNodeLog(t, nodeNum)
	if offset > len(log) {
		offset = 0
	}
	return strings.Split(ansiEscape.ReplaceAllString(log[offset:], ""), "\n")
}

// GrepNodeLog checks if pattern appears in a node's log file.
func GrepNodeLog(t *testing.T, nodeNum int, pattern string) bool {
	t.Helper()
	log := ReadNodeLog(t, nodeNum)
	return strings.Contains(log, pattern)
}

// ReadAuditEntries parses the JSON file-audit-device log for a node
// (.logs/node{N}-audit.log — one LogEntry per line) and returns the entries
// whose raw line contains substr (all entries when substr is ""). Non-audit or
// partial lines are skipped, so it is safe to poll while the node is writing.
func ReadAuditEntries(t *testing.T, nodeNum int, substr string) []audit.LogEntry {
	t.Helper()
	return ReadAuditFile(t, filepath.Join(E2EDir(), ".logs", fmt.Sprintf("node%d-audit.log", nodeNum)), substr)
}

// ReadAuditFile parses the audit entries in the file at path whose line
// contains substr (every entry when substr is empty), or none if the file
// cannot be read.
func ReadAuditFile(t *testing.T, path, substr string) []audit.LogEntry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []audit.LogEntry
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || (substr != "" && !strings.Contains(line, substr)) {
			continue
		}
		var e audit.LogEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.Type != "" {
			out = append(out, e)
		}
	}
	return out
}

// AuditTokenHMACs maps the id of each assertion entry in a node's audit log
// whose line contains substr to the entry's token_hmac. A LogEntry holds no
// token, so the field is read from the line itself.
func AuditTokenHMACs(t *testing.T, nodeNum int, substr string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(E2EDir(), ".logs", fmt.Sprintf("node%d-audit.log", nodeNum)))
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, `"type":"assertion"`) || (substr != "" && !strings.Contains(line, substr)) {
			continue
		}
		var e struct {
			Assertion struct {
				ID        string `json:"id"`
				TokenHMAC string `json:"token_hmac"`
			} `json:"assertion"`
		}
		if json.Unmarshal([]byte(line), &e) == nil && e.Assertion.ID != "" {
			out[e.Assertion.ID] = e.Assertion.TokenHMAC
		}
	}
	return out
}

// AuditHash is what the audit device at path writes for input, from
// sys/audit-hash on the node at port.
func AuditHash(t *testing.T, port int, path, input string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"input": input})
	if err != nil {
		t.Fatalf("encode the audit-hash input: %v", err)
	}
	status, resp := APIRequest(t, "POST", "sys/audit-hash/"+path, port, string(body))
	if status != 200 {
		t.Fatalf("sys/audit-hash/%s (status %d): %s", path, status, resp)
	}
	return JSONString(t, resp, "data.hash")
}

// LoginJWT logs in with a JWT, returns (statusCode, wardenToken). A login
// admits the credential and selects no role: a request picks its role, and a
// group grants it.
func LoginJWT(t *testing.T, jwt string, port int) (int, string) {
	t.Helper()
	return loginJWTOnMount(t, "auth/jwt", jwt, port, nil)
}

func loginJWTOnMount(t *testing.T, mount, jwt string, port int, extraHeaders map[string]string) (int, string) {
	t.Helper()
	loginBody := fmt.Sprintf(`{"jwt":"%s"}`, jwt)
	headers := map[string]string{"Content-Type": "application/json"}
	for k, v := range extraHeaders {
		headers[k] = v
	}
	status, body := DoRequest(t, "POST",
		fmt.Sprintf("%s/v1/%s/login", NodeURL(port), mount),
		headers,
		loginBody,
	)
	if status != 200 && status != 201 {
		return status, ""
	}
	data := ParseJSON(t, body)
	token, _ := JSONPath(data, "data.data.token").(string)
	if token == "" {
		token, _ = JSONPath(data, "data.token_id").(string)
	}
	return status, token
}

// LoginJWTInNS logs in with a JWT in a namespace.
func LoginJWTInNS(t *testing.T, jwt, namespace string, port int) (int, string) {
	t.Helper()
	return loginJWTOnMount(t, "auth/jwt", jwt, port, map[string]string{
		"X-Warden-Namespace": namespace,
	})
}

// VaultDirectRequest makes a request directly to Vault (port 8200).
func VaultDirectRequest(t *testing.T, method, vaultPath, body string) (int, []byte) {
	t.Helper()
	u := fmt.Sprintf("http://127.0.0.1:8200/v1/%s", vaultPath)
	headers := map[string]string{"X-Vault-Token": "e2e-vault-root-token"}
	return DoRequest(t, method, u, headers, body)
}

// JSONFloat extracts a float64 from nested JSON.
func JSONFloat(t *testing.T, body []byte, path string) float64 {
	t.Helper()
	data := ParseJSON(t, body)
	val := JSONPath(data, path)
	if val == nil {
		t.Fatalf("JSON path %q not found in: %s", path, string(body))
	}
	f, ok := val.(float64)
	if !ok {
		t.Fatalf("JSON path %q is not a number: %v", path, val)
	}
	return f
}

// --- Load Balancer Helpers ---

// LBPort is the nginx load balancer port (HTTPS).
const LBPort = 8000

// LBNodeURL returns the base URL for the nginx load balancer.
func LBNodeURL() string {
	return fmt.Sprintf("https://127.0.0.1:%d", LBPort)
}

// LBAvailable checks if the nginx load balancer can actually proxy to the
// Warden cluster. We probe /v1/sys/health through the LB rather than the
// nginx-only /nginx-health endpoint, because nginx may be healthy while
// unable to reach the backend nodes (e.g., on Linux CI where nodes bind
// to 127.0.0.1 and host.docker.internal maps to the Docker bridge gateway).
func LBAvailable() bool {
	status, _, _ := doLBHTTP("GET", LBNodeURL()+"/v1/sys/health", nil, "", nil)
	// 200 = active leader, 429 = standby — both mean proxying works
	return status == 200 || status == 429
}

// SkipWithoutLB skips the test if the load balancer is not available.
func SkipWithoutLB(t *testing.T) {
	t.Helper()
	if !LBAvailable() {
		t.Skip("nginx load balancer not available (skipping LB test)")
	}
}

// doLBHTTP makes an HTTPS request through the LB with optional TLS client cert.
func doLBHTTP(method, rawURL string, headers map[string]string, body string, clientCert *tls.Certificate) (int, []byte, error) {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}

	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	applyHeaders(req, headers)
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	tlsConfig := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // self-signed e2e cert
	if clientCert != nil {
		tlsConfig.Certificates = []tls.Certificate{*clientCert}
	}

	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, respBody, nil
}

// DoLBRequest makes an HTTPS request through the LB. Fatals on connection errors.
func DoLBRequest(t *testing.T, method, rawURL string, headers map[string]string, body string, clientCert *tls.Certificate) (int, []byte) {
	t.Helper()
	status, respBody, err := doLBHTTP(method, rawURL, headers, body, clientCert)
	if err != nil {
		t.Fatalf("LB request failed: %v", err)
	}
	return status, respBody
}

// ClientTLSCert is the client certificate certPEM with its key keyPEM, for
// DoMTLSRequest to present in the TLS handshake: a certificate whose key the
// handshake proves.
func ClientTLSCert(t *testing.T, certPEM, keyPEM string) tls.Certificate {
	t.Helper()
	return parseTLSCert(t, certPEM, keyPEM)
}

// parseTLSCert parses PEM-encoded cert+key into a tls.Certificate.
func parseTLSCert(t *testing.T, certPEM, keyPEM string) tls.Certificate {
	t.Helper()
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("failed to parse TLS client cert: %v", err)
	}
	return cert
}

// VaultTransparentRequestViaLB makes a JWT transparent vault gateway request through the LB.
func VaultTransparentRequestViaLB(t *testing.T, method, vaultPath, role, jwt string) (int, []byte) {
	t.Helper()
	u := fmt.Sprintf("%s/v1/vault/role/%s/gateway/v1/%s", LBNodeURL(), role, vaultPath)
	headers := map[string]string{"Authorization": "Bearer " + jwt}
	return DoLBRequest(t, method, u, headers, "", nil)
}

// VaultCertTransparentRequestViaLB makes a cert transparent vault gateway request
// through the LB. The client presents its TLS certificate to nginx, which
// validates it against the LB CA and forwards it via X-SSL-Client-Cert.
func VaultCertTransparentRequestViaLB(t *testing.T, method, vaultPath, role, clientCertPEM, clientKeyPEM string) (int, []byte) {
	t.Helper()
	cert := parseTLSCert(t, clientCertPEM, clientKeyPEM)
	u := fmt.Sprintf("%s/v1/vault-cert/role/%s/gateway/v1/%s", LBNodeURL(), role, vaultPath)
	return DoLBRequest(t, method, u, nil, "", &cert)
}

// LoginJWTViaLB logs in with a JWT through the load balancer.
func LoginJWTViaLB(t *testing.T, jwt string) (int, string) {
	t.Helper()
	return loginJWTViaLBOnMount(t, "auth/jwt", jwt)
}

func loginJWTViaLBOnMount(t *testing.T, mount, jwt string) (int, string) {
	t.Helper()
	loginBody := fmt.Sprintf(`{"jwt":"%s"}`, jwt)
	status, body := DoLBRequest(t, "POST",
		fmt.Sprintf("%s/v1/%s/login", LBNodeURL(), mount),
		map[string]string{"Content-Type": "application/json"},
		loginBody, nil,
	)
	if status != 200 && status != 201 {
		return status, ""
	}
	data := ParseJSON(t, body)
	token, _ := JSONPath(data, "data.data.token").(string)
	if token == "" {
		token, _ = JSONPath(data, "data.token_id").(string)
	}
	return status, token
}

// CertLoginRequestViaLB performs a cert auth login through the load balancer.
// The client presents its TLS certificate to nginx for forwarding.
func CertLoginRequestViaLB(t *testing.T, clientCertPEM, clientKeyPEM string) (int, []byte) {
	t.Helper()
	return certLoginRequestViaLBOnMount(t, "auth/cert", clientCertPEM, clientKeyPEM)
}

// CertNTLoginRequestViaLB performs a cert auth login on auth/cert-nt/ through the LB.
func CertNTLoginRequestViaLB(t *testing.T, clientCertPEM, clientKeyPEM string) (int, []byte) {
	t.Helper()
	return certLoginRequestViaLBOnMount(t, "auth/cert-nt", clientCertPEM, clientKeyPEM)
}

func certLoginRequestViaLBOnMount(t *testing.T, mount, clientCertPEM, clientKeyPEM string) (int, []byte) {
	t.Helper()
	cert := parseTLSCert(t, clientCertPEM, clientKeyPEM)
	u := fmt.Sprintf("%s/v1/%s/login", LBNodeURL(), mount)
	headers := map[string]string{"Content-Type": "application/json"}
	return DoLBRequest(t, "POST", u, headers, "{}", &cert)
}

// --- LB Passthrough Helpers ---

// LBPassthroughPort is the nginx TLS passthrough port.
const LBPassthroughPort = 8001

// LBPassthroughURL returns the base URL for the nginx TLS passthrough port.
func LBPassthroughURL() string {
	return fmt.Sprintf("https://127.0.0.1:%d", LBPassthroughPort)
}

// LBPassthroughAvailable checks if the nginx TLS passthrough port can proxy to
// the Warden cluster. Uses InsecureSkipVerify since the TLS handshake goes
// end-to-end to Warden's self-signed cert.
func LBPassthroughAvailable() bool {
	status, _, _ := doLBHTTP("GET", LBPassthroughURL()+"/v1/sys/health", nil, "", nil)
	return status == 200 || status == 429
}

// SkipWithoutLBPassthrough skips the test if the LB passthrough port is not available.
func SkipWithoutLBPassthrough(t *testing.T) {
	t.Helper()
	if !LBPassthroughAvailable() {
		t.Skip("nginx LB passthrough port not available (skipping passthrough test)")
	}
}

// --- mTLS Helpers ---

// doMTLSHTTP makes an HTTPS request with a TLS client certificate.
// InsecureSkipVerify is used because Warden uses self-signed certs in e2e.
func doMTLSHTTP(method, rawURL string, headers map[string]string, body string, clientCert tls.Certificate) (int, []byte, error) {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}

	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	applyHeaders(req, headers)
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // self-signed e2e cert
		Certificates:       []tls.Certificate{clientCert},
	}
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, respBody, nil
}

// DoMTLSRequest makes an HTTPS request with a TLS client certificate.
// Fatals on connection errors.
func DoMTLSRequest(t *testing.T, method, rawURL string, headers map[string]string, body string, clientCert tls.Certificate) (int, []byte) {
	t.Helper()
	status, respBody, err := doMTLSHTTP(method, rawURL, headers, body, clientCert)
	if err != nil {
		t.Fatalf("mTLS request failed: %v", err)
	}
	return status, respBody
}

// --- Transparent Operations Helpers ---

// TransparentOpsRequest makes a transparent operations request using JWT implicit auth.
// The namespace must have auto_auth_path configured. Uses X-Warden-Role header.
func TransparentOpsRequest(t *testing.T, method, path string, port int, jwt, role string) (int, []byte) {
	t.Helper()
	u := fmt.Sprintf("%s/v1/%s", NodeURL(port), path)
	headers := map[string]string{
		"Authorization": "Bearer " + jwt,
		"X-Warden-Role": role,
	}
	return DoRequest(t, method, u, headers, "")
}

// TransparentOpsRequestNoRole makes a transparent operations request using
// JWT implicit auth without selecting a role.
func TransparentOpsRequestNoRole(t *testing.T, method, path string, port int, jwt string) (int, []byte) {
	t.Helper()
	u := fmt.Sprintf("%s/v1/%s", NodeURL(port), path)
	headers := map[string]string{
		"Authorization": "Bearer " + jwt,
	}
	return DoRequest(t, method, u, headers, "")
}
