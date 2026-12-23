//go:build e2e

package helpers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

// platformAudience is who the platform's token is for: the dev server.
const platformAudience = "http://127.0.0.1:8200"

// VaultRoot makes a request to the dev server as root and fails the test
// unless it succeeds.
func VaultRoot(t *testing.T, method, path string, body any) []byte {
	t.Helper()
	payload := ""
	if body != nil {
		payload = JSON(t, body)
	}
	status, resp := VaultDirectRequest(t, method, path, payload)
	require.True(t, status >= 200 && status <= 299, "%s %s: %d: %s", method, path, status, resp)
	return resp
}

// VaultPlatform is a platform the test plays, whose tokens the dev server
// accepts at an auth mount of its own: what a custodian signs in with.
type VaultPlatform struct {
	t         *testing.T
	mount     string
	tokenFile string
}

// NewVaultPlatform makes the auth mount, which goes with the test, and the file
// with the platform's token for a node.
func NewVaultPlatform(t *testing.T, mount string) *VaultPlatform {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	FreshVaultMount(t, "sys/auth/"+mount, "jwt")
	VaultRoot(t, "POST", "auth/"+mount+"/config", map[string]any{
		"jwt_validation_pubkeys": []string{string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))},
	})

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	require.NoError(t, err)
	token, err := josejwt.Signed(signer).Claims(josejwt.Claims{
		Subject: "warden", Audience: josejwt.Audience{platformAudience},
		IssuedAt: josejwt.NewNumericDate(time.Now()), Expiry: josejwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).Serialize()
	require.NoError(t, err)
	p := &VaultPlatform{t: t, mount: mount, tokenFile: filepath.Join(t.TempDir(), "token")}
	require.NoError(t, os.WriteFile(p.tokenFile, []byte(token), 0o600))
	return p
}

// FreshVaultMount mounts an engine or an auth method of that type at path,
// "sys/mounts/<mount>" or "sys/auth/<mount>", in place of an earlier run's, and
// takes it away with the test.
func FreshVaultMount(t *testing.T, path, typ string) {
	t.Helper()
	VaultDirectRequest(t, "DELETE", path, "")
	t.Cleanup(func() { VaultDirectRequest(t, "DELETE", path, "") })
	VaultRoot(t, "POST", path, map[string]any{"type": typ})
}

// Role makes a role of the auth mount, or changes it: a node that signs in as
// it gets a token that lives for ttl and does what policy says.
func (p *VaultPlatform) Role(name, policy, ttl string) {
	p.t.Helper()
	VaultRoot(p.t, "PUT", "sys/policies/acl/"+name, map[string]any{"policy": policy})
	VaultRoot(p.t, "POST", "auth/"+p.mount+"/role/"+name, map[string]any{
		"role_type": "jwt", "user_claim": "sub", "bound_audiences": []string{platformAudience}, "bound_subject": "warden",
		"token_policies": []string{name}, "token_no_default_policy": false, "token_ttl": ttl,
	})
}

// Custodian is the custodian block that signs in with the platform's token, and
// holds badges.
func (p *VaultPlatform) Custodian(badges string) string {
	return fmt.Sprintf(`custodian "vault" {
  auth_method = "token_file"
  address     = %q
  auth_mount  = %q
  audience    = %[1]q
  token_file  = %[3]q

%[4]s
}
`, platformAudience, p.mount, p.tokenFile, badges)
}

// Login signs in as role, as a node does, and returns the token.
func (p *VaultPlatform) Login(role string) string {
	p.t.Helper()
	jwt, err := os.ReadFile(p.tokenFile)
	require.NoError(p.t, err)
	status, body := DoRequest(p.t, "POST", platformAudience+"/v1/auth/"+p.mount+"/login", nil,
		JSON(p.t, map[string]string{"role": role, "jwt": string(jwt)}))
	require.Equal(p.t, http.StatusOK, status, "sign in as %s: %s", role, body)
	return JSONString(p.t, body, "auth.client_token")
}

// LiveTokens is how many tokens issued to role are valid now.
func (p *VaultPlatform) LiveTokens(role string) int {
	p.t.Helper()
	list, _ := JSONPath(ParseJSON(p.t, VaultRoot(p.t, "LIST", "auth/token/accessors", nil)), "data.keys").([]any)
	n := 0
	for _, accessor := range list {
		status, body := VaultDirectRequest(p.t, "POST", "auth/token/lookup-accessor", JSON(p.t, map[string]any{"accessor": accessor}))
		if status != http.StatusOK { // it has just expired
			continue
		}
		token := ParseJSON(p.t, body)
		path, _ := JSONPath(token, "data.path").(string)
		as, _ := JSONPath(token, "data.meta.role").(string)
		if strings.Trim(path, "/") == "auth/"+p.mount+"/login" && as == role {
			n++
		}
	}
	return n
}
