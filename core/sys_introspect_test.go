// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logical"
)

// mintK8sJWT returns a well-formed (but unsigned) JWT with the given payload.
func mintK8sJWT(payloadJSON string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	signature := base64.RawURLEncoding.EncodeToString([]byte("not-a-real-signature"))
	return header + "." + payload + "." + signature
}

// Discovery needs a credential to present, and never looks at it: any bearer
// or a forwarded client certificate will do; the target mounts decide.
func TestHasDiscoveryCredential(t *testing.T) {
	withAuth := func(v string) *logical.Request {
		httpReq := httptest.NewRequest(http.MethodGet, "/x", nil)
		if v != "" {
			httpReq.Header.Set("Authorization", v)
		}
		return &logical.Request{HTTPRequest: httpReq}
	}
	assert.False(t, hasDiscoveryCredential(&logical.Request{}), "no HTTP request")
	assert.False(t, hasDiscoveryCredential(withAuth("")), "no Authorization")
	assert.False(t, hasDiscoveryCredential(withAuth("Basic dXNlcjpwYXNz")), "not a bearer")
	assert.False(t, hasDiscoveryCredential(withAuth("Bearer ")), "an empty bearer")
	assert.True(t, hasDiscoveryCredential(withAuth("Bearer opaque")), "any bearer, JWT-shaped or not")
	assert.True(t, hasDiscoveryCredential(withAuth("Bearer "+mintK8sJWT(`{"sub":"system:serviceaccount:default:app"}`))))

	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "c"}}
	req := withAuth("")
	req.HTTPRequest = req.HTTPRequest.WithContext(listener.WithForwardedClientCert(req.HTTPRequest.Context(), cert))
	assert.True(t, hasDiscoveryCredential(req), "a forwarded client certificate")
}

// introspectSelfAs reads sys/introspect/self through the request path, in the
// env's namespace, with req's HTTP request.
func (e *discEnv) introspectSelfAs(req *logical.Request) (*logical.Response, error) {
	return e.c.HandleRequest(context.Background(), &logical.Request{
		Operation:   logical.ReadOperation,
		Path:        e.ns.Path + "sys/introspect/self",
		HTTPRequest: req.HTTPRequest,
	})
}

// introspectSelf is introspectSelfAs, which must succeed, and its data.
func (e *discEnv) introspectSelf(req *logical.Request) map[string]any {
	e.t.Helper()
	resp, err := e.introspectSelfAs(req)
	require.NoError(e.t, err)
	require.NotNil(e.t, resp)
	require.NoError(e.t, resp.Err)
	return resp.Data
}

// sys/introspect/self tells a raw credential who it is: its type, namespace,
// principal and kind, and whether a role it names is granted, judged here
// since the role-less leg ignores the selection. Its discovery is the leg's,
// one admission, and it names no group, fact or auth mount.
func TestIntrospectSelf_RawJWT(t *testing.T) {
	e := newDiscEnv(t, "", "")
	m := e.mountAuth("jwt/")
	e.provider("vault", "vault/", "auth/jwt/")
	e.role("deploy", "vault/", "")
	e.group("deployers", []string{"deploy"}, time.Time{}, discRule([]string{"auth/jwt/"}, "acme/*"))

	req := bearerRequest("eyJ.any.token")
	req.HTTPRequest.Header.Set("X-Warden-Role", "deploy")
	data := e.introspectSelf(req)
	assert.Equal(t, "jwt", data["credential"])
	assert.Equal(t, "", data["namespace"])
	assert.Equal(t, "agent-1", data["principal"])
	assert.Equal(t, logical.EntityKindAgent, data["kind"])
	assert.Nil(t, data["entity"], "nothing claims the native identity")
	assert.Equal(t, map[string]any{"name": "deploy", "granted": true}, data["role"])
	assert.NotContains(t, data, "expires_at", "a ticket's alone")
	assert.NotContains(t, data, "key_bound", "a ticket's alone")
	assert.Equal(t, int64(1), m.admits.Load(), "the leg and the handler share one admission")

	raw, err := json.Marshal(data)
	require.NoError(t, err)
	for _, never := range []string{"deployers", "jwt/", "auth/", "acme/infra", "repo"} {
		assert.NotContains(t, string(raw), never, "names no group, mount or fact")
	}

	req.HTTPRequest.Header.Set("X-Warden-Role", "ghost")
	assert.Equal(t, map[string]any{"name": "ghost", "granted": false}, e.introspectSelf(req)["role"])
	req.HTTPRequest.Header.Del("X-Warden-Role")
	assert.NotContains(t, e.introspectSelf(req), "role", "no role named, none judged")
}

// A role not granted while a mount could not decide is undecided, not refused:
// the mount that failed may be the one granting it. Which mount stays unsaid.
func TestIntrospectSelf_RoleUndecided(t *testing.T) {
	e := newDiscEnv(t, "", "")
	e.mountAuth("jwt/")
	e.mountAuth("jwt-b/").err = errors.New("storage unavailable")
	e.provider("vault", "vault/", "auth/jwt/")
	e.provider("github", "gh/", "auth/jwt-b/")
	e.role("r-vault", "vault/", "")
	e.role("r-gh", "gh/", "")
	e.group("all", []string{"r-vault", "r-gh"}, time.Time{}, discRule([]string{"auth/jwt/", "auth/jwt-b/"}))

	req := bearerRequest("eyJ.any.token")
	req.HTTPRequest.Header.Set("X-Warden-Role", "r-gh")
	data := e.introspectSelf(req)
	assert.Equal(t, map[string]any{"name": "r-gh", "granted": false, "undecided": true}, data["role"])
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "jwt-b", "the failed mount is not named")

	req.HTTPRequest.Header.Set("X-Warden-Role", "r-vault")
	assert.Equal(t, map[string]any{"name": "r-vault", "granted": true}, e.introspectSelf(req)["role"])
}

// A certificate is told apart by the format of the mount that admitted it.
func TestIntrospectSelf_Certificate(t *testing.T) {
	e := newDiscEnv(t, "", "auth/cert/")
	e.stub.nextFormat = logical.CredentialFormatCert
	e.mountAuth("cert/").needCert = true
	assert.Equal(t, "certificate", e.introspectSelf(forwardedCertRequest(""))["credential"])
}

// The entity that claims the native identity is named, with its state and
// whether it is governed.
func TestIntrospectSelf_ClaimedEntity(t *testing.T) {
	e := newDiscEnv(t, "", "auth/jwt/")
	m := e.mountAuth("jwt/")
	n := testNaming(t, "", map[string]string{"repository": "repo"})
	n.AliasSource = "sub"
	m.mf.Publish(n)
	accessor := e.c.router.MatchingMountEntry(e.ctx, "auth/jwt/").Accessor
	require.NoError(t, e.c.identityStore.CreateEntity(e.ctx, &logical.Entity{
		Name: "deployer", Description: "Deploys acme/infra",
		Aliases: []logical.EntityAlias{{MountAccessor: accessor, Name: "agent-1"}},
	}))
	sponsorAccepted(t, e.c, e.ctx, "deployer", "leads")
	en, _, err := e.c.identityStore.GetEntity(e.ctx, "deployer")
	require.NoError(t, err)

	data := e.introspectSelf(bearerRequest("eyJ.any.token"))
	assert.Equal(t, "agent-1", data["native_identity"])
	assert.Equal(t, map[string]any{
		"name": "deployer", "id": en.ID, "state": string(logical.EntityStateActive), "governed": true,
	}, data["entity"])
}

// The namespace is the credential's, where its roles are granted: an agent of
// root asking from acme/ through X-Warden-Auth-Namespace is root's.
func TestIntrospectSelf_AuthNamespace(t *testing.T) {
	e := newAuthNSEnv(t)
	resp, _ := e.do(logical.ReadOperation, "acme/sys/introspect/self", map[string]string{"X-Warden-Auth-Namespace": "/"})
	require.NotNil(t, resp)
	require.NoError(t, resp.Err)
	assert.Equal(t, "", resp.Data["namespace"], "root's, not the request's acme/")
	assert.Equal(t, "terraform", resp.Data["principal"])
	assert.Equal(t, map[string]any{"name": "warden-admin", "granted": true}, resp.Data["role"])
}

// A ticket is the human it was issued to, with its expiry and whether it is
// bound to a key; a role a group grants the human is granted, another isn't.
func TestIntrospectSelf_Ticket(t *testing.T) {
	e := newTicketRequestEnv(t)

	resp, _, err := e.do("sys/introspect/self", map[string]string{
		logical.HeaderWardenToken: e.value, "X-Warden-Role": "operator",
	})
	require.NoError(t, err)
	require.NoError(t, resp.Err)
	assert.Equal(t, "ticket", resp.Data["credential"])
	assert.Equal(t, logical.EntityKindHuman, resp.Data["kind"])
	assert.NotEmpty(t, resp.Data["principal"])
	assert.Equal(t, false, resp.Data["key_bound"])
	expires, err := time.Parse(time.RFC3339, resp.Data["expires_at"].(string))
	require.NoError(t, err)
	assert.True(t, expires.After(time.Now()))
	assert.Equal(t, map[string]any{"name": "operator", "granted": true}, resp.Data["role"])

	resp, _, err = e.do("sys/introspect/self", map[string]string{
		logical.HeaderWardenToken: e.value, "X-Warden-Role": "auditor",
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"name": "auditor", "granted": false}, resp.Data["role"])

	resp, _, err = e.doProved("sys/introspect/self", nil)
	require.NoError(t, err)
	require.NoError(t, resp.Err)
	assert.Equal(t, true, resp.Data["key_bound"])
}

// No credential is a 401, before any admission.
func TestIntrospectSelf_NoCredential(t *testing.T) {
	e := newDiscEnv(t, "", "")
	m := e.mountAuth("jwt/")
	resp, err := e.introspectSelfAs(bearerRequest(""))
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Zero(t, m.admits.Load())
}
