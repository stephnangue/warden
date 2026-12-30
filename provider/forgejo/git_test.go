package forgejo

import (
	"encoding/base64"
	"net/http/httptest"
	"testing"

	"github.com/stephnangue/warden/core"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/githttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const forgejoURL = "https://git.example.com"

// Git goes to the root the REST API is under, and is sent with the Git body cap.
func TestSpec_ResolveUpstream(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/forgejo/gateway/acme/widgets.git/git-upload-pack", nil)
	d, ok := Spec.ResolveUpstream(r, forgejoURL+"/forge", map[string]any{})
	require.True(t, ok)
	assert.Equal(t, forgejoURL+"/forge", d.UpstreamURL)
	assert.Equal(t, githttp.DefaultMaxBodySize, d.MaxBodySize)
	assert.True(t, d.BypassBodyParsing)

	d, ok = Spec.ResolveUpstream(r, forgejoURL, map[string]any{"git_max_body_size": int64(5 << 20)})
	require.True(t, ok)
	assert.Equal(t, int64(5<<20), d.MaxBodySize)

	r = httptest.NewRequest("GET", "/v1/forgejo/gateway/api/v1/repos/acme/widgets", nil)
	_, ok = Spec.ResolveUpstream(r, forgejoURL, map[string]any{})
	assert.False(t, ok, "a REST path takes the mount's own settings")
}

// Git carries the role in the Basic username, and its first request, sent with
// no credential, goes through for Forgejo to challenge.
func TestSpec_GitHandshake(t *testing.T) {
	const path = "gateway/acme/widgets.git/info/refs"
	r := httptest.NewRequest("GET", "/v1/forgejo/"+path, nil)
	assert.True(t, Spec.IsUnauthenticatedRequest(r, path))
	assert.Empty(t, Spec.GetAuthRoleFromRequest(r))

	r.SetBasicAuth("forgejo-dev", "eyJ.a.b")
	assert.False(t, Spec.IsUnauthenticatedRequest(r, path))
	assert.Equal(t, "forgejo-dev", Spec.GetAuthRoleFromRequest(r))

	r = httptest.NewRequest("GET", "/v1/forgejo/gateway/api/v1/user", nil)
	assert.False(t, Spec.IsUnauthenticatedRequest(r, "gateway/api/v1/user"))
}

// Both credentials go out the same way: Bearer to the API, the password of
// Basic to Git.
func TestSpec_Credentials(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/forgejo/gateway/acme/widgets.git/git-receive-pack", nil)
	git, ok := Spec.ResolveUpstream(r, forgejoURL, map[string]any{})
	require.True(t, ok)

	for _, typ := range []string{credential.TypeOAuthBearerToken, credential.TypeAPIKey} {
		req := &logical.Request{Credential: &credential.Credential{Type: typ, Data: map[string]string{"api_key": "secret"}}}
		headers, err := Spec.ExtractCredentials(req)
		require.NoError(t, err, typ)
		assert.Equal(t, map[string]string{"Authorization": "Bearer secret"}, headers, typ)

		headers, err = git.ExtractCredentials(req)
		require.NoError(t, err, typ)
		assert.Equal(t, map[string]string{
			"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("warden:secret")),
		}, headers, typ)
	}

	for name, cred := range map[string]*credential.Credential{
		"none":         nil,
		"another type": {Type: credential.TypeGitLabAccessToken, Data: map[string]string{"access_token": "x", "api_key": "x"}},
		"no token":     {Type: credential.TypeAPIKey, Data: map[string]string{}},
	} {
		_, err := Spec.ExtractCredentials(&logical.Request{Credential: cred})
		assert.Error(t, err, name)
		_, err = git.ExtractCredentials(&logical.Request{Credential: cred})
		assert.Error(t, err, name)
	}
}

func TestSpec_GitPush(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/forgejo/gateway/acme/widgets.git/git-receive-pack", nil)
	r.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	canonical, push := Spec.GitPush(r)
	assert.True(t, push)
	require.NotNil(t, canonical)
	status, err := Spec.RefuseRequest(&logical.Request{HTTPRequest: r}, forgejoURL, nil)
	assert.NoError(t, err)
	assert.Zero(t, status)

	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	status, err = Spec.RefuseRequest(&logical.Request{HTTPRequest: r}, forgejoURL, nil)
	assert.Error(t, err)
	assert.Equal(t, 415, status)

	// Forgejo takes a push under each of these.
	for _, path := range []string{"acme/widgets/git-receive-pack", "acme/widgets.git/git-receive-pack/", "acme/widgets//git-receive-pack"} {
		r = httptest.NewRequest("POST", "/v1/forgejo/gateway/"+path, nil)
		_, push = Spec.GitPush(r)
		assert.False(t, push, path)
		status, err = Spec.RefuseRequest(&logical.Request{HTTPRequest: r}, forgejoURL, nil)
		assert.Error(t, err, path)
		assert.Equal(t, 400, status, path)
	}
}

func TestCanonicalPushOption(t *testing.T) {
	encoded := func(s string) string { return "{base64}" + base64.StdEncoding.EncodeToString([]byte(s)) }
	for option, want := range map[string][2]string{
		"topic=fix-login":                  {"topic", "fix-login"},
		"topic":                            {"topic", "true"},
		"topic=":                           {"topic", ""},
		"topic=a=b":                        {"topic", "a=b"},
		"topic=" + encoded("main"):         {"topic", "main"},
		"title=" + encoded("one\ntwo"):     {"title", "one\ntwo"},
		"description=" + encoded("x"):      {"description", "x"},
		"title={base64}":                   {"title", ""},
		"title={base64}not base64":         {"title", "{base64}not base64"},
		"title={base64}eA":                 {"title", "{base64}eA"}, // no padding
		"title={BASE64}eA==":               {"title", "{BASE64}eA=="},
		"title= {base64}eA==":              {"title", " {base64}eA=="},
		"title=" + encoded(encoded("x")):   {"title", encoded("x")}, // decoded once
		"force-push":                       {"force-push", "true"},
		"force-push=false":                 {"force-push", "false"},
		"force-push=" + encoded("false"):   {"force-push", "false"},
		"repo.private":                     {"repo.private", "true"},
		"repo.private=false":               {"repo.private", "false"},
		"repo.private=0":                   {"repo.private", "false"},
		"repo.private=F":                   {"repo.private", "false"},
		"repo.private=no":                  {"repo.private", "no"},
		"repo.private=" + encoded("false"): {"repo.private", encoded("false")},
		"repo.template=1":                  {"repo.template", "true"},
	} {
		name, value, ok := canonicalPushOption(option)
		assert.True(t, ok, option)
		assert.Equal(t, want, [2]string{name, value}, option)
	}
	for _, option := range []string{"", "=x", "Topic=x", "Repo.Private=false", "force_push", "forcepush", "repo", "repo.", "repo.archived=true", "topic.x", "ci.skip"} {
		_, _, ok := canonicalPushOption(option)
		assert.False(t, ok, "%q", option)
	}
}

// Each name can be used in a git policy, alone and with a value.
func TestCanonicalPushOption_PolicyNames(t *testing.T) {
	for _, name := range []string{"topic", "title", "description", "force-push", "repo.private", "repo.template"} {
		for _, pattern := range []string{name, name + "=x", name + "=*"} {
			_, err := core.ParseGitPolicy(namespace.RootNamespace,
				"path \"forgejo/gateway/*\" {\n  push_options {\n    denied = [\""+pattern+"\"]\n  }\n}")
			assert.NoError(t, err, pattern)
		}
	}
}
