package vaultbadge

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/internal/badge"
)

const (
	awsPath   = "aws/creds/warden-jwks"
	gcpPath   = "gcp/impersonated-account/warden-jwks/token"
	azurePath = "azure/creds/warden-jwks"
)

func newCloud(t *testing.T, s *store, typ badge.Type, path string) badge.Badge {
	t.Helper()
	b, err := custodianOver(t, s, nil).NewBadge(typ, "jwks", map[string]string{"auth_role": "jwks-role", "path": path})
	require.NoError(t, err)
	return b
}

// oneIssue is what the server is asked for one credential, its n-th.
func oneIssue(path string, n int) []string {
	return []string{"POST /v1/auth/cert/login", fmt.Sprintf("GET /v1/%s hvs.%d", path, n), fmt.Sprintf("POST /v1/auth/token/revoke-self hvs.%d", n)}
}

// A path that issues what lasts, or that is another engine's, is an error of
// the config.
func TestCloud_Paths(t *testing.T) {
	const (
		wantAWS   = "want <mount>/creds/<role> or <mount>/sts/<role>, as the aws engine has it"
		wantGCP   = "want <mount>/<roleset|static-account|impersonated-account>/<name>/token, as the gcp engine has it"
		wantAzure = "want <mount>/creds/<role>, as the azure engine has it"
		lasting   = "it issues a service account's key, which lasts; want the same path with /token"
	)
	c := custodianOver(t, &store{}, nil)
	for typ, paths := range map[badge.Type]map[string]string{
		badge.TypeAWS: {
			awsPath:                   "",
			"aws/sts/warden-jwks":     "",
			"team/aws/creds/jwks":     "",
			"creds/jwks":              wantAWS,
			"aws/static-creds/jwks":   wantAWS,
			"aws/roles/jwks":          wantAWS,
			"aws/creds":               wantAWS,
			"aws/creds/jwks/more":     wantAWS,
			"secret/data/warden/jwks": wantAWS,
			"sys/creds/jwks":          "sys/ holds no secrets engine",
		},
		badge.TypeGCP: {
			gcpPath:                             "",
			"gcp/static-account/jwks/token":     "",
			"gcp/roleset/jwks/token":            "",
			"team/gcp/roleset/jwks/token":       "",
			"gcp/roleset/jwks/key":              lasting,
			"gcp/static-account/jwks/key":       lasting,
			"gcp/token/jwks":                    wantGCP,
			"gcp/key/jwks":                      wantGCP,
			"roleset/jwks/token":                wantGCP,
			"gcp/roleset/jwks":                  wantGCP,
			"gcp/roleset/jwks/rotate":           wantGCP,
			"gcp/rolesets/jwks/token":           wantGCP,
			"gcp/roleset/token":                 wantGCP,
			"auth/impersonated-account/x/token": "auth/ holds no secrets engine",
		},
		badge.TypeAzure: {
			azurePath:                 "",
			"team/azure/creds/jwks":   "",
			"creds/jwks":              wantAzure,
			"azure/sts/jwks":          wantAzure,
			"azure/static-creds/jwks": wantAzure,
			"azure/creds/jwks/more":   wantAzure,
			"auth/creds/jwks":         "auth/ holds no secrets engine",
		},
	} {
		for path, want := range paths {
			b, err := c.NewBadge(typ, "jwks", map[string]string{"auth_role": "jwks-role", "path": path})
			if want != "" {
				assert.EqualError(t, err, fmt.Sprintf("path %q: %s", path, want))
				continue
			}
			require.NoError(t, err, path)
			assert.Equal(t, typ, b.Type())
			assert.Equal(t, "jwks", b.Name())
			assert.Equal(t, "auth role: jwks-role, reads: "+path, b.Describe())
		}
		_, err := c.NewBadge(typ, "jwks", map[string]string{"auth_role": "r"})
		assert.EqualError(t, err, "path is required")
		_, err = c.NewBadge(typ, "jwks", map[string]string{"auth_role": "r", "path": "/x/creds/y"})
		assert.ErrorContains(t, err, "with no leading slash")
		_, err = c.NewBadge(typ, "jwks", map[string]string{"auth_role": "r", "path": awsPath, "static_role": "s"})
		assert.EqualError(t, err, "unknown attribute static_role; "+badge.ABadge(typ)+" takes auth_role, path")
	}
}

// Each call has a session issued, whose name older servers spell another way,
// and gives the sign-in up.
func TestAWS_Keys(t *testing.T) {
	s := &store{body: `{"lease_id":"aws/creds/x/1","data":{"access_key":"ASIA1","secret_key":"s1","session_token":"t1","security_token":"old","ttl":900}}`}
	b := newCloud(t, s, badge.TypeAWS, awsPath)
	keys, err := b.(badge.AWSCredentials).Keys(t.Context())
	require.NoError(t, err)
	assert.Equal(t, badge.AWSKeys{AccessKeyID: "ASIA1", SecretAccessKey: "s1", SessionToken: "t1"}, keys)

	s.body = `{"data":{"access_key":"ASIA2","secret_key":"s2","security_token":"t2"}}`
	keys, err = b.(badge.AWSCredentials).Keys(t.Context())
	require.NoError(t, err)
	assert.Equal(t, badge.AWSKeys{AccessKeyID: "ASIA2", SecretAccessKey: "s2", SessionToken: "t2"}, keys)

	warnings, err := b.SignIn(t.Context())
	require.NoError(t, err)
	assert.Empty(t, warnings)
	b.Forget()
	assert.Equal(t, append(append(oneIssue(awsPath, 1), oneIssue(awsPath, 2)...), oneIssue(awsPath, 3)...), s.requests)
}

// A token is good for an upload only if it has some time left.
func TestGCP_AccessToken(t *testing.T) {
	expiring := func(in time.Duration) string {
		return fmt.Sprintf(`{"data":{"token":"ya29.s3cr3t","token_ttl":%d,"expires_at_seconds":%d}}`, int(in.Seconds()), time.Now().Add(in).Unix())
	}
	s := &store{body: expiring(time.Hour)}
	b := newCloud(t, s, badge.TypeGCP, gcpPath)
	token, expiry, err := b.(badge.GCPToken).AccessToken(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "ya29.s3cr3t", token)
	assert.WithinDuration(t, time.Now().Add(time.Hour), expiry, 5*time.Second)

	s.body = expiring(70 * time.Second)
	_, err = b.SignIn(t.Context())
	require.NoError(t, err)
	assert.Equal(t, append(oneIssue(gcpPath, 1), oneIssue(gcpPath, 2)...), s.requests)

	for _, left := range []time.Duration{50 * time.Second, -time.Hour} {
		s.body = expiring(left)
		token, _, err = b.(badge.GCPToken).AccessToken(t.Context())
		assert.ErrorContains(t, err, `custodian "vault": badge "gcp" "jwks": `+gcpPath+": the token expires at ")
		assert.ErrorContains(t, err, "Z, in less than 1m0s; check the role's ttl, and this machine's clock")
		assert.NotContains(t, err.Error(), "s3cr3t")
		assert.Empty(t, token)
	}
}

// The engine deletes a client secret as its lease or its token ends, which must
// not be moments after it was issued. So the token is left to expire, and one
// that expires too soon is refused before a secret is issued under it.
func TestAzure_ClientSecret(t *testing.T) {
	secret := func(lease int) string {
		return fmt.Sprintf(`{"lease_duration":%d,"data":{"client_id":"app","client_secret":"s3cr3t"}}`, lease)
	}
	issued := func(n int) []string { return oneIssue(azurePath, n)[:2] }
	s := &store{body: secret(300), life: 300}
	b := newCloud(t, s, badge.TypeAzure, azurePath)
	got, err := b.(badge.AzureClientSecret).ClientSecret(t.Context())
	require.NoError(t, err)
	assert.Equal(t, badge.AzureSecret{ClientID: "app", ClientSecret: "s3cr3t"}, got)
	_, err = b.SignIn(t.Context())
	require.NoError(t, err)
	b.Forget()
	assert.Equal(t, append(issued(1), issued(2)...), s.requests, "no token is revoked")

	s.body = secret(299)
	got, err = b.(badge.AzureClientSecret).ClientSecret(t.Context())
	assert.EqualError(t, err, `custodian "vault": badge "azure" "jwks": `+azurePath+": the client secret's lease lasts 4m59s; give the engine's role a ttl of 5m0s or more")
	assert.Zero(t, got)

	s.life, s.requests = 299, nil
	_, err = b.SignIn(t.Context())
	assert.EqualError(t, err, `custodian "vault": badge "azure" "jwks": the token of the auth role "jwks-role" lasts 4m59s, and the client secret no longer; give the role a token_ttl of 5m0s or more`)
	assert.Equal(t, []string{"POST /v1/auth/cert/login", "POST /v1/auth/token/revoke-self hvs.4"}, s.requests)
}

// Entra ID refuses many a new secret, which the engine answers with a 500. It is
// asked again a few times, under the same token, and no more once ctx is done.
func TestAzure_AsksAgain(t *testing.T) {
	waits := azureRetryWaits
	t.Cleanup(func() { azureRetryWaits = waits })
	azureRetryWaits = []time.Duration{time.Millisecond, time.Millisecond}
	const body = `{"lease_duration":900,"data":{"client_id":"app","client_secret":"s3cr3t"}}`
	const refused = `custodian "vault": badge "azure" "jwks": ` + azurePath + ": the server answered 500"
	read := "GET /v1/" + azurePath + " hvs.1"

	s := &store{code: 500, refusals: 2, body: body}
	_, err := newCloud(t, s, badge.TypeAzure, azurePath).SignIn(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"POST /v1/auth/cert/login", read, read, read}, s.requests)

	s = &store{code: 500, body: body}
	_, err = newCloud(t, s, badge.TypeAzure, azurePath).SignIn(t.Context())
	assert.EqualError(t, err, refused)
	assert.Equal(t, []string{"POST /v1/auth/cert/login", read, read, read}, s.requests)

	azureRetryWaits = []time.Duration{time.Hour}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	s = &store{code: 500, body: body}
	_, err = newCloud(t, s, badge.TypeAzure, azurePath).SignIn(ctx)
	assert.EqualError(t, err, refused, "the last answer, not that the time is up")
	assert.Equal(t, []string{"POST /v1/auth/cert/login", read}, s.requests)
}

// A role that creates an application at each read may take longer than a call
// is given, which the error says. A caller that gives up first isn't told so.
func TestAzure_TooSlow(t *testing.T) {
	const hint = "name an existing one in the role's application_object_id"
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			fmt.Fprint(w, `{"auth":{"client_token":"hvb.1","lease_duration":3600}}`)
			return
		}
		<-stop
	}))
	defer srv.Close()
	defer close(stop)
	c := custodianOver(t, srv.Client().Transport, nil)
	c.address, _ = parseAddress(srv.URL)
	b, err := c.NewBadge(badge.TypeAzure, "jwks", map[string]string{"auth_role": "jwks-role", "path": azurePath})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err = b.SignIn(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NotContains(t, err.Error(), hint)

	c.conn.http.Timeout = 50 * time.Millisecond
	_, err = b.SignIn(t.Context())
	assert.ErrorContains(t, err, hint)
}

// What is wrong is an error that says where to look, and never what the answer
// holds. The sign-in is given up all the same, but for an azure badge.
func TestCloud_Failures(t *testing.T) {
	type cloud struct {
		typ  badge.Type
		path string
	}
	aws, gcp, azure := cloud{badge.TypeAWS, awsPath}, cloud{badge.TypeGCP, gcpPath}, cloud{badge.TypeAzure, azurePath}
	const noSecret = "the answer holds no client_id or no client_secret"
	const noRole = "the server answered 400; check that the engine has this role, and that the role issues what the path asks for"
	const policy = `the server answered 403; the policy of the auth role "jwks-role" must allow reading this path`
	const noKey = "the answer holds no access_key or no secret_key"
	const noToken = "the answer holds no token or no expires_at_seconds"
	const iamUser = "the answer holds no session_token, so the key is an IAM user's; use a role whose credential_type is assumed_role"
	for _, tc := range []struct {
		cloud cloud
		store *store
		want  string
	}{
		{aws, &store{code: 400, body: "s3cr3t"}, noRole},
		{gcp, &store{code: 400, body: "s3cr3t"}, noRole},
		{aws, &store{code: 403, body: "s3cr3t"}, policy},
		{gcp, &store{code: 403, body: "s3cr3t"}, policy},
		{aws, &store{code: 404}, "the server answered 404; there is no aws secrets engine at this path"},
		{gcp, &store{code: 404}, "the server answered 404; there is no gcp secrets engine at this path"},
		{aws, &store{code: 500, body: "s3cr3t"}, "the server answered 500"},
		{gcp, &store{body: "s3cr3t"}, "the answer is not the JSON expected"},
		{aws, &store{body: `{"data":{"access_key":"AKIA1","secret_key":"s3cr3t","session_token":null,"security_token":null}}`}, iamUser},
		{aws, &store{body: `{"data":{"secret_key":"s3cr3t","session_token":"s3cr3t"}}`}, noKey},
		{aws, &store{body: `{"data":{"access_key":"ASIA1","session_token":"s3cr3t"}}`}, noKey},
		{aws, &store{body: `{"data":null}`}, noKey},
		{gcp, &store{body: `{"data":{"token":"s3cr3t"}}`}, noToken},
		{gcp, &store{body: `{"data":{"expires_at_seconds":99999999999}}`}, noToken},
		{gcp, &store{body: `{"data":{"private_key_data":"s3cr3t"}}`}, noToken},
		{azure, &store{code: 400, body: "s3cr3t"}, noRole},
		{azure, &store{code: 403, body: "s3cr3t"}, policy},
		{azure, &store{code: 404}, "the server answered 404; there is no azure secrets engine at this path"},
		{azure, &store{body: `{"data":{"client_id":"app"}}`}, noSecret},
		{azure, &store{body: `{"data":{"client_secret":"s3cr3t"}}`}, noSecret},
	} {
		b := newCloud(t, tc.store, tc.cloud.typ, tc.cloud.path)
		_, err := b.SignIn(t.Context())
		assert.EqualError(t, err, fmt.Sprintf(`custodian "vault": badge %q "jwks": %s: %s`, tc.cloud.typ, tc.cloud.path, tc.want))
		want := oneIssue(tc.cloud.path, 1)
		if tc.cloud == azure {
			want = want[:2]
		}
		assert.Equal(t, want, tc.store.requests, tc.want)
	}

	for _, c := range []cloud{aws, gcp, azure} {
		s := &store{noLogin: true}
		_, err := newCloud(t, s, c.typ, c.path).SignIn(t.Context())
		assert.EqualError(t, err, fmt.Sprintf(`custodian "vault": badge %q "jwks": sign-in failed: auth/cert/login: the server answered 503`, c.typ))
		assert.Equal(t, []string{"POST /v1/auth/cert/login"}, s.requests)
	}
}
