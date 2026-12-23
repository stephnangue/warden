package vaultbadge

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/internal/badge"
)

// store is a vault server that holds one KV entry, and keeps each request with
// the token it carried.
type store struct {
	mu       sync.Mutex
	code     int    // the read's status, 200 when 0
	refusals int    // how many reads answer code before one succeeds, all when 0
	life     int    // the token's, in seconds, an hour when 0
	body     string // the read's answer
	fail     error  // of the read
	noLogin  bool
	logins   int
	requests []string
}

func (s *store) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	s.requests = append(s.requests, strings.TrimSpace(r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("X-Vault-Token")))
	answer := func(code int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/login"):
		if s.noLogin {
			return answer(503, `{"errors":["what-the-server-said"]}`)
		}
		s.logins++
		return answer(200, fmt.Sprintf(`{"auth":{"client_token":"hvs.%d","lease_duration":%d}}`, s.logins, cmp.Or(s.life, 3600)))
	case r.Method != http.MethodGet:
		return answer(204, "")
	case s.fail != nil:
		return nil, s.fail
	case s.code != 0:
		code := s.code
		if s.refusals--; s.refusals == 0 {
			s.code = 0
		}
		return answer(code, s.body)
	}
	return answer(200, s.body)
}

const jwksEntry = `{"data":{"data":{"access_key_id":"AKIA1","secret_access_key":"s3cr3t\n","note":"for the bucket","count":7,"empty":" ","gone":null},"metadata":{"version":3}}}`

func newKV(t *testing.T, s *store) badge.KVEntry {
	t.Helper()
	b, err := custodianOver(t, s, nil).NewBadge(badge.TypeKV, "jwks", map[string]string{"auth_role": "jwks-role", "path": "secret/data/warden/jwks"})
	require.NoError(t, err)
	return b.(badge.KVEntry)
}

func TestKV_Attributes(t *testing.T) {
	c := custodianOver(t, &store{}, nil)
	for path, want := range map[string]string{
		"secret/data/warden/jwks":  "",
		"team/kv/data/jwks":        "",
		"data/data/jwks":           "",
		"":                         "path is required",
		"secret/warden/jwks":       `path "secret/warden/jwks": want <mount>/data/<entry>, as version 2 of the KV engine has it`,
		"secret/data":              `path "secret/data": want <mount>/data/<entry>, as version 2 of the KV engine has it`,
		"data/warden/jwks":         `path "data/warden/jwks": want <mount>/data/<entry>, as version 2 of the KV engine has it`,
		"secret/warden/data":       `path "secret/warden/data": want <mount>/data/<entry>, as version 2 of the KV engine has it`,
		"secret/metadata/jwks":     `path "secret/metadata/jwks": want <mount>/data/<entry>, as version 2 of the KV engine has it`,
		"sys/data/jwks":            `path "sys/data/jwks": sys/ holds no secrets engine`,
		"auth/data/jwks":           `path "auth/data/jwks": auth/ holds no secrets engine`,
		"/secret/data/jwks":        "*",
		"secret//data/jwks":        "*",
		"secret/data/../jwks":      "*",
		"secret/data/./jwks":       "*",
		"secret/data/jwks?version": "*",
	} {
		b, err := c.NewBadge(badge.TypeKV, "jwks", map[string]string{"auth_role": "jwks-role", "path": path})
		switch want {
		case "":
			require.NoError(t, err, path)
			assert.Equal(t, badge.TypeKV, b.Type())
			assert.Equal(t, "jwks", b.Name())
			assert.Equal(t, "auth role: jwks-role, reads: "+path, b.Describe())
		case "*": // as for any path of the config
			assert.ErrorContains(t, err, "path", path)
		default:
			assert.EqualError(t, err, want, path)
		}
	}
	_, err := c.NewBadge(badge.TypeKV, "jwks", map[string]string{"auth_role": "r", "path": "secret/data/x", "static_role": "s"})
	assert.EqualError(t, err, "unknown attribute static_role; a kv badge takes auth_role, path")
}

// Each read signs in, reads the one path, and gives the token up; it returns
// what the entry holds now, and only what was asked for.
func TestKV_Entry(t *testing.T) {
	s := &store{body: jwksEntry}
	b := newKV(t, s)
	got, err := b.Entry(t.Context(), "access_key_id", "secret_access_key")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"access_key_id": "AKIA1", "secret_access_key": "s3cr3t"}, got)

	s.body = strings.Replace(jwksEntry, "AKIA1", "AKIA2", 1)
	got, err = b.Entry(t.Context(), "access_key_id")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"access_key_id": "AKIA2"}, got)

	warnings, err := b.(badge.Badge).SignIn(t.Context())
	require.NoError(t, err)
	assert.Empty(t, warnings)
	b.(badge.Badge).Forget()

	var want []string
	for n := 1; n <= 3; n++ {
		want = append(want, "POST /v1/auth/cert/login",
			fmt.Sprintf("GET /v1/secret/data/warden/jwks hvs.%d", n), fmt.Sprintf("POST /v1/auth/token/revoke-self hvs.%d", n))
	}
	assert.Equal(t, want, s.requests, "nothing is left for Forget to revoke")
}

// What is wrong is an error that says where to look, and never what the entry
// or the server's answer holds. The token is given up all the same.
func TestKV_Failures(t *testing.T) {
	const prefix = `custodian "vault": badge "kv" "jwks": `
	const path = "secret/data/warden/jwks: "
	for name, tc := range map[string]struct {
		store *store
		field string
		want  string
	}{
		"refused":            {&store{code: 403, body: "s3cr3t"}, "x", path + `the server answered 403; the policy of the auth role "jwks-role" must allow reading this path`},
		"no such entry":      {&store{code: 404, body: "s3cr3t"}, "x", path + "the server answered 404; there is no such entry, its last version is deleted, or the mount is not a KV engine of version 2"},
		"sealed":             {&store{code: 503, body: "s3cr3t"}, "x", path + "the server answered 503"},
		"not JSON":           {&store{body: "s3cr3t"}, "x", path + "the answer is not the JSON expected"},
		"version 1":          {&store{body: `{"data":{"auth_value":"s3cr3t"}}`}, "auth_value", path + "the answer is not an entry of a KV engine of version 2"},
		"version 1, a data":  {&store{body: `{"data":{"data":"s3cr3t"}}`}, "auth_value", path + "the answer is not the JSON expected"},
		"no field":           {&store{body: jwksEntry}, "auth_value", path + "the entry has no field auth_value, or an empty one"},
		"an empty field":     {&store{body: jwksEntry}, "empty", path + "the entry has no field empty, or an empty one"},
		"a null field":       {&store{body: jwksEntry}, "gone", path + "the entry has no field gone, or an empty one"},
		"a field not text":   {&store{body: jwksEntry}, "count", path + "the field count is not text"},
		"no sign-in":         {&store{noLogin: true}, "x", "sign-in failed: auth/cert/login: the server answered 503"},
		"no server":          {&store{fail: errors.New("connection refused")}, "x", `Get "https://vault.example.com:8200/v1/secret/data/warden/jwks": connection refused`},
		"one field of a few": {&store{body: jwksEntry}, "note auth_value", path + "the entry has no field auth_value, or an empty one"},
	} {
		got, err := newKV(t, tc.store).Entry(t.Context(), strings.Fields(tc.field)...)
		assert.EqualError(t, err, prefix+tc.want, name)
		assert.Nil(t, got, name)
		if !tc.store.noLogin {
			assert.Equal(t, "POST /v1/auth/token/revoke-self hvs.1", tc.store.requests[len(tc.store.requests)-1], name)
		}
	}
}

// A read ends with its caller, and one that has ended sends nothing.
func TestKV_EndsWithItsCaller(t *testing.T) {
	s := &store{body: jwksEntry}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := newKV(t, s).Entry(ctx, "access_key_id")
	assert.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, s.requests)
}
