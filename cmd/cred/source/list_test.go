package source

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// warden cred source list -o json carries rotation_managed for a source that
// has it, and leaves it out for one that hasn't.
func TestRunList_JSONCarriesRotationManaged(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"sources":[` +
			`{"name":"local","type":"local"},` +
			`{"name":"aws-prod","type":"aws","rotation_managed":["access_key_id","secret_access_key"]}]}}`))
	}))
	cfg := api.DefaultConfig()
	cfg.Address = server.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	helpers.SetTestClient(client)
	stdout := &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	helpers.SetOutputFormat("json")
	t.Cleanup(func() {
		server.Close()
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
	})

	require.NoError(t, runList(ListCmd, nil))
	var items []map[string]any
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &items), stdout.String())
	require.Len(t, items, 2)
	assert.NotContains(t, items[0], "rotation_managed")
	assert.Equal(t, []any{"access_key_id", "secret_access_key"}, items[1]["rotation_managed"])
}

// typesServer answers each path with its body, and anything else with 404. It
// records the last path asked and stdout, stderr are what the command wrote.
func typesServer(t *testing.T, bodies map[string]string) (lastPath *string, stdout, stderr *bytes.Buffer) {
	t.Helper()
	var mu sync.Mutex
	var last string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		last = r.URL.Path
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		body, ok := bodies[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":["credential type not found"]}`))
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	cfg := api.DefaultConfig()
	cfg.Address = server.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	client.SetMaxRetries(0)
	helpers.SetTestClient(client)
	stdout, stderr = &bytes.Buffer{}, &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	helpers.SetErrorWriter(stderr)
	helpers.SetOutputFormat("json")
	t.Cleanup(func() {
		server.Close()
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
	})
	return &last, stdout, stderr
}

// warden cred source types lists the source types; with a type it renders the
// rule, its warnings on stderr. The spec kind asks the spec route.
func TestTypesCmd(t *testing.T) {
	t.Run("list", func(t *testing.T) {
		last, stdout, _ := typesServer(t, map[string]string{
			"/v1/sys/cred/source-types": `{"data":{"keys":["aws","hvault"]}}`,
		})
		require.NoError(t, TypesCmd.RunE(TypesCmd, nil))
		assert.Equal(t, "/v1/sys/cred/source-types", *last)
		assert.JSONEq(t, `["aws","hvault"]`, stdout.String())
	})

	t.Run("source type", func(t *testing.T) {
		_, stdout, stderr := typesServer(t, map[string]string{
			"/v1/sys/cred/source-types/hvault": `{"data":{"type":"hvault","sensitive_fields":["secret_id","token"],` +
				`"undeclared_fields_sensitive":false,"declared_fields":[]},"warnings":["w1"]}`,
		})
		require.NoError(t, TypesCmd.RunE(TypesCmd, []string{"hvault"}))
		assert.JSONEq(t, `{"type":"hvault","sensitive_fields":["secret_id","token"],`+
			`"undeclared_fields_sensitive":false,"declared_fields":[],"warnings":["w1"]}`, stdout.String())
		assert.Equal(t, "warning: w1\n", stderr.String())
	})

	t.Run("spec type", func(t *testing.T) {
		last, stdout, _ := typesServer(t, map[string]string{
			"/v1/sys/cred/spec-types/api_key": `{"data":{"type":"api_key","sensitive_fields":["api_key"],` +
				`"undeclared_fields_sensitive":true,"declared_fields":["api_key","organization_id"]}}`,
		})
		require.NoError(t, helpers.RunCredentialTypes("spec", []string{"api_key"}))
		assert.Equal(t, "/v1/sys/cred/spec-types/api_key", *last)
		assert.JSONEq(t, `{"type":"api_key","sensitive_fields":["api_key"],`+
			`"undeclared_fields_sensitive":true,"declared_fields":["api_key","organization_id"]}`, stdout.String())
	})

	t.Run("unknown type", func(t *testing.T) {
		typesServer(t, nil)
		err := TypesCmd.RunE(TypesCmd, []string{"nope"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "error reading credential source type nope")
	})

	assert.Error(t, TypesCmd.Args(TypesCmd, []string{"a", "b"}), "one type at most")
}

// The table's one-line rule.
func TestMaskedKeysSummary(t *testing.T) {
	for _, tc := range []struct {
		info api.CredentialTypeInfo
		want string
	}{
		{api.CredentialTypeInfo{SensitiveFields: []string{"api_key", "application_key"}, UndeclaredFieldsSensitive: true},
			"api_key, application_key, and every key not declared"},
		{api.CredentialTypeInfo{UndeclaredFieldsSensitive: true}, "every key not declared"},
		{api.CredentialTypeInfo{SensitiveFields: []string{"secret_id", "token"}}, "secret_id, token"},
		{api.CredentialTypeInfo{}, "no key"},
	} {
		assert.Equal(t, tc.want, helpers.MaskedKeysSummary(&tc.info))
	}
}
