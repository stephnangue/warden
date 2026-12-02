package basic

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
)

// A read whose response carries warnings prints each on stderr and keeps
// them in the structured output on stdout.
func TestRead_PrintsWarnings(t *testing.T) {
	const warning = `auto_auth_path "auth/users/" names a human auth mount: agent credentials are never admitted through it, so every gateway request is refused`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/aws/config" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"auto_auth_path":"auth/users/","warnings":["` +
			`auto_auth_path \"auth/users/\" names a human auth mount: agent credentials are never admitted through it, so every gateway request is refused"]}}`))
	}))
	t.Cleanup(srv.Close)

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	client.SetMaxRetries(0)
	helpers.SetTestClient(client)
	helpers.SetOutputFormat("json")
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	helpers.SetErrorWriter(stderr)
	t.Cleanup(func() {
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
	})

	require.NoError(t, runRead(nil, []string{"aws/config"}))
	assert.Equal(t, "warning: "+warning+"\n", stderr.String())
	assert.Contains(t, stdout.String(), `"warnings"`, "the structured output keeps them")
	assert.Contains(t, stdout.String(), `"auto_auth_path"`)
}

// A delete answered with warnings alone, and a list with warnings, print them
// on stderr; the delete keeps them in its structured output.
func TestDeleteAndList_PrintWarnings(t *testing.T) {
	const ignored = "Endpoint ignored these unrecognized parameters: [force]"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			_, _ = w.Write([]byte(`{"warnings":["` + ignored + `"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"keys":["a"]},"warnings":["` + ignored + `"]}`))
	}))
	t.Cleanup(srv.Close)

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	client.SetMaxRetries(0)
	helpers.SetTestClient(client)
	helpers.SetOutputFormat("json")
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	helpers.SetErrorWriter(stderr)
	deleteForce = true
	t.Cleanup(func() {
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
		deleteForce = false
	})

	require.NoError(t, runDelete(nil, []string{"sys/roles/x"}))
	assert.Equal(t, "warning: "+ignored+"\n", stderr.String())
	assert.Contains(t, stdout.String(), `"warnings"`, "the structured output keeps them")
	assert.Contains(t, stdout.String(), `"deleted": true`)

	stderr.Reset()
	require.NoError(t, runList(nil, []string{"sys/roles"}))
	assert.Equal(t, "warning: "+ignored+"\n", stderr.String())
}

// The table leaves out only data's warnings, a list of strings already printed
// on stderr; a field of another kind named warnings is the data's own.
func TestIsStringList(t *testing.T) {
	assert.True(t, isStringList([]any{"a", "b"}))
	assert.False(t, isStringList("rotate the key"), "a secret's string field")
	assert.False(t, isStringList(5.0))
	assert.False(t, isStringList([]any{"a", 1.0}), "not every entry is a warning")
	assert.False(t, isStringList([]any{}))
	assert.False(t, isStringList(nil))
}
