package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const protectedResourceJSON = `{"data":{
	"enabled":true,
	"resource_url":"https://warden.example.com",
	"authorization_servers":["https://login.example.com"],
	"resource_documentation":"https://docs.example.com",
	"cache_ttl":900
},"warnings":["w1"]}`

// A read decodes every field, cache_ttl from whole seconds.
func TestSys_ReadProtectedResourceConfig(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, protectedResourceJSON)
	cfg, err := client.Sys().ReadProtectedResourceConfig()
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, rec.method)
	assert.Equal(t, "/v1/sys/protected-resource/config", rec.path)
	assert.Equal(t, &ProtectedResourceConfig{
		Enabled:               true,
		ResourceURL:           "https://warden.example.com",
		AuthorizationServers:  []string{"https://login.example.com"},
		ResourceDocumentation: "https://docs.example.com",
		CacheTTL:              15 * time.Minute,
		Warnings:              []string{"w1"},
	}, cfg)
}

// A write sends only the fields it sets, one set empty sent empty; cache_ttl
// goes out as a duration string, zero included, and comes back in seconds.
func TestSys_WriteProtectedResourceConfig(t *testing.T) {
	ttl, zero := 15*time.Minute, time.Duration(0)
	for _, tc := range []struct {
		name  string
		input *ProtectedResourceConfigInput
		want  map[string]any
	}{
		{"nil input", nil, map[string]any{}},
		{"nothing set", &ProtectedResourceConfigInput{}, map[string]any{}},
		{"set", &ProtectedResourceConfigInput{
			ResourceURL:           strPtr("https://warden.example.com"),
			AuthorizationServers:  []string{"https://login.example.com"},
			ResourceDocumentation: strPtr("https://docs.example.com"),
			CacheTTL:              &ttl,
		}, map[string]any{
			"resource_url":           "https://warden.example.com",
			"authorization_servers":  []any{"https://login.example.com"},
			"resource_documentation": "https://docs.example.com",
			"cache_ttl":              "15m0s",
		}},
		{"cleared", &ProtectedResourceConfigInput{
			ResourceURL:           strPtr(""),
			AuthorizationServers:  []string{},
			ResourceDocumentation: strPtr(""),
			CacheTTL:              &zero,
		}, map[string]any{
			"resource_url":           "",
			"authorization_servers":  []any{},
			"resource_documentation": "",
			"cache_ttl":              "0s",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, rec := newRoleServer(t, http.StatusOK, protectedResourceJSON)
			cfg, err := client.Sys().WriteProtectedResourceConfig(tc.input)
			require.NoError(t, err)
			assert.Equal(t, http.MethodPut, rec.method)
			assert.Equal(t, "/v1/sys/protected-resource/config", rec.path)
			assert.Equal(t, tc.want, rec.body)
			assert.Equal(t, 15*time.Minute, cfg.CacheTTL)
		})
	}
}
