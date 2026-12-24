package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A read decodes every field, the durations from whole seconds.
func TestSys_ReadOIDCIssuerConfig(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, `{"data":{
		"enabled":true,
		"issuer_url":"https://issuer.example.com",
		"ready":true,
		"assertion_ttl":300,
		"key_rotation_period":2592000,
		"jwks_cache_ttl":60,
		"retired_key_grace":3600,
		"key_rotation":{"running":true,"last_rotated_at":"2026-12-01T10:00:00Z","next_rotation":"2026-12-31T10:00:00Z"},
		"publisher":{"type":"s3","bucket":"jwks","secret_access_key":"********"},
		"publisher_error":"no badge named jwks",
		"publication":{"last_published_at":"2026-12-03T10:00:00Z","last_error":"timeout","last_error_at":"2026-12-04T10:00:00Z"},
		"publisher_rotation":{"running":false,"last_error":"denied","last_error_at":"2026-12-02T10:00:00Z"},
		"signer":{"mode":"external_kms","backend":"aws_kms"}
	},"warnings":["w1"]}`)

	cfg, err := client.Sys().ReadOIDCIssuerConfig()
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, rec.method)
	assert.Equal(t, "/v1/sys/oidc-issuer/config", rec.path)

	assert.Equal(t, &OIDCIssuerConfig{
		Enabled:           true,
		IssuerURL:         "https://issuer.example.com",
		Ready:             true,
		AssertionTTL:      5 * time.Minute,
		KeyRotationPeriod: 720 * time.Hour,
		JWKSCacheTTL:      time.Minute,
		RetiredKeyGrace:   time.Hour,
		Publisher:         map[string]string{"type": "s3", "bucket": "jwks", "secret_access_key": "********"},
		PublisherError:    "no badge named jwks",
		Publication: &OIDCPublication{
			LastPublishedAt: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC),
			LastError:       "timeout",
			LastErrorAt:     time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
		},
		KeyRotation: &OIDCRotationStatus{
			Running:       true,
			LastRotatedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
			NextRotation:  time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC),
		},
		PublisherRotation: &OIDCRotationStatus{
			LastError:   "denied",
			LastErrorAt: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC),
		},
		Signer:   &OIDCSigner{Mode: "external_kms", Backend: "aws_kms"},
		Warnings: []string{"w1"},
	}, cfg)
}

// Before the issuer is first configured, the read carries enabled alone.
func TestSys_ReadOIDCIssuerConfig_Unconfigured(t *testing.T) {
	client, _ := newRoleServer(t, http.StatusOK, `{"data":{"enabled":false}}`)
	cfg, err := client.Sys().ReadOIDCIssuerConfig()
	require.NoError(t, err)
	assert.Equal(t, &OIDCIssuerConfig{}, cfg)
}

// A write sends only the fields it sets, the durations in whole seconds, and
// returns what the server answers.
func TestSys_WriteOIDCIssuerConfig(t *testing.T) {
	enabled := true
	ttl, rotation, cache, grace := 90*time.Second, time.Duration(0), 1500*time.Millisecond, 2*time.Hour
	for _, tc := range []struct {
		name  string
		input *OIDCIssuerConfigInput
		want  map[string]any
	}{
		{"nil input", nil, map[string]any{}},
		{"nothing set", &OIDCIssuerConfigInput{}, map[string]any{}},
		{"set", &OIDCIssuerConfigInput{
			Enabled:           &enabled,
			IssuerURL:         strPtr("https://issuer.example.com"),
			AssertionTTL:      &ttl,
			KeyRotationPeriod: &rotation,
			JWKSCacheTTL:      &cache,
			RetiredKeyGrace:   &grace,
			Publisher:         map[string]string{"type": "s3", "bucket": "jwks", "secret_access_key": "********"},
		}, map[string]any{
			"enabled":             true,
			"issuer_url":          "https://issuer.example.com",
			"assertion_ttl":       float64(90),
			"key_rotation_period": float64(0),
			"jwks_cache_ttl":      float64(1),
			"retired_key_grace":   float64(7200),
			"publisher":           map[string]any{"type": "s3", "bucket": "jwks", "secret_access_key": "********"},
		}},
		{"issuer url cleared", &OIDCIssuerConfigInput{IssuerURL: strPtr("")}, map[string]any{"issuer_url": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, rec := newRoleServer(t, http.StatusOK,
				`{"data":{"enabled":true,"issuer_url":"https://issuer.example.com","ready":false},"warnings":["w1"]}`)
			out, err := client.Sys().WriteOIDCIssuerConfig(tc.input)
			require.NoError(t, err)
			assert.Equal(t, http.MethodPut, rec.method)
			assert.Equal(t, "/v1/sys/oidc-issuer/config", rec.path)
			assert.Equal(t, tc.want, rec.body)
			assert.Equal(t, &OIDCIssuerConfigWriteOutput{
				Enabled:   true,
				IssuerURL: "https://issuer.example.com",
				Warnings:  []string{"w1"},
			}, out)
		})
	}
}
