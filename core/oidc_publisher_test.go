package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewJWKSPublisher_Dispatch(t *testing.T) {
	// none -> nil publisher.
	p, err := newJWKSPublisher(publisherConfig{}, "", nil)
	require.NoError(t, err)
	assert.Nil(t, p)

	// missing required fields error.
	_, err = newJWKSPublisher(publisherConfig{Type: "local_file"}, "", nil)
	require.Error(t, err)
	_, err = newJWKSPublisher(publisherConfig{Type: "http_put"}, "", nil)
	require.Error(t, err)
	_, err = newJWKSPublisher(publisherConfig{Type: "s3", Bucket: "b", Region: "r"}, "", nil)
	require.Error(t, err) // missing keys
	_, err = newJWKSPublisher(publisherConfig{Type: "azure_blob", AccountName: "a", Container: "c"}, "", nil)
	require.Error(t, err) // missing service-principal (tenant_id/client_id/client_secret)
	_, err = newJWKSPublisher(publisherConfig{Type: "gcs"}, "", nil)
	require.Error(t, err) // missing bucket
	_, err = newJWKSPublisher(publisherConfig{Type: "gcs", Bucket: "b"}, "", nil)
	require.Error(t, err) // missing credentials_json

	// unsupported type.
	_, err = newJWKSPublisher(publisherConfig{Type: "ftp"}, "", nil)
	require.Error(t, err)

	// valid constructions.
	p, err = newJWKSPublisher(publisherConfig{Type: "local_file", Dir: t.TempDir()}, "", nil)
	require.NoError(t, err)
	assert.Equal(t, "local_file", p.Type())
	p, err = newJWKSPublisher(publisherConfig{Type: "http_put", BaseURL: "https://x"}, "", nil)
	require.NoError(t, err)
	assert.Equal(t, "http_put", p.Type())
	p, err = newJWKSPublisher(publisherConfig{
		Type: "azure_blob", AccountName: "wardenoidc", Container: "jwks",
		TenantID: "tenant", ClientID: "client", ClientSecret: "secret",
	}, "", nil)
	require.NoError(t, err)
	assert.Equal(t, "azure_blob", p.Type())
}
