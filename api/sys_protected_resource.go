package api

import (
	"context"
	"net/http"
	"time"
)

const protectedResourceConfigPath = "/v1/sys/protected-resource/config"

// ProtectedResourceConfig is the protected resource metadata configuration as
// the server returns it. It is global: only the root namespace reads or writes
// it. Enabled is true while ResourceURL is set.
type ProtectedResourceConfig struct {
	Enabled               bool
	ResourceURL           string
	AuthorizationServers  []string
	ResourceDocumentation string
	// CacheTTL is the Cache-Control max-age of a served document, the default
	// when none is set. The server answers it in whole seconds.
	CacheTTL time.Duration
	Warnings []string
}

// protectedResourceConfigWire is the read as sent: cache_ttl in whole seconds.
type protectedResourceConfigWire struct {
	Enabled               bool     `json:"enabled"`
	ResourceURL           string   `json:"resource_url"`
	AuthorizationServers  []string `json:"authorization_servers"`
	ResourceDocumentation string   `json:"resource_documentation"`
	CacheTTL              int64    `json:"cache_ttl"`
	Warnings              []string `json:"warnings"`
}

// ProtectedResourceConfigInput is the body of a configuration write. The write
// is partial: a nil field keeps the stored value, and a non-nil one replaces
// it, even when empty. An empty ResourceURL turns metadata off; an empty
// non-nil AuthorizationServers derives each mount's authorization server again;
// a zero CacheTTL resets it to the default.
type ProtectedResourceConfigInput struct {
	ResourceURL           *string
	AuthorizationServers  []string
	ResourceDocumentation *string
	CacheTTL              *time.Duration
}

// body renders in as the request body, sending only the fields it sets.
func (in *ProtectedResourceConfigInput) body() map[string]any {
	out := map[string]any{}
	if in == nil {
		return out
	}
	if in.ResourceURL != nil {
		out["resource_url"] = *in.ResourceURL
	}
	if in.AuthorizationServers != nil {
		out["authorization_servers"] = in.AuthorizationServers
	}
	if in.ResourceDocumentation != nil {
		out["resource_documentation"] = *in.ResourceDocumentation
	}
	if in.CacheTTL != nil {
		// The server takes a duration string here, not seconds.
		out["cache_ttl"] = in.CacheTTL.String()
	}
	return out
}

// protectedResourceRequest sends r and decodes the configuration it answers.
func (c *Sys) protectedResourceRequest(ctx context.Context, r *Request) (*ProtectedResourceConfig, error) {
	var w protectedResourceConfigWire
	if err := c.dataRequest(ctx, r, &w, "protected resource configuration"); err != nil {
		return nil, err
	}
	return &ProtectedResourceConfig{
		Enabled:               w.Enabled,
		ResourceURL:           w.ResourceURL,
		AuthorizationServers:  w.AuthorizationServers,
		ResourceDocumentation: w.ResourceDocumentation,
		CacheTTL:              time.Duration(w.CacheTTL) * time.Second,
		Warnings:              w.Warnings,
	}, nil
}

// ReadProtectedResourceConfig reads the protected resource metadata
// configuration.
func (c *Sys) ReadProtectedResourceConfig() (*ProtectedResourceConfig, error) {
	return c.ReadProtectedResourceConfigWithContext(context.Background())
}

// ReadProtectedResourceConfigWithContext reads the configuration with context.
func (c *Sys) ReadProtectedResourceConfigWithContext(ctx context.Context) (*ProtectedResourceConfig, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	return c.protectedResourceRequest(ctx, c.c.NewRequest(http.MethodGet, protectedResourceConfigPath))
}

// WriteProtectedResourceConfig writes the fields input sets and returns the
// whole configuration as stored.
func (c *Sys) WriteProtectedResourceConfig(input *ProtectedResourceConfigInput) (*ProtectedResourceConfig, error) {
	return c.WriteProtectedResourceConfigWithContext(context.Background(), input)
}

// WriteProtectedResourceConfigWithContext writes the configuration with
// context.
func (c *Sys) WriteProtectedResourceConfigWithContext(ctx context.Context, input *ProtectedResourceConfigInput) (*ProtectedResourceConfig, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPut, protectedResourceConfigPath)
	if err := r.SetJSONBody(input.body()); err != nil {
		return nil, err
	}
	return c.protectedResourceRequest(ctx, r)
}
