package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
)

// CredentialTypeInfo names the config keys a read of a credential source or
// spec of one type masks, so a client can keep a secret out of plain config
// before it writes any. Masks applies the rule.
type CredentialTypeInfo struct {
	Type string `json:"type"`
	// SensitiveFields are always masked.
	SensitiveFields []string `json:"sensitive_fields"`
	// UndeclaredFieldsSensitive, when true, masks every key not in
	// DeclaredFields too. DeclaredFields may name secrets: SensitiveFields is
	// checked first.
	UndeclaredFieldsSensitive bool     `json:"undeclared_fields_sensitive"`
	DeclaredFields            []string `json:"declared_fields"`
	Warnings                  []string `json:"warnings,omitempty"`
}

// Masks reports whether a read masks a non-empty value under key. An empty
// value is never masked.
func (t *CredentialTypeInfo) Masks(key string) bool {
	if slices.Contains(t.SensitiveFields, key) {
		return true
	}
	return t.UndeclaredFieldsSensitive && !slices.Contains(t.DeclaredFields, key)
}

// GetCredentialSourceType describes the credential source type name.
func (c *Sys) GetCredentialSourceType(name string) (*CredentialTypeInfo, error) {
	return c.GetCredentialSourceTypeWithContext(context.Background(), name)
}

// GetCredentialSourceTypeWithContext describes a credential source type with
// context.
func (c *Sys) GetCredentialSourceTypeWithContext(ctx context.Context, name string) (*CredentialTypeInfo, error) {
	return c.credentialType(ctx, "source-types", name)
}

// GetCredentialSpecType describes the credential spec type name.
func (c *Sys) GetCredentialSpecType(name string) (*CredentialTypeInfo, error) {
	return c.GetCredentialSpecTypeWithContext(context.Background(), name)
}

// GetCredentialSpecTypeWithContext describes a credential spec type with
// context.
func (c *Sys) GetCredentialSpecTypeWithContext(ctx context.Context, name string) (*CredentialTypeInfo, error) {
	return c.credentialType(ctx, "spec-types", name)
}

// ListCredentialSourceTypes lists the credential source types the server
// supports, sorted.
func (c *Sys) ListCredentialSourceTypes() ([]string, error) {
	return c.ListCredentialSourceTypesWithContext(context.Background())
}

// ListCredentialSourceTypesWithContext lists the source types with context.
func (c *Sys) ListCredentialSourceTypesWithContext(ctx context.Context) ([]string, error) {
	return c.credentialTypeList(ctx, "source-types")
}

// ListCredentialSpecTypes lists the credential spec types the server supports,
// sorted.
func (c *Sys) ListCredentialSpecTypes() ([]string, error) {
	return c.ListCredentialSpecTypesWithContext(context.Background())
}

// ListCredentialSpecTypesWithContext lists the spec types with context.
func (c *Sys) ListCredentialSpecTypesWithContext(ctx context.Context) ([]string, error) {
	return c.credentialTypeList(ctx, "spec-types")
}

func (c *Sys) credentialType(ctx context.Context, kind, name string) (*CredentialTypeInfo, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	var info CredentialTypeInfo
	r := c.c.NewRequest(http.MethodGet, fmt.Sprintf("/v1/sys/cred/%s/%s", kind, name))
	if err := c.dataRequest(ctx, r, &info, "credential type"); err != nil {
		return nil, err
	}
	return &info, nil
}

func (c *Sys) credentialTypeList(ctx context.Context, kind string) ([]string, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, "/v1/sys/cred/"+kind)
	r.Params.Set("warden-list", "true")
	var out struct {
		Keys []string `json:"keys"`
	}
	if err := c.dataRequest(ctx, r, &out, "credential type list"); err != nil {
		return nil, err
	}
	if out.Keys == nil {
		return []string{}, nil
	}
	return out.Keys, nil
}
