package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// CreateCredentialSpecInput represents the input for creating a credential spec
type CreateCredentialSpecInput struct {
	Type           string            `json:"type"`
	Source         string            `json:"source"`
	Config         map[string]string `json:"config,omitempty"`
	MinTTL         time.Duration     `json:"min_ttl"`
	MaxTTL         time.Duration     `json:"max_ttl"`
	RotationPeriod time.Duration     `json:"rotation_period,omitempty"` // 0 means no rotation
}

// CreateCredentialSpecOutput represents the output after creating a credential spec
type CreateCredentialSpecOutput struct {
	Name           string            `json:"name"`
	Type           string            `json:"type"`
	Source         string            `json:"source"`
	Config         map[string]string `json:"config,omitempty"`
	MinTTL         time.Duration     `json:"min_ttl"`
	MaxTTL         time.Duration     `json:"max_ttl"`
	RotationPeriod time.Duration     `json:"rotation_period,omitempty"`
	Message        string            `json:"message"`
	// Warnings are non-fatal notices about the stored spec — e.g. an assertion_ttl
	// the issuer will cap at mint. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// CredentialSpecInfo represents credential spec metadata
type CredentialSpecInfo struct {
	Name           string            `json:"name"`
	Type           string            `json:"type"`
	Source         string            `json:"source"`
	Config         map[string]string `json:"config,omitempty"`
	MinTTL         time.Duration     `json:"min_ttl"`
	MaxTTL         time.Duration     `json:"max_ttl"`
	RotationPeriod time.Duration     `json:"rotation_period,omitempty"`
	// Connected reports whether an interactive connect-flow spec (e.g. OAuth2
	// authorization_code) has a sealed credential. Always false for spec types
	// that don't use a connect flow.
	Connected bool `json:"connected,omitempty"`
	// StoredSecrets names the long-lived secrets the spec holds in its own
	// config; nil when it holds none.
	StoredSecrets []string `json:"stored_secrets,omitempty"`
	// RotationManaged names the config keys the source's spec rotation
	// rewrites, of those the spec's config holds: from the first rotation on,
	// their values are the rotation's, not the ones written. Nil when there
	// are none.
	RotationManaged []string `json:"rotation_managed,omitempty"`
	// Trust is what the upstream of a warden_assertion spec has to check in the
	// JWT it is handed: issuer, jwks_uri, audience, subject_prefix and
	// role_prefix. Nil for a spec on any other source, and while the OIDC issuer
	// is off.
	Trust map[string]string `json:"trust,omitempty"`
}

// UpdateCredentialSpecInput represents the input for updating a credential spec
type UpdateCredentialSpecInput struct {
	Config         map[string]string `json:"config,omitempty"`
	MinTTL         *time.Duration    `json:"min_ttl,omitempty"`
	MaxTTL         *time.Duration    `json:"max_ttl,omitempty"`
	RotationPeriod *time.Duration    `json:"rotation_period,omitempty"` // nil means no change, 0 disables rotation
}

// UpdateCredentialSpecOutput represents the output after updating a credential spec
type UpdateCredentialSpecOutput struct {
	Name    string `json:"name"`
	Message string `json:"message"`
	// Warnings are non-fatal notices about the stored spec — e.g. an assertion_ttl
	// the issuer will cap at mint. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// CreateCredentialSpec creates a new credential spec
func (c *Sys) CreateCredentialSpec(name string, input *CreateCredentialSpecInput) (*CreateCredentialSpecOutput, error) {
	return c.CreateCredentialSpecWithContext(context.Background(), name, input)
}

// CreateCredentialSpecWithContext creates a new credential spec with context
func (c *Sys) CreateCredentialSpecWithContext(ctx context.Context, name string, input *CreateCredentialSpecInput) (*CreateCredentialSpecOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPost, fmt.Sprintf("/v1/sys/cred/specs/%s", name))

	if input == nil {
		return nil, errors.New("input cannot be nil")
	}

	// Convert to API request format (durations to seconds)
	reqBody := map[string]interface{}{
		"type":    input.Type,
		"source":  input.Source,
		"min_ttl": int64(input.MinTTL.Seconds()),
		"max_ttl": int64(input.MaxTTL.Seconds()),
	}
	if input.Config != nil {
		reqBody["config"] = input.Config
	}
	if input.RotationPeriod != 0 {
		seconds, err := rotationPeriodSeconds(input.RotationPeriod)
		if err != nil {
			return nil, err
		}
		reqBody["rotation_period"] = seconds
	}

	if err := r.SetJSONBody(reqBody); err != nil {
		return nil, err
	}

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	resource, err := ParseResource(resp.Body)
	if err != nil {
		return nil, err
	}
	if resource == nil || resource.Data == nil {
		return nil, errors.New("data from server response is empty")
	}

	output := &CreateCredentialSpecOutput{}
	if n, ok := resource.Data["name"].(string); ok {
		output.Name = n
	}
	if t, ok := resource.Data["type"].(string); ok {
		output.Type = t
	}
	if src, ok := resource.Data["source"].(string); ok {
		output.Source = src
	}
	if msg, ok := resource.Data["message"].(string); ok {
		output.Message = msg
	}
	if cfg := parseConfigMap(resource.Data["config"]); cfg != nil {
		output.Config = cfg
	}
	if v, ok := resource.Data["min_ttl"]; ok {
		output.MinTTL = parseDurationFromSeconds(v)
	}
	if v, ok := resource.Data["max_ttl"]; ok {
		output.MaxTTL = parseDurationFromSeconds(v)
	}
	if v, ok := resource.Data["rotation_period"]; ok {
		output.RotationPeriod = parseDurationFromSeconds(v)
	}
	output.Warnings = resource.Warnings

	return output, nil
}

// GetCredentialSpec retrieves information about a specific credential spec
func (c *Sys) GetCredentialSpec(name string) (*CredentialSpecInfo, error) {
	return c.GetCredentialSpecWithContext(context.Background(), name)
}

// GetCredentialSpecWithContext retrieves credential spec information with context
func (c *Sys) GetCredentialSpecWithContext(ctx context.Context, name string) (*CredentialSpecInfo, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, fmt.Sprintf("/v1/sys/cred/specs/%s", name))

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	resource, err := ParseResource(resp.Body)
	if err != nil {
		return nil, err
	}
	if resource == nil || resource.Data == nil {
		return nil, errors.New("data from server response is empty")
	}

	spec := &CredentialSpecInfo{}
	if n, ok := resource.Data["name"].(string); ok {
		spec.Name = n
	}
	if t, ok := resource.Data["type"].(string); ok {
		spec.Type = t
	}
	if src, ok := resource.Data["source"].(string); ok {
		spec.Source = src
	}
	if cfg := parseConfigMap(resource.Data["config"]); cfg != nil {
		spec.Config = cfg
	}
	if v, ok := resource.Data["min_ttl"]; ok {
		spec.MinTTL = parseDurationFromSeconds(v)
	}
	if v, ok := resource.Data["max_ttl"]; ok {
		spec.MaxTTL = parseDurationFromSeconds(v)
	}
	if v, ok := resource.Data["rotation_period"]; ok {
		spec.RotationPeriod = parseDurationFromSeconds(v)
	}
	if v, ok := resource.Data["connected"].(bool); ok {
		spec.Connected = v
	}
	spec.StoredSecrets = parseStringList(resource.Data["stored_secrets"])
	spec.RotationManaged = parseStringList(resource.Data["rotation_managed"])
	spec.Trust = parseConfigMap(resource.Data["trust"])

	return spec, nil
}

// ListCredentialSpecs lists all credential specs
func (c *Sys) ListCredentialSpecs() ([]*CredentialSpecInfo, error) {
	return c.ListCredentialSpecsWithContext(context.Background())
}

// ListCredentialSpecsWithContext lists credential specs with context
func (c *Sys) ListCredentialSpecsWithContext(ctx context.Context) ([]*CredentialSpecInfo, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, "/v1/sys/cred/specs")

	r.Params.Set("warden-list", "true")

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	resource, err := ParseResource(resp.Body)
	if err != nil {
		return nil, err
	}
	if resource == nil || resource.Data == nil {
		return nil, errors.New("data from server response is empty")
	}

	specsData, ok := resource.Data["specs"].([]interface{})
	if !ok {
		return []*CredentialSpecInfo{}, nil
	}

	specs := make([]*CredentialSpecInfo, 0, len(specsData))
	for _, item := range specsData {
		specMap, ok := item.(map[string]interface{})
		if !ok {
			continue
		}

		spec := &CredentialSpecInfo{}
		if n, ok := specMap["name"].(string); ok {
			spec.Name = n
		}
		if t, ok := specMap["type"].(string); ok {
			spec.Type = t
		}
		if src, ok := specMap["source"].(string); ok {
			spec.Source = src
		}
		if cfg := parseConfigMap(specMap["config"]); cfg != nil {
			spec.Config = cfg
		}
		if v, ok := specMap["min_ttl"]; ok {
			spec.MinTTL = parseDurationFromSeconds(v)
		}
		if v, ok := specMap["max_ttl"]; ok {
			spec.MaxTTL = parseDurationFromSeconds(v)
		}
		if v, ok := specMap["rotation_period"]; ok {
			spec.RotationPeriod = parseDurationFromSeconds(v)
		}
		spec.StoredSecrets = parseStringList(specMap["stored_secrets"])
		spec.RotationManaged = parseStringList(specMap["rotation_managed"])

		specs = append(specs, spec)
	}

	return specs, nil
}

// UpdateCredentialSpec updates a credential spec
func (c *Sys) UpdateCredentialSpec(name string, input *UpdateCredentialSpecInput) (*UpdateCredentialSpecOutput, error) {
	return c.UpdateCredentialSpecWithContext(context.Background(), name, input)
}

// UpdateCredentialSpecWithContext updates a credential spec with context
func (c *Sys) UpdateCredentialSpecWithContext(ctx context.Context, name string, input *UpdateCredentialSpecInput) (*UpdateCredentialSpecOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPut, fmt.Sprintf("/v1/sys/cred/specs/%s", name))

	if input == nil {
		input = &UpdateCredentialSpecInput{}
	}

	// Convert to API request format (durations to seconds)
	reqBody := make(map[string]interface{})
	if input.Config != nil {
		reqBody["config"] = input.Config
	}
	if input.MinTTL != nil {
		reqBody["min_ttl"] = int64(input.MinTTL.Seconds())
	}
	if input.MaxTTL != nil {
		reqBody["max_ttl"] = int64(input.MaxTTL.Seconds())
	}
	if input.RotationPeriod != nil {
		seconds, err := rotationPeriodSeconds(*input.RotationPeriod)
		if err != nil {
			return nil, err
		}
		reqBody["rotation_period"] = seconds
	}

	if err := r.SetJSONBody(reqBody); err != nil {
		return nil, err
	}

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	resource, err := ParseResource(resp.Body)
	if err != nil {
		return nil, err
	}
	if resource == nil || resource.Data == nil {
		return nil, errors.New("data from server response is empty")
	}

	output := &UpdateCredentialSpecOutput{}
	if n, ok := resource.Data["name"].(string); ok {
		output.Name = n
	}
	if msg, ok := resource.Data["message"].(string); ok {
		output.Message = msg
	}
	output.Warnings = resource.Warnings

	return output, nil
}

// DeleteCredentialSpec deletes a credential spec
func (c *Sys) DeleteCredentialSpec(name string) error {
	return c.DeleteCredentialSpecWithContext(context.Background(), name)
}

// DeleteCredentialSpecWithContext deletes a credential spec with context
func (c *Sys) DeleteCredentialSpecWithContext(ctx context.Context, name string) error {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/sys/cred/specs/%s", name))

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	return nil
}

// AuthorizeCredentialSpecInput is the input for building a connect authorize URL.
type AuthorizeCredentialSpecInput struct {
	RedirectURI   string `json:"redirect_uri"`
	State         string `json:"state,omitempty"`
	CodeChallenge string `json:"code_challenge,omitempty"`
}

// AuthorizeCredentialSpecOutput carries the provider authorize URL.
type AuthorizeCredentialSpecOutput struct {
	Name         string `json:"name"`
	AuthorizeURL string `json:"authorize_url"`

	// Issuer is the identifier an RFC 9207 "iss" callback parameter must
	// match, empty when the source records none. It rides the authorize
	// response because the comparison happens at the callback, before the
	// code is sent back to be redeemed.
	Issuer string `json:"issuer,omitempty"`

	// Warnings are non-fatal notices about the write, such as a secret it left
	// stored under keyless_enforcement_level=warn. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// ConnectCredentialSpecInput is the input for completing the connect flow.
type ConnectCredentialSpecInput struct {
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	CodeVerifier string `json:"code_verifier,omitempty"`
}

// ConnectCredentialSpecOutput carries the connect result.
type ConnectCredentialSpecOutput struct {
	Name        string `json:"name"`
	Connected   bool   `json:"connected"`
	Reconnected bool   `json:"reconnected"`
	Message     string `json:"message"`
	// Warnings are non-fatal notices about the write, such as a secret it left
	// stored under keyless_enforcement_level=warn. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// AuthorizeCredentialSpec builds the provider authorize URL for a spec's connect flow.
func (c *Sys) AuthorizeCredentialSpec(name string, input *AuthorizeCredentialSpecInput) (*AuthorizeCredentialSpecOutput, error) {
	return c.AuthorizeCredentialSpecWithContext(context.Background(), name, input)
}

// AuthorizeCredentialSpecWithContext builds the authorize URL with context.
func (c *Sys) AuthorizeCredentialSpecWithContext(ctx context.Context, name string, input *AuthorizeCredentialSpecInput) (*AuthorizeCredentialSpecOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	if input == nil {
		return nil, errors.New("input cannot be nil")
	}

	r := c.c.NewRequest(http.MethodPost, fmt.Sprintf("/v1/sys/cred/specs/%s/authorize", name))
	if err := r.SetJSONBody(input); err != nil {
		return nil, err
	}

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	resource, err := ParseResource(resp.Body)
	if err != nil {
		return nil, err
	}
	if resource == nil || resource.Data == nil {
		return nil, errors.New("data from server response is empty")
	}

	output := &AuthorizeCredentialSpecOutput{}
	if v, ok := resource.Data["name"].(string); ok {
		output.Name = v
	}
	if v, ok := resource.Data["authorize_url"].(string); ok {
		output.AuthorizeURL = v
	}
	if v, ok := resource.Data["issuer"].(string); ok {
		output.Issuer = v
	}
	output.Warnings = resource.Warnings
	return output, nil
}

// ConnectCredentialSpec completes the connect flow by exchanging the authorization code.
func (c *Sys) ConnectCredentialSpec(name string, input *ConnectCredentialSpecInput) (*ConnectCredentialSpecOutput, error) {
	return c.ConnectCredentialSpecWithContext(context.Background(), name, input)
}

// ConnectCredentialSpecWithContext completes the connect flow with context.
func (c *Sys) ConnectCredentialSpecWithContext(ctx context.Context, name string, input *ConnectCredentialSpecInput) (*ConnectCredentialSpecOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	if input == nil {
		return nil, errors.New("input cannot be nil")
	}

	r := c.c.NewRequest(http.MethodPost, fmt.Sprintf("/v1/sys/cred/specs/%s/connect", name))
	if err := r.SetJSONBody(input); err != nil {
		return nil, err
	}

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	resource, err := ParseResource(resp.Body)
	if err != nil {
		return nil, err
	}
	if resource == nil || resource.Data == nil {
		return nil, errors.New("data from server response is empty")
	}

	output := &ConnectCredentialSpecOutput{}
	if v, ok := resource.Data["name"].(string); ok {
		output.Name = v
	}
	if v, ok := resource.Data["connected"].(bool); ok {
		output.Connected = v
	}
	if v, ok := resource.Data["reconnected"].(bool); ok {
		output.Reconnected = v
	}
	if v, ok := resource.Data["message"].(string); ok {
		output.Message = v
	}
	output.Warnings = resource.Warnings
	return output, nil
}
