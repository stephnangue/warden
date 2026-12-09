package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// CreateCredentialSourceInput represents the input for creating a credential source
type CreateCredentialSourceInput struct {
	Type           string            `json:"-"`
	Config         map[string]string `json:"-"`
	RotationPeriod time.Duration     `json:"-"`
}

// MarshalJSON sends rotation_period as seconds to match TypeDurationSecond on the server.
func (i CreateCredentialSourceInput) MarshalJSON() ([]byte, error) {
	seconds, err := rotationPeriodSeconds(i.RotationPeriod)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Type           string            `json:"type"`
		Config         map[string]string `json:"config,omitempty"`
		RotationPeriod int64             `json:"rotation_period,omitempty"`
	}{
		Type:           i.Type,
		Config:         i.Config,
		RotationPeriod: seconds,
	})
}

// rotationPeriodSeconds is d in the whole seconds the server reads a
// rotation_period in. A period under a second would be sent as 0, which
// means no rotation, so it is refused, as is a negative one.
func rotationPeriodSeconds(d time.Duration) (int64, error) {
	if d < 0 || (d > 0 && d < time.Second) {
		return 0, fmt.Errorf("rotation_period %s: a rotation period is at least one second, or 0 for none", d)
	}
	return int64(d / time.Second), nil
}

// CreateCredentialSourceOutput represents the output after creating a credential source
type CreateCredentialSourceOutput struct {
	Name           string            `json:"name"`
	Type           string            `json:"type"`
	Config         map[string]string `json:"config,omitempty"`
	RotationPeriod time.Duration     `json:"rotation_period,omitempty"`
	Message        string            `json:"message"`
	// Warnings are non-fatal notices about the write, such as a secret it left
	// stored under keyless_enforcement_level=warn. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// CredentialSourceInfo represents credential source metadata
type CredentialSourceInfo struct {
	Name           string            `json:"name"`
	Type           string            `json:"type"`
	Config         map[string]string `json:"config,omitempty"`
	RotationPeriod time.Duration     `json:"rotation_period,omitempty"`
	NextRotation   string            `json:"next_rotation,omitempty"`
	LastRotation   string            `json:"last_rotation,omitempty"`
	// StoredSecrets names the long-lived secrets the source holds; nil when it
	// is keyless.
	StoredSecrets []string `json:"stored_secrets,omitempty"`
	// RotationManaged names the config keys the source's rotation rewrites,
	// of those its config holds: from the first rotation on, their values are
	// the rotation's, not the ones written. Nil when there are none.
	RotationManaged []string `json:"rotation_managed,omitempty"`
}

// UpdateCredentialSourceInput represents the input for updating a credential source
type UpdateCredentialSourceInput struct {
	Config map[string]string `json:"config,omitempty"`
	// RotationPeriod, when set, replaces the source's rotation period, sent in
	// whole seconds; one under a second is refused. Zero stops the rotation,
	// which a source type that requires one refuses (hvault, unless it
	// authenticates with oidc_federation). Nil keeps the period the source
	// has.
	RotationPeriod *time.Duration `json:"-"`
}

// UpdateCredentialSourceOutput represents the output after updating a credential source
type UpdateCredentialSourceOutput struct {
	Name    string `json:"name"`
	Message string `json:"message"`
	// Warnings are non-fatal notices about the write, such as a secret it left
	// stored under keyless_enforcement_level=warn. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// CreateCredentialSource creates a new credential source
func (c *Sys) CreateCredentialSource(name string, input *CreateCredentialSourceInput) (*CreateCredentialSourceOutput, error) {
	return c.CreateCredentialSourceWithContext(context.Background(), name, input)
}

// CreateCredentialSourceWithContext creates a new credential source with context
func (c *Sys) CreateCredentialSourceWithContext(ctx context.Context, name string, input *CreateCredentialSourceInput) (*CreateCredentialSourceOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPost, fmt.Sprintf("/v1/sys/cred/sources/%s", name))

	if input == nil {
		return nil, errors.New("input cannot be nil")
	}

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

	output := &CreateCredentialSourceOutput{}
	if n, ok := resource.Data["name"].(string); ok {
		output.Name = n
	}
	if t, ok := resource.Data["type"].(string); ok {
		output.Type = t
	}
	if msg, ok := resource.Data["message"].(string); ok {
		output.Message = msg
	}
	if cfg := parseConfigMap(resource.Data["config"]); cfg != nil {
		output.Config = cfg
	}
	if rp, ok := resource.Data["rotation_period"]; ok {
		output.RotationPeriod = parseDurationFromSeconds(rp)
	}
	output.Warnings = resource.Warnings

	return output, nil
}

// GetCredentialSource retrieves information about a specific credential source
func (c *Sys) GetCredentialSource(name string) (*CredentialSourceInfo, error) {
	return c.GetCredentialSourceWithContext(context.Background(), name)
}

// GetCredentialSourceWithContext retrieves credential source information with context
func (c *Sys) GetCredentialSourceWithContext(ctx context.Context, name string) (*CredentialSourceInfo, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, fmt.Sprintf("/v1/sys/cred/sources/%s", name))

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

	source := &CredentialSourceInfo{}
	if n, ok := resource.Data["name"].(string); ok {
		source.Name = n
	}
	if t, ok := resource.Data["type"].(string); ok {
		source.Type = t
	}
	if cfg := parseConfigMap(resource.Data["config"]); cfg != nil {
		source.Config = cfg
	}
	if rp, ok := resource.Data["rotation_period"]; ok {
		source.RotationPeriod = parseDurationFromSeconds(rp)
	}
	if nr, ok := resource.Data["next_rotation"].(string); ok {
		source.NextRotation = nr
	}
	if lr, ok := resource.Data["last_rotation"].(string); ok {
		source.LastRotation = lr
	}
	source.StoredSecrets = parseStringList(resource.Data["stored_secrets"])
	source.RotationManaged = parseStringList(resource.Data["rotation_managed"])

	return source, nil
}

// ListCredentialSources lists all credential sources
func (c *Sys) ListCredentialSources() ([]*CredentialSourceInfo, error) {
	return c.ListCredentialSourcesWithContext(context.Background())
}

// ListCredentialSourcesWithContext lists credential sources with context
func (c *Sys) ListCredentialSourcesWithContext(ctx context.Context) ([]*CredentialSourceInfo, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, "/v1/sys/cred/sources")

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

	sourcesData, ok := resource.Data["sources"].([]any)
	if !ok {
		return []*CredentialSourceInfo{}, nil
	}

	sources := make([]*CredentialSourceInfo, 0, len(sourcesData))
	for _, item := range sourcesData {
		sourceMap, ok := item.(map[string]any)
		if !ok {
			continue
		}

		source := &CredentialSourceInfo{}
		if n, ok := sourceMap["name"].(string); ok {
			source.Name = n
		}
		if t, ok := sourceMap["type"].(string); ok {
			source.Type = t
		}
		if cfg := parseConfigMap(sourceMap["config"]); cfg != nil {
			source.Config = cfg
		}
		if rp, ok := sourceMap["rotation_period"]; ok {
			source.RotationPeriod = parseDurationFromSeconds(rp)
		}
		source.StoredSecrets = parseStringList(sourceMap["stored_secrets"])
		source.RotationManaged = parseStringList(sourceMap["rotation_managed"])

		sources = append(sources, source)
	}

	return sources, nil
}

// UpdateCredentialSource updates a credential source
func (c *Sys) UpdateCredentialSource(name string, input *UpdateCredentialSourceInput) (*UpdateCredentialSourceOutput, error) {
	return c.UpdateCredentialSourceWithContext(context.Background(), name, input)
}

// UpdateCredentialSourceWithContext updates a credential source with context
func (c *Sys) UpdateCredentialSourceWithContext(ctx context.Context, name string, input *UpdateCredentialSourceInput) (*UpdateCredentialSourceOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPut, fmt.Sprintf("/v1/sys/cred/sources/%s", name))

	if input == nil {
		input = &UpdateCredentialSourceInput{}
	}

	// Convert to API request format (durations to seconds)
	reqBody := make(map[string]any)
	if len(input.Config) > 0 {
		reqBody["config"] = input.Config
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

	output := &UpdateCredentialSourceOutput{}
	if n, ok := resource.Data["name"].(string); ok {
		output.Name = n
	}
	if msg, ok := resource.Data["message"].(string); ok {
		output.Message = msg
	}
	output.Warnings = resource.Warnings

	return output, nil
}

// DeleteCredentialSource deletes a credential source
func (c *Sys) DeleteCredentialSource(name string) error {
	return c.DeleteCredentialSourceWithContext(context.Background(), name)
}

// DeleteCredentialSourceWithContext deletes a credential source with context
func (c *Sys) DeleteCredentialSourceWithContext(ctx context.Context, name string) error {
	_, err := c.DeleteCredentialSourceWithWarnings(ctx, name)
	return err
}

// DeleteCredentialSourceWithWarnings is DeleteCredentialSourceWithContext that
// also returns the server's non-fatal warnings (nil when there are none), such
// as credentials of the source that could not be revoked.
func (c *Sys) DeleteCredentialSourceWithWarnings(ctx context.Context, name string) ([]string, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/sys/cred/sources/%s", name))

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}
	resource, perr := ParseResource(resp.Body)
	if perr != nil || resource == nil {
		// The source is deleted; a body that does not parse only loses warnings.
		return nil, nil
	}
	return resource.Warnings, nil
}
