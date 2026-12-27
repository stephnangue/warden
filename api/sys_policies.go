package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// Policy type identifiers accepted by the typed policy methods. They are the
// path segment under sys/policies/.
const (
	PolicyTypeCBP = "cbp"
	PolicyTypeMCP = "mcp"
	PolicyTypeGit = "git"
)

// PolicyOutput represents policy information
type PolicyOutput struct {
	Name   string `json:"name"`
	Policy string `json:"policy"`
	// DataVersion is raised by every write to the policy. A check-and-set write
	// sends it as PolicyInput.CAS to replace exactly this version.
	DataVersion int `json:"data_version"`
	// CASRequired is set when every write to the policy must carry a matching
	// CAS.
	CASRequired bool `json:"cas_required"`
	// Warnings are non-fatal notices about the policy as stored, such as a
	// deprecated path. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// PolicyInput is a policy write.
type PolicyInput struct {
	// Policy is the policy document, in HCL or JSON.
	Policy string
	// CAS, when set, makes the write check-and-set: -1 writes only a policy
	// that doesn't exist yet, and any other value only over the policy whose
	// DataVersion it is (0 also matches a policy that doesn't exist). Nil
	// writes whatever is there, which a policy with CASRequired refuses.
	CAS *int
	// CASRequired makes every later write to the policy carry a matching CAS.
	// The write that sets it needs a CAS too. It is taken from each write,
	// not kept: a write that leaves it false lifts the requirement, and needs
	// a matching CAS to do so.
	CASRequired bool
}

// PolicyWriteOutput is the outcome of a policy write.
type PolicyWriteOutput struct {
	Name    string `json:"name"`
	Message string `json:"message"`
	// Warnings are non-fatal notices about the write, such as a parameter the
	// server ignored. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// PutPolicy creates or updates a capability-based policy
func (c *Sys) PutPolicy(name string, policy string) error {
	return c.PutPolicyWithContext(context.Background(), name, policy)
}

// PutPolicyWithContext creates or updates a capability-based policy with context
func (c *Sys) PutPolicyWithContext(ctx context.Context, name string, policy string) error {
	return c.PutPolicyOfTypeWithContext(ctx, PolicyTypeCBP, name, policy)
}

// PutPolicyOfType creates or updates a policy of the given type
func (c *Sys) PutPolicyOfType(policyType, name, policy string) error {
	return c.PutPolicyOfTypeWithContext(context.Background(), policyType, name, policy)
}

// PutPolicyOfTypeWithContext creates or updates a policy of the given type with context
func (c *Sys) PutPolicyOfTypeWithContext(ctx context.Context, policyType, name, policy string) error {
	_, err := c.WritePolicy(ctx, policyType, name, &PolicyInput{Policy: policy})
	return err
}

// WritePolicy creates or updates a policy of the given type, check-and-set
// when input.CAS is set, and returns the server's answer with its warnings.
//
// The client retries a write that fails with a 5xx (Config.MaxRetries). A
// check-and-set write whose first attempt was applied, its answer lost, fails
// its check on the retry: after such a failure, read the policy back and
// compare its DataVersion before writing again.
func (c *Sys) WritePolicy(ctx context.Context, policyType, name string, input *PolicyInput) (*PolicyWriteOutput, error) {
	if input == nil {
		return nil, errors.New("input cannot be nil")
	}

	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPost, fmt.Sprintf("/v1/sys/policies/%s/%s", policyType, name))

	body := map[string]any{
		"policy": input.Policy,
	}
	if input.CAS != nil {
		body["cas"] = *input.CAS
	}
	if input.CASRequired {
		body["cas_required"] = true
	}

	if err := r.SetJSONBody(body); err != nil {
		return nil, err
	}

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}

	output := &PolicyWriteOutput{}
	resource, perr := ParseResource(resp.Body)
	if perr != nil || resource == nil {
		// The policy is written; a body that does not parse only loses its
		// details.
		return output, nil
	}
	if n, ok := resource.Data["name"].(string); ok {
		output.Name = n
	}
	if msg, ok := resource.Data["message"].(string); ok {
		output.Message = msg
	}
	output.Warnings = resource.Warnings
	return output, nil
}

// GetPolicy retrieves a capability-based policy
func (c *Sys) GetPolicy(name string) (*PolicyOutput, error) {
	return c.GetPolicyWithContext(context.Background(), name)
}

// GetPolicyWithContext retrieves a capability-based policy with context
func (c *Sys) GetPolicyWithContext(ctx context.Context, name string) (*PolicyOutput, error) {
	return c.GetPolicyOfTypeWithContext(ctx, PolicyTypeCBP, name)
}

// GetPolicyOfType retrieves a policy of the given type
func (c *Sys) GetPolicyOfType(policyType, name string) (*PolicyOutput, error) {
	return c.GetPolicyOfTypeWithContext(context.Background(), policyType, name)
}

// GetPolicyOfTypeWithContext retrieves a policy of the given type with context
func (c *Sys) GetPolicyOfTypeWithContext(ctx context.Context, policyType, name string) (*PolicyOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, fmt.Sprintf("/v1/sys/policies/%s/%s", policyType, name))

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

	output := &PolicyOutput{}
	if name, ok := resource.Data["name"].(string); ok {
		output.Name = name
	}
	if policy, ok := resource.Data["policy"].(string); ok {
		output.Policy = policy
	}
	if v, ok := resource.Data["data_version"].(json.Number); ok {
		if n, err := v.Int64(); err == nil {
			output.DataVersion = int(n)
		}
	}
	if v, ok := resource.Data["cas_required"].(bool); ok {
		output.CASRequired = v
	}
	output.Warnings = resource.Warnings

	return output, nil
}

// ListPolicies lists all capability-based policies
func (c *Sys) ListPolicies() ([]string, error) {
	return c.ListPoliciesWithContext(context.Background())
}

// ListPoliciesWithContext lists capability-based policies with context
func (c *Sys) ListPoliciesWithContext(ctx context.Context) ([]string, error) {
	return c.ListPoliciesOfTypeWithContext(ctx, PolicyTypeCBP)
}

// ListPoliciesOfType lists all policies of the given type
func (c *Sys) ListPoliciesOfType(policyType string) ([]string, error) {
	return c.ListPoliciesOfTypeWithContext(context.Background(), policyType)
}

// ListPoliciesOfTypeWithContext lists policies of the given type with context
func (c *Sys) ListPoliciesOfTypeWithContext(ctx context.Context, policyType string) ([]string, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, fmt.Sprintf("/v1/sys/policies/%s", policyType))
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

	keysData, ok := resource.Data["keys"].([]interface{})
	if !ok {
		return []string{}, nil
	}

	keys := make([]string, 0, len(keysData))
	for _, item := range keysData {
		if key, ok := item.(string); ok {
			keys = append(keys, key)
		}
	}

	return keys, nil
}

// DeletePolicy deletes a capability-based policy
func (c *Sys) DeletePolicy(name string) error {
	return c.DeletePolicyWithContext(context.Background(), name)
}

// DeletePolicyWithContext deletes a capability-based policy with context
func (c *Sys) DeletePolicyWithContext(ctx context.Context, name string) error {
	return c.DeletePolicyOfTypeWithContext(ctx, PolicyTypeCBP, name)
}

// DeletePolicyOfType deletes a policy of the given type
func (c *Sys) DeletePolicyOfType(policyType, name string) error {
	return c.DeletePolicyOfTypeWithContext(context.Background(), policyType, name)
}

// DeletePolicyOfTypeWithContext deletes a policy of the given type with context
func (c *Sys) DeletePolicyOfTypeWithContext(ctx context.Context, policyType, name string) error {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/sys/policies/%s/%s", policyType, name))

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	return nil
}
