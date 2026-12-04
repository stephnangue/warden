package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// CreateNamespaceInput represents the input for creating a namespace
type CreateNamespaceInput struct {
	CustomMetadata map[string]string `json:"custom_metadata,omitempty"`
	// EnableBuiltinRoles, when set, makes the built-in operator roles
	// resolvable in the new namespace. Nil leaves them off.
	EnableBuiltinRoles *bool `json:"enable_builtin_roles,omitempty"`
}

// CreateNamespaceOutput represents the output after creating a namespace
type CreateNamespaceOutput struct {
	ID                 string            `json:"id"`
	Path               string            `json:"path"`
	CustomMetadata     map[string]string `json:"custom_metadata,omitempty"`
	EnableBuiltinRoles bool              `json:"enable_builtin_roles"`
	Message            string            `json:"message"`
	// Warnings are non-fatal notices about the write, such as a parameter the
	// server did not recognize. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// GetNamespaceOutput represents namespace information
type GetNamespaceOutput struct {
	ID             string            `json:"id"`
	Path           string            `json:"path"`
	CustomMetadata map[string]string `json:"custom_metadata,omitempty"`
	Tainted        bool              `json:"tainted"`
	Uuid           string            `json:"uuid"`
	Locked         bool              `json:"locked"`
	// EnableBuiltinRoles reports whether the built-in operator roles resolve
	// in the namespace.
	EnableBuiltinRoles bool `json:"enable_builtin_roles"`
	// Warnings are non-fatal notices about the namespace, such as a metadata
	// key that no longer has an effect. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// NamespaceInfo represents namespace metadata
type NamespaceInfo struct {
	Path               string            `json:"path"`
	ID                 string            `json:"id"`
	CustomMetadata     map[string]string `json:"custom_metadata,omitempty"`
	EnableBuiltinRoles bool              `json:"enable_builtin_roles"`
}

// UpdateNamespaceInput represents the input for updating a namespace
type UpdateNamespaceInput struct {
	// CustomMetadata, when non-nil, replaces the namespace's metadata: an
	// empty map clears it. Nil leaves the metadata as it is.
	CustomMetadata map[string]string `json:"custom_metadata,omitzero"`
	// EnableBuiltinRoles, when set, turns the built-in operator roles on or
	// off in the namespace. Nil leaves the setting as it is.
	EnableBuiltinRoles *bool `json:"enable_builtin_roles,omitempty"`
}

// UpdateNamespaceOutput represents the output after updating a namespace
type UpdateNamespaceOutput struct {
	ID                 string            `json:"id"`
	Path               string            `json:"path"`
	CustomMetadata     map[string]string `json:"custom_metadata,omitempty"`
	EnableBuiltinRoles bool              `json:"enable_builtin_roles"`
	Message            string            `json:"message"`
	// Warnings are non-fatal notices about the write, such as a parameter the
	// server did not recognize. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// CreateNamespace creates a new namespace at the specified path
func (c *Sys) CreateNamespace(path string, input *CreateNamespaceInput) (*CreateNamespaceOutput, error) {
	return c.CreateNamespaceWithContext(context.Background(), path, input)
}

// CreateNamespaceWithContext creates a new namespace with context
func (c *Sys) CreateNamespaceWithContext(ctx context.Context, path string, input *CreateNamespaceInput) (*CreateNamespaceOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPost, fmt.Sprintf("/v1/sys/namespaces/%s", path))

	if input == nil {
		input = &CreateNamespaceInput{}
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

	output := &CreateNamespaceOutput{}
	if id, ok := resource.Data["id"].(string); ok {
		output.ID = id
	}
	if p, ok := resource.Data["path"].(string); ok {
		output.Path = p
	}
	if msg, ok := resource.Data["message"].(string); ok {
		output.Message = msg
	}
	if cm := parseConfigMap(resource.Data["custom_metadata"]); cm != nil {
		output.CustomMetadata = cm
	}
	if e, ok := resource.Data["enable_builtin_roles"].(bool); ok {
		output.EnableBuiltinRoles = e
	}
	output.Warnings = resource.Warnings

	return output, nil
}

// GetNamespace retrieves information about a specific namespace
func (c *Sys) GetNamespace(path string) (*GetNamespaceOutput, error) {
	return c.GetNamespaceWithContext(context.Background(), path)
}

// GetNamespaceWithContext retrieves namespace information with context
func (c *Sys) GetNamespaceWithContext(ctx context.Context, path string) (*GetNamespaceOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, fmt.Sprintf("/v1/sys/namespaces/%s", path))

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

	output := &GetNamespaceOutput{}
	if id, ok := resource.Data["id"].(string); ok {
		output.ID = id
	}
	if p, ok := resource.Data["path"].(string); ok {
		output.Path = p
	}
	if l, ok := resource.Data["locked"].(bool); ok {
		output.Locked = l
	}
	if t, ok := resource.Data["tainted"].(bool); ok {
		output.Tainted = t
	}
	if uuid, ok := resource.Data["uuid"].(string); ok {
		output.Uuid = uuid
	}
	if cm := parseConfigMap(resource.Data["custom_metadata"]); cm != nil {
		output.CustomMetadata = cm
	}
	if e, ok := resource.Data["enable_builtin_roles"].(bool); ok {
		output.EnableBuiltinRoles = e
	}
	output.Warnings = resource.Warnings

	return output, nil
}

// ListNamespaces lists all namespaces
func (c *Sys) ListNamespaces(recursive bool, includeParent bool) ([]*NamespaceInfo, error) {
	return c.ListNamespacesWithContext(context.Background(), recursive, includeParent)
}

// ListNamespacesWithContext lists namespaces with context
func (c *Sys) ListNamespacesWithContext(ctx context.Context, recursive bool, includeParent bool) ([]*NamespaceInfo, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, "/v1/sys/namespaces")

	r.Params.Set("warden-list", "true")
	if recursive {
		r.Params.Set("recursive", "true")
	}
	if includeParent {
		r.Params.Set("include_parent", "true")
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

	namespacesData, ok := resource.Data["namespaces"].([]interface{})
	if !ok {
		return []*NamespaceInfo{}, nil
	}

	namespaces := make([]*NamespaceInfo, 0, len(namespacesData))
	for _, item := range namespacesData {
		nsMap, ok := item.(map[string]interface{})
		if !ok {
			continue
		}

		ns := &NamespaceInfo{}
		if id, ok := nsMap["id"].(string); ok {
			ns.ID = id
		}
		if path, ok := nsMap["path"].(string); ok {
			ns.Path = path
		}
		if cm := parseConfigMap(nsMap["custom_metadata"]); cm != nil {
			ns.CustomMetadata = cm
		}
		if e, ok := nsMap["enable_builtin_roles"].(bool); ok {
			ns.EnableBuiltinRoles = e
		}

		namespaces = append(namespaces, ns)
	}

	return namespaces, nil
}

// UpdateNamespace updates a namespace's metadata
func (c *Sys) UpdateNamespace(path string, input *UpdateNamespaceInput) (*UpdateNamespaceOutput, error) {
	return c.UpdateNamespaceWithContext(context.Background(), path, input)
}

// UpdateNamespaceWithContext updates a namespace with context
func (c *Sys) UpdateNamespaceWithContext(ctx context.Context, path string, input *UpdateNamespaceInput) (*UpdateNamespaceOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPut, fmt.Sprintf("/v1/sys/namespaces/%s", path))

	if input == nil {
		input = &UpdateNamespaceInput{}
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

	output := &UpdateNamespaceOutput{}
	if id, ok := resource.Data["id"].(string); ok {
		output.ID = id
	}
	if p, ok := resource.Data["path"].(string); ok {
		output.Path = p
	}
	if msg, ok := resource.Data["message"].(string); ok {
		output.Message = msg
	}
	if cm := parseConfigMap(resource.Data["custom_metadata"]); cm != nil {
		output.CustomMetadata = cm
	}
	if e, ok := resource.Data["enable_builtin_roles"].(bool); ok {
		output.EnableBuiltinRoles = e
	}
	output.Warnings = resource.Warnings

	return output, nil
}

// The Status of a DeleteNamespaceOutput.
const (
	// NamespaceDeleteInProgress: the namespace is being deleted. The
	// deletion runs in the background; the namespace reads as tainted until
	// it is done.
	NamespaceDeleteInProgress = "in_progress"
	// NamespaceDeleteAbsent: the path held no namespace. Not an error: a
	// delete is idempotent.
	NamespaceDeleteAbsent = "absent"
)

// DeleteNamespaceOutput is the server's answer to deleting a namespace.
type DeleteNamespaceOutput struct {
	// Status is NamespaceDeleteInProgress or NamespaceDeleteAbsent. Empty
	// when the answer carried none, as a server answering 204 does.
	Status string `json:"status,omitempty"`
	// Message is the server's prose; read Status, not Message.
	Message string `json:"message,omitempty"`
	// Warnings are non-fatal notices about the delete. Nil when there are
	// none.
	Warnings []string `json:"warnings,omitempty"`
}

// DeleteNamespace deletes a namespace
func (c *Sys) DeleteNamespace(path string) error {
	return c.DeleteNamespaceWithContext(context.Background(), path)
}

// DeleteNamespaceWithContext deletes a namespace with context
func (c *Sys) DeleteNamespaceWithContext(ctx context.Context, path string) error {
	_, err := c.DeleteNamespaceWithWarnings(ctx, path)
	return err
}

// DeleteNamespaceWithWarnings is DeleteNamespaceWithContext that also returns
// the server's answer: whether the namespace is being deleted or was not
// there, and the server's warnings. The output is non-nil whenever the error
// is nil.
func (c *Sys) DeleteNamespaceWithWarnings(ctx context.Context, path string) (*DeleteNamespaceOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/sys/namespaces/%s", path))

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}

	// The delete is made once the server answered without an error, so an
	// answer that does not parse, or none, gives an empty output.
	out := &DeleteNamespaceOutput{}
	resource, perr := ParseResource(resp.Body)
	if perr != nil || resource == nil {
		return out, nil
	}
	out.Status, _ = resource.Data["status"].(string)
	out.Message, _ = resource.Data["message"].(string)
	out.Warnings = resource.Warnings
	return out, nil
}
