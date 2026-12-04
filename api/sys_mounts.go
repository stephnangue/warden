package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-viper/mapstructure/v2"
)

func (c *Sys) ListMounts() (map[string]*MountOutput, error) {
	return c.ListMountsWithContext(context.Background())
}

func (c *Sys) ListMountsWithContext(ctx context.Context) (map[string]*MountOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, "/v1/sys/providers")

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

	// Extract the mounts field from the response data
	// The Huma framework returns: {"mounts": {...}, "$schema": "..."}
	mountsData, ok := resource.Data["mounts"]
	if !ok {
		return nil, errors.New("mounts field not found in response")
	}

	mounts := map[string]*MountOutput{}
	err = mapstructure.Decode(mountsData, &mounts)
	if err != nil {
		return nil, err
	}

	return mounts, nil
}

func (c *Sys) Mount(path string, mountInfo *MountInput) error {
	return c.MountWithContext(context.Background(), path, mountInfo)
}

func (c *Sys) MountWithContext(ctx context.Context, path string, mountInfo *MountInput) error {
	_, err := c.MountWithWarnings(ctx, path, mountInfo)
	return err
}

// MountWithWarnings is MountWithContext that also returns the server's
// answer: the new provider's accessor and path, and its non-fatal warnings.
// The output is non-nil whenever the error is nil.
func (c *Sys) MountWithWarnings(ctx context.Context, path string, mountInfo *MountInput) (*EnableOutput, error) {
	return c.enable(ctx, http.MethodPost, fmt.Sprintf("/v1/sys/providers/%s", path), mountInfo)
}

// EnableOutput is the server's answer to enabling an auth method, a provider
// or an audit device.
type EnableOutput struct {
	// Accessor is the new mount's accessor. Empty when the answer carried
	// none, as a server answering 204 does.
	Accessor string `json:"accessor,omitempty"`
	// Path is the mount path as the server answers it, with its trailing
	// slash (e.g. "github/").
	Path    string `json:"path,omitempty"`
	Message string `json:"message,omitempty"`
	// Warnings are non-fatal notices about the write, such as a parameter the
	// server did not recognize. Nil when there are none.
	Warnings []string `json:"warnings,omitempty"`
}

// enable sends an enable request and reads the server's answer. The mount
// exists once the server answered without an error, so an answer that does
// not parse, or none, gives an empty output rather than an error.
func (c *Sys) enable(ctx context.Context, method, path string, body any) (*EnableOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(method, path)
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

	out := &EnableOutput{}
	resource, perr := ParseResource(resp.Body)
	if perr != nil || resource == nil {
		return out, nil
	}
	out.Accessor, _ = resource.Data["accessor"].(string)
	out.Path, _ = resource.Data["path"].(string)
	out.Message, _ = resource.Data["message"].(string)
	out.Warnings = resource.Warnings
	return out, nil
}

func (c *Sys) Unmount(path string) error {
	return c.UnmountWithContext(context.Background(), path)
}

func (c *Sys) UnmountWithContext(ctx context.Context, path string) error {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/sys/providers/%s", path))

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if resp != nil {
		defer resp.Body.Close()
	}
	return err
}

func (c *Sys) TuneMount(path string, config map[string]any) error {
	return c.TuneMountWithContext(context.Background(), path, config)
}

func (c *Sys) TuneMountWithContext(ctx context.Context, path string, config map[string]any) error {
	_, err := c.TuneMountWithWarnings(ctx, path, config)
	return err
}

// TuneMountWithWarnings is TuneMountWithContext that also returns the
// server's non-fatal warnings (nil when there are none), such as a parameter
// it ignored.
func (c *Sys) TuneMountWithWarnings(ctx context.Context, path string, config map[string]any) ([]string, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	// Trim a trailing slash so a normalized mount path ("aws/") doesn't
	// produce a double slash before the "/tune" suffix.
	path = strings.TrimSuffix(path, "/")
	r := c.c.NewRequest(http.MethodPost, fmt.Sprintf("/v1/sys/providers/%s/tune", path))

	// Tunable fields (currently just "description") are sent at the top level.
	if err := r.SetJSONBody(config); err != nil {
		return nil, err
	}

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}

	resource, perr := ParseResource(resp.Body)
	if perr != nil || resource == nil {
		// The mount is tuned; a body that does not parse only loses warnings.
		return nil, nil
	}
	return resource.Warnings, nil
}

func (c *Sys) MountConfig(path string) (map[string]any, error) {
	return c.MountConfigWithContext(context.Background(), path)
}

// MountConfigWithContext returns what the server says of the provider mounted
// at path: its type, description, accessor and the config it was created with,
// sensitive fields masked. The tune path takes writes only; this reads the
// mount itself.
func (c *Sys) MountConfigWithContext(ctx context.Context, path string) (map[string]any, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	path = strings.TrimSuffix(path, "/")
	r := c.c.NewRequest(http.MethodGet, fmt.Sprintf("/v1/sys/providers/%s", path))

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

	var result map[string]any
	err = mapstructure.Decode(resource.Data, &result)
	if err != nil {
		return nil, err
	}

	return result, err
}

func (c *Sys) MountInfo(path string) (*MountOutput, error) {
	return c.MountInfoWithContext(context.Background(), path)
}

func (c *Sys) MountInfoWithContext(ctx context.Context, path string) (*MountOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, fmt.Sprintf("/v1/sys/providers/%s", path))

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

	var result MountOutput
	err = mapstructure.Decode(resource.Data, &result)
	if err != nil {
		return nil, err
	}
	result.Warnings = resource.Warnings

	return &result, err
}

type MountInput struct {
	Type        string         `json:"type"`
	Description string         `json:"description"`
	Config      map[string]any `json:"config" mapstructure:"config"`
}

type MountOutput struct {
	Type string `json:"type"`
	// Path is the mount path with trailing slash (e.g. "github/"). Agents
	// pass it as X-Warden-Provider for header-routed calls; see the
	// per-provider skill for when that applies.
	Path        string         `json:"path" mapstructure:"path"`
	Description string         `json:"description"`
	Accessor    string         `json:"accessor"`
	Config      map[string]any `json:"config" mapstructure:"config"`
	// Declarative is set for an audit device declared in the server config,
	// and for an auth mount the server's bootstrap block owns: either changes
	// only through the server config.
	Declarative bool `json:"declarative"`
	// MountURL is the relative URL path that resolves to this mount.
	// Agents append it to $WARDEN_ADDR plus the per-provider suffix
	// (e.g. "gateway", "role/<role>/gateway", "access/<grant>") to reach
	// the upstream. Has the namespace and mount path already baked in.
	MountURL string `json:"mount_url" mapstructure:"mount_url"`
	// Warnings are non-fatal notices about the mount a read returned, such
	// as storage it no longer uses. Filled by reads of one mount only.
	Warnings []string `json:"warnings,omitempty" mapstructure:"-"`
}
