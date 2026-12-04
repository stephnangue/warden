package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-viper/mapstructure/v2"
)

func (c *Sys) ListAuth() (map[string]*AuthMountOutput, error) {
	return c.ListAuthWithContext(context.Background())
}

func (c *Sys) ListAuthWithContext(ctx context.Context) (map[string]*AuthMountOutput, error) {
	mounts, _, err := c.ListAuthWithWarnings(ctx)
	return mounts, err
}

// ListAuthWithWarnings is ListAuthWithContext that also returns the listing's
// non-fatal warnings (nil when there are none).
func (c *Sys) ListAuthWithWarnings(ctx context.Context) (map[string]*AuthMountOutput, []string, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, "/v1/sys/auth")

	r.Params.Set("warden-list", "true")

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	resource, err := ParseResource(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	if resource == nil || resource.Data == nil {
		return nil, nil, errors.New("data from server response is empty")
	}

	// Extract the mounts field from the response data
	// The Huma framework returns: {"mounts": {...}, "$schema": "..."}
	mountsData, ok := resource.Data["mounts"]
	if !ok {
		return nil, nil, errors.New("mounts field not found in response")
	}

	mounts := map[string]*AuthMountOutput{}
	err = mapstructure.Decode(mountsData, &mounts)
	if err != nil {
		return nil, nil, err
	}

	return mounts, resource.Warnings, nil
}

func (c *Sys) EnableAuth(path string, authInfo *AuthMountInput) error {
	return c.EnableAuthWithContext(context.Background(), path, authInfo)
}

func (c *Sys) EnableAuthWithContext(ctx context.Context, path string, authInfo *AuthMountInput) error {
	_, err := c.EnableAuthWithWarnings(ctx, path, authInfo)
	return err
}

// EnableAuthWithWarnings is EnableAuthWithContext that also returns the
// server's answer: the new auth method's accessor and path, and its non-fatal
// warnings. The output is non-nil whenever the error is nil.
func (c *Sys) EnableAuthWithWarnings(ctx context.Context, path string, authInfo *AuthMountInput) (*EnableOutput, error) {
	return c.enable(ctx, http.MethodPost, fmt.Sprintf("/v1/sys/auth/%s", path), authInfo)
}

func (c *Sys) DisableAuth(path string) error {
	return c.DisableAuthWithContext(context.Background(), path)
}

func (c *Sys) DisableAuthWithContext(ctx context.Context, path string) error {
	_, err := c.DisableAuthWithWarnings(ctx, path)
	return err
}

// DisableAuthWithWarnings is DisableAuthWithContext that also returns the
// server's non-fatal warnings (nil when there are none), such as groups whose
// rules still name the disabled mount.
func (c *Sys) DisableAuthWithWarnings(ctx context.Context, path string) ([]string, error) {
	return c.DisableAuthWithOptions(ctx, path, nil)
}

// DisableAuthOptions are the options of DisableAuthWithOptions.
type DisableAuthOptions struct {
	// Force disables the mount even while native identities are claimed on
	// it. Their claims are left on a mount that no longer exists (orphaned);
	// the server says so in a warning.
	Force bool
}

// DisableAuthWithOptions is DisableAuthWithWarnings with options; nil opts
// is the zero options.
func (c *Sys) DisableAuthWithOptions(ctx context.Context, path string, opts *DisableAuthOptions) ([]string, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/sys/auth/%s", path))
	if opts != nil && opts.Force {
		r.Params.Set("force", "true")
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
		// The mount is disabled; a body that does not parse only loses warnings.
		return nil, nil
	}
	return resource.Warnings, nil
}

func (c *Sys) TuneAuth(path string, config map[string]any) error {
	return c.TuneAuthWithContext(context.Background(), path, config)
}

func (c *Sys) TuneAuthWithContext(ctx context.Context, path string, config map[string]any) error {
	_, err := c.TuneAuthWithWarnings(ctx, path, config)
	return err
}

// TuneAuthWithWarnings updates the auth method mounted at path in place, so
// it keeps its accessor; "description" is the field the server takes, and one
// left out of config is left as it is. It returns the server's non-fatal
// warnings (nil when there are none), such as a parameter it ignored.
func (c *Sys) TuneAuthWithWarnings(ctx context.Context, path string, config map[string]any) ([]string, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	// A normalized mount path ("jwt/") must not put a double slash before
	// the "/tune" suffix.
	path = strings.TrimSuffix(path, "/")
	r := c.c.NewRequest(http.MethodPost, fmt.Sprintf("/v1/sys/auth/%s/tune", path))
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

func (c *Sys) AuthInfo(path string) (*AuthMountOutput, error) {
	return c.AuthInfoWithContext(context.Background(), path)
}

func (c *Sys) AuthInfoWithContext(ctx context.Context, path string) (*AuthMountOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodGet, fmt.Sprintf("/v1/sys/auth/%s", path))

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

	var result AuthMountOutput
	err = mapstructure.Decode(resource.Data, &result)
	if err != nil {
		return nil, err
	}
	result.Warnings = resource.Warnings

	return &result, err
}

// Rather than duplicate, we can use modern Go's type aliasing
type (
	AuthMountInput  = MountInput
	AuthMountOutput = MountOutput
)
