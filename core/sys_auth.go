package core

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	authhelper "github.com/stephnangue/warden/auth/helper"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// maskMountConfigValue is the default mask used for sensitive mount config fields
const maskMountConfigValue = "*************"

// refuseMaskedMountConfig refuses an enable whose config holds the mask a read
// shows in place of a sensitive value. The config is read output sent back, as
// enabling a mount again from its read does, and a new mount has nothing
// stored behind the mask: stored, the mask would become the secret.
func refuseMaskedMountConfig(config map[string]any) error {
	var keys []string
	for k, v := range config {
		if s, ok := v.(string); ok && s == maskMountConfigValue {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	slices.Sort(keys)
	return logical.ErrBadRequestf("config %s: %q is what a read shows in place of a secret, and a new mount has none stored behind it; send the value itself",
		strings.Join(keys, ", "), maskMountConfigValue)
}

// refuseTuneSegmentAuthPath refuses a new auth mount at a path of two or more
// segments whose last is "tune": sys/auth/<p>/tune tunes the mount at <p>/,
// so the new mount's own sys/auth path would reach the tune. A mount enabled
// there before the tune route existed is still read and disabled at it.
func refuseTuneSegmentAuthPath(path string) error {
	trimmed := strings.TrimSuffix(path, "/")
	base, ok := strings.CutSuffix(trimmed, "/tune")
	if !ok {
		return nil
	}
	return logical.ErrBadRequestf("an auth method can't be enabled at %s/: its last segment is \"tune\", and sys/auth/%s tunes the mount at %s/",
		trimmed, trimmed, base)
}

// maskMountConfig masks sensitive fields in mount configuration based on the backend's
// SensitiveFieldsProvider implementation
func (b *SystemBackend) maskMountConfig(ctx context.Context, entry *MountEntry, config map[string]any) map[string]any {
	if config == nil {
		return nil
	}

	// Get backend and check for SensitiveFieldsProvider. An auth method is
	// routed under auth/: its own path would find no backend, or a provider
	// mounted at the same name, and mask nothing.
	route := entry.Path
	if entry.Class == mountClassAuth {
		route = authRoutePrefix + entry.Path
	}
	var sensitiveFields []string
	if backend := b.core.router.MatchingBackend(ctx, route); backend != nil {
		if provider, ok := backend.(logical.SensitiveFieldsProvider); ok {
			sensitiveFields = provider.SensitiveConfigFields()
		}
	}

	// Build lookup for sensitive fields
	sensitive := make(map[string]bool)
	for _, f := range sensitiveFields {
		sensitive[f] = true
	}

	// Mask sensitive values
	masked := make(map[string]any, len(config))
	for k, v := range config {
		if sensitive[k] && v != nil && v != "" {
			masked[k] = maskMountConfigValue
		} else {
			masked[k] = v
		}
	}
	return masked
}

// pathAuth returns the paths for auth method operations
func (b *SystemBackend) pathAuth() []*framework.Path {
	mountFields := map[string]*framework.FieldSchema{
		"path": {
			Type:        framework.TypeString,
			Description: "The path to mount the auth method",
			Required:    true,
		},
		"type": {
			Type:        framework.TypeString,
			Description: "Auth method type (e.g., jwt, oidc)",
			Required:    true,
		},
		"description": {
			Type:        framework.TypeString,
			Description: "Human-readable description",
		},
		"config": {
			Type:        framework.TypeMap,
			Description: "Auth method-specific configuration",
		},
		"force": {
			Type: framework.TypeBool,
			Description: "On disable (DELETE sys/auth/<path>?force=true): disable even while native " +
				"identities are claimed on the mount; their claims are left on a mount that no longer " +
				"exists, listed by LIST sys/identity/entity?orphaned=true",
		},
	}

	// onTuneSegmentMount serves a read or a disable of an auth mount whose own
	// path ends in a "tune" segment ("x/tune/"), which the tune route below
	// shadows: it hands the request to the mount's own handler, at that path.
	onTuneSegmentMount := func(handler framework.OperationFunc) framework.OperationFunc {
		return func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
			raw := make(map[string]any, len(d.Raw)+1)
			maps.Copy(raw, d.Raw)
			raw["path"] = d.Get("path").(string) + "/tune"
			return handler(ctx, req, &framework.FieldData{Raw: raw, Schema: mountFields})
		}
	}

	return []*framework.Path{
		{
			// Registered before the generic "auth/{path}" path below: routing
			// is first-match in slice order and both patterns match
			// "auth/<path>/tune". A write here tunes the mount at <path>/. A
			// read or a disable here is of the mount at <path>/tune/, if one
			// was enabled before this route existed. No new mount can be
			// enabled at such a path (refuseTuneSegmentAuthPath).
			Pattern: "auth/" + framework.MatchAllRegex("path") + "/tune",
			Fields: map[string]*framework.FieldSchema{
				"path": {
					Type:        framework.TypeString,
					Description: "The path of the auth method to tune",
					Required:    true,
				},
				"description": {
					Type:        framework.TypeString,
					Description: "Human-readable description",
				},
				"force": mountFields["force"],
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.handleAuthTune,
					Summary:  "Tune an auth method mount's description",
				},
				logical.ReadOperation: &framework.PathOperation{
					Callback: onTuneSegmentMount(b.handleAuthRead),
					Summary:  "Get the auth method mounted at <path>/tune/",
				},
				logical.DeleteOperation: &framework.PathOperation{
					Callback: onTuneSegmentMount(b.handleAuthDelete),
					Summary:  "Disable the auth method mounted at <path>/tune/",
				},
			},
			HelpSynopsis: "Tune an auth method mount",
			HelpDescription: "Update the description of an existing auth method mount. The mount keeps its " +
				"accessor, and with it the native identities claimed on it and the settings that name it.",
		},
		{
			Pattern: "auth/" + framework.MatchAllRegex("path"),
			Fields:  mountFields,
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.handleAuthCreate,
					Summary:  "Enable an auth method at the specified path",
				},
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.handleAuthRead,
					Summary:  "Get auth method information",
				},
				logical.DeleteOperation: &framework.PathOperation{
					Callback: b.handleAuthDelete,
					Summary:  "Disable an auth method",
				},
			},
			HelpSynopsis:    "Manage auth method mounts",
			HelpDescription: "Enable, disable, and get information about auth method mounts.",
		},
		{
			Pattern: "auth/?$",
			Fields:  map[string]*framework.FieldSchema{},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.handleAuthList,
					Summary:  "List all auth methods",
				},
			},
			HelpSynopsis:    "List auth methods",
			HelpDescription: "List all enabled auth methods in the current namespace.",
		},
	}
}

// handleAuthCreate handles POST /sys/auth/{path}
func (b *SystemBackend) handleAuthCreate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	path := d.Get("path").(string)
	authType := d.Get("type").(string)
	description, _ := d.Get("description").(string)
	config, _ := d.Get("config").(map[string]any)

	// Validate mount path (same validation as providers)
	if err := ValidateMountPath(path); err != nil {
		return logical.ErrorResponse(logical.ErrBadRequest(err.Error())), nil
	}
	if authType == "" {
		return logical.ErrorResponse(logical.ErrBadRequest("type is required")), nil
	}
	if err := refuseTuneSegmentAuthPath(path); err != nil {
		return logical.ErrorResponse(err), nil
	}
	// Configuration keys of the role era load ignored (with a warning) from
	// an existing mount, but a new mount is refused them.
	if err := authhelper.RefuseRemovedConfigKeys(config); err != nil {
		return logical.ErrorResponse(err), nil
	}
	if err := refuseMaskedMountConfig(config); err != nil {
		return logical.ErrorResponse(err), nil
	}

	b.logger.Info("mounting auth method",
		logger.String("path", path),
		logger.String("type", authType))

	// Create mount entry
	entry := &MountEntry{
		Class:       mountClassAuth,
		Type:        authType,
		Path:        path,
		Description: description,
		Config:      config,
	}
	// The bootstrap's own create is owned from the write that creates it, so
	// it never exists unmarked. Its mark comes with its config write.
	if _, ok := bootstrapWrite(ctx); ok {
		entry.setOwnership(true, nil)
	}

	// Mount via Core
	if err := b.core.mount(ctx, entry); err != nil {
		return logical.ErrorResponse(err), nil
	}

	return b.respondCreated(map[string]any{
		"accessor": entry.Accessor,
		"path":     entry.Path,
		"message":  fmt.Sprintf("Successfully mounted %s auth method at %s", authType, path),
	}), nil
}

// handleAuthRead handles GET /sys/auth/{path}
func (b *SystemBackend) handleAuthRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	path := d.Get("path").(string)

	b.core.authLock.RLock()
	defer b.core.authLock.RUnlock()
	if b.core.auth == nil {
		return authTableUnloaded(), nil
	}

	// Normalize path
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}

	entry, err := b.core.auth.findByPath(ctx, path)
	if err != nil {
		return logical.ErrorResponse(err), nil
	}
	if entry == nil {
		return logical.ErrorResponse(logical.ErrNotFound("auth method mount not found")), nil
	}

	// Defense-in-depth: c.auth is class-pure post-split, but verify so a
	// stray entry (test fixture bug, etc.) doesn't leak as an auth method.
	if entry.Class != mountClassAuth {
		return logical.ErrorResponse(logical.ErrNotFound("auth method mount not found")), nil
	}

	// Deep copy config
	entry.configMu.RLock()
	config := make(map[string]any)
	maps.Copy(config, entry.Config)
	entry.configMu.RUnlock()

	// Mask sensitive fields using schema-based approach
	maskedConfig := b.maskMountConfig(ctx, entry, config)

	data := map[string]any{
		"type":        entry.Type,
		"path":        entry.Path,
		"description": entry.Description,
		"accessor":    entry.Accessor,
		"config":      maskedConfig,
		"declarative": entry.Declarative,
	}
	if n := b.core.authRoleLeftoverCount(entry.UUID); n > 0 {
		appendWarnings(data, authRoleLeftoverWarning(entry.Path, n))
	}
	return b.respondSuccess(data), nil
}

// handleAuthTune handles POST /sys/auth/{path}/tune. It updates the
// description of an existing auth mount in place, so the mount keeps its
// accessor: enabling it again would make a new mount, and leave behind the
// native identities claimed on this one and the identity settings that name
// it by accessor. The body is a partial update: an omitted description
// leaves it as it is, an empty one clears it.
func (b *SystemBackend) handleAuthTune(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	path := d.Get("path").(string)
	// type is the enable's field, not the tune's: a write carrying it means
	// to enable a mount at <path>/tune/, which the enable refuses too.
	if _, ok := d.Raw["type"]; ok {
		return logical.ErrorResponse(refuseTuneSegmentAuthPath(path + "/tune")), nil
	}
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	description, set := d.GetOk("description")

	b.core.authLock.RLock()
	if b.core.auth == nil {
		b.core.authLock.RUnlock()
		return authTableUnloaded(), nil
	}
	entry, err := b.core.auth.findByPath(ctx, path)
	var current string
	if entry != nil {
		current = entry.Description
	}
	b.core.authLock.RUnlock()
	if err != nil {
		return logical.ErrorResponse(err), nil
	}
	if entry == nil || entry.Class != mountClassAuth {
		return logical.ErrorResponse(logical.ErrNotFound("auth method mount not found")), nil
	}

	// A tune that changes nothing writes nothing. In particular it leaves a
	// released mount's bootstrap mark, which a write to the mount drops for
	// good. A mount the block owns refuses it all the same, so the caller
	// learns who owns it.
	if !set || description.(string) == current {
		if err := refuseOwnedAuthMount(ctx, entry); err != nil {
			return logical.ErrorResponse(err), nil
		}
		return b.respondSuccess(map[string]any{
			"path":        entry.Path,
			"description": current,
			"message":     fmt.Sprintf("Successfully tuned %s", entry.Path),
		}), nil
	}

	// The request handler decided this write on the sys mount; on the auth
	// mount it is decided here, as a write to the mount's own paths is:
	// refused while the bootstrap block owns it, and a released mount's mark
	// dropped. That takes the auth table's lock, so it runs before this
	// handler takes it.
	if err := b.core.authMountWrite(ctx, entry, logical.UpdateOperation); err != nil {
		return logical.ErrorResponse(err), nil
	}

	b.core.authLock.Lock()
	defer b.core.authLock.Unlock()

	// The mount may have been disabled, or taken back by the block, since,
	// or the table unloaded by a step-down.
	if b.core.auth == nil {
		return authTableUnloaded(), nil
	}
	if !slices.Contains(b.core.auth.Entries, entry) {
		return logical.ErrorResponse(logical.ErrNotFound("auth method mount not found")), nil
	}
	if err := refuseOwnedAuthMount(ctx, entry); err != nil {
		return logical.ErrorResponse(err), nil
	}

	if description.(string) != entry.Description {
		// Readers of the description hold the auth table's lock, which this
		// write holds exclusively; the router's pointer to the entry sees the
		// change at once. Persisted so it survives a restart or failover.
		previous := entry.Description
		entry.Description = description.(string)
		if err := b.core.persistAuth(ctx, nil, b.core.auth, entry.UUID); err != nil {
			entry.Description = previous
			b.logger.Error("failed to persist tuned auth mount", logger.String("path", entry.Path), logger.Err(err))
			return logical.ErrorResponse(logical.ErrInternal("failed to update the auth table")), nil
		}
	}

	return b.respondSuccess(map[string]any{
		"path":        entry.Path,
		"description": entry.Description,
		"message":     fmt.Sprintf("Successfully tuned %s", entry.Path),
	}), nil
}

// authTableUnloaded answers a request that reaches the auth table while it is
// unloaded, between a step-down or a seal and the next unseal.
func authTableUnloaded() *logical.Response {
	return logical.ErrorResponse(logical.ErrServiceUnavailable("the auth table is not loaded: this node is sealed or stepping down"))
}

// handleAuthDelete handles DELETE /sys/auth/{path}
func (b *SystemBackend) handleAuthDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	path := d.Get("path").(string)

	forced, err := b.core.refuseAuthMountDisable(ctx, path, d.Get("force").(bool))
	if err != nil {
		return logical.ErrorResponse(err), nil
	}

	b.logger.Info("unmounting auth method", logger.String("path", path))

	// Counted before the unmount, from the identity snapshot it does not touch.
	listed := b.core.groupsListingAuthMount(ctx, path)
	autoAuth := b.core.isNamespaceAutoAuthMount(ctx, path)

	// An auth method, and only an auth method: a provider at the same path is
	// not this route's to disable.
	if err := b.core.unmount(ctx, path, mountClassAuth); err != nil {
		return logical.ErrorResponse(err), nil
	}

	data := map[string]any{
		"message": fmt.Sprintf("Successfully unmounted %s", path),
	}
	if listed > 0 {
		appendWarnings(data, mountDisableGroupsWarning(path, listed))
	}
	if autoAuth {
		appendWarnings(data, mountDisableAutoAuthWarning(path))
	}
	if forced != "" {
		appendWarnings(data, forced)
	}
	return b.respondSuccess(data), nil
}

// groupsListingAuthMount returns how many groups of ctx's namespace have a
// rule whose mount selector names the auth mount at path (relative to the
// namespace and to auth/, as sys/auth takes it), exactly or by a pattern.
func (c *Core) groupsListingAuthMount(ctx context.Context, path string) int {
	ns, err := namespace.FromContext(ctx)
	if err != nil || ns == nil {
		return 0
	}
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	return len(c.grantIndex(ns.ID).candidates(authRoutePrefix + path))
}

// isNamespaceAutoAuthMount reports whether the auth mount at path (relative to
// the namespace and to auth/, as sys/auth takes it) is the auto_auth_path of
// ctx's namespace.
func (c *Core) isNamespaceAutoAuthMount(ctx context.Context, path string) bool {
	ns, err := namespace.FromContext(ctx)
	if err != nil || ns == nil {
		return false
	}
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	e, _ := c.namespaceAuthMount(ctx, ns)
	return e != nil && e.Path == path
}

// mountDisableAutoAuthWarning is the warning for disabling the auth mount at
// path while it is the namespace's auto_auth_path. The config keeps naming
// it, and a mount enabled again at the same path is a new mount it doesn't
// name.
func mountDisableAutoAuthWarning(path string) string {
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	return fmt.Sprintf("%s%s is the namespace's auto_auth_path: no raw credential is admitted on the namespace's "+
		"own paths until auto_auth_path is set again with sys/identity/config (a mount enabled again at the same "+
		"path is a new mount, not named until then)", authRoutePrefix, path)
}

// mountDisableGroupsWarning is the warning for disabling the auth mount at
// path while n groups have a rule naming it. It names neither the groups nor
// their selectors.
func mountDisableGroupsWarning(path string, n int) string {
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	return fmt.Sprintf("%d group(s) have a rule whose mount selector names %s%s; those rules match nothing "+
		"until a mount is enabled there again", n, authRoutePrefix, path)
}

// handleAuthList handles GET /sys/auth
func (b *SystemBackend) handleAuthList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	b.core.authLock.RLock()
	defer b.core.authLock.RUnlock()
	if b.core.auth == nil {
		return authTableUnloaded(), nil
	}

	// c.auth is class-pure (only auth-class entries), so the namespace-only
	// accessor is sufficient — no class filter needed.
	entries, err := b.core.auth.findAllNamespaceMounts(ctx)
	if err != nil {
		return logical.ErrorResponse(logical.ErrInternal(err.Error())), nil
	}

	mounts := make(map[string]any, len(entries))
	var warnings []string
	for _, entry := range entries {
		if n := b.core.authRoleLeftoverCount(entry.UUID); n > 0 {
			warnings = append(warnings, authRoleLeftoverWarning(entry.Path, n))
		}
		// Deep copy config
		entry.configMu.RLock()
		config := make(map[string]any)
		maps.Copy(config, entry.Config)
		entry.configMu.RUnlock()

		// Mask sensitive fields using schema-based approach
		maskedConfig := b.maskMountConfig(ctx, entry, config)

		mounts[entry.Path] = map[string]any{
			"type":        entry.Type,
			"description": entry.Description,
			"accessor":    entry.Accessor,
			"config":      maskedConfig,
			"declarative": entry.Declarative,
		}
	}

	data := map[string]any{
		"mounts": mounts,
	}
	// Sorted, so the listing reads the same whatever order the table holds.
	sort.Strings(warnings)
	appendWarnings(data, warnings...)
	return b.respondSuccess(data), nil
}
