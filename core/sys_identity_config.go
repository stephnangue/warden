package core

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
)

// pathIdentityConfig returns sys/identity/config: the namespace's identity
// verdict settings. Sudo (PathsSpecial.Root).
func (b *SystemBackend) pathIdentityConfig() []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "identity/config$",
			Fields: map[string]*framework.FieldSchema{
				"unknown_aliases": {
					Type: framework.TypeString,
					Description: `How callers whose native identity no entity claims, or who present none, are treated: ` +
						`"observe" (the default: admitted) or "deny" (refused, and so is a claimed caller whose entity is not ` +
						`governed, unless their mount is exempt). A claimed caller whose entity is suspended or retired is ` +
						`refused in every mode.`,
				},
				"exempt_mounts": {
					Type:        framework.TypeCommaStringSlice,
					Description: `Auth mounts of this namespace, by path (e.g. "auth/github-oidc/"), whose callers unknown_aliases=deny never refuses`,
				},
				"auto_auth_path": {
					Type: framework.TypeString,
					Description: `The auth mount of this namespace, by path (e.g. "auth/ci/"), that admits a raw credential ` +
						`(a JWT, a service-account token, a certificate) on the namespace's paths off any provider's surface: ` +
						`a request presenting no Warden token is admitted through it, under the role it names. ` +
						`The mount must take a raw credential (not oidc) and admit agents. Empty clears it`,
				},
				"force": {
					Type:        framework.TypeBool,
					Description: "Write a config that would refuse the writer's own requests",
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation:   &framework.PathOperation{Callback: b.handleIdentityConfigRead, Summary: "Read the identity config"},
				logical.CreateOperation: &framework.PathOperation{Callback: b.handleIdentityConfigWrite, Summary: "Write the identity config"},
				logical.UpdateOperation: &framework.PathOperation{Callback: b.handleIdentityConfigWrite, Summary: "Write the identity config"},
				logical.DeleteOperation: &framework.PathOperation{Callback: b.handleIdentityConfigDelete, Summary: "Reset the identity config"},
			},
			HelpSynopsis: "Read or write the namespace's identity verdict settings",
			HelpDescription: "unknown_aliases decides whether callers whose native identity no entity claims are admitted " +
				"(observe) or refused (deny); exempt_mounts lists the auth mounts deny never applies to; auto_auth_path " +
				"names the auth mount that admits a raw credential off any provider's surface. A write sets the " +
				"fields it names and keeps the others; a delete restores the defaults.",
		},
	}
}

// identityConfigToMap renders cfg for a response: each exempt mount by its
// current path, and by accessor, which still names a mount disabled since;
// and whether the server's bootstrap block declares auto_auth_path.
func (b *SystemBackend) identityConfigToMap(cfg *identityConfig) map[string]any {
	exempt := make([]map[string]any, len(cfg.ExemptMounts))
	for i, acc := range cfg.ExemptMounts {
		exempt[i] = map[string]any{"mount": b.core.aliasMountPath(acc), "mount_accessor": acc}
	}
	return map[string]any{
		"unknown_aliases":            cfg.mode(),
		"exempt_mounts":              exempt,
		"auto_auth_path":             cfg.AutoAuthPath,
		"auto_auth_mount_accessor":   cfg.AutoAuthMount,
		"auto_auth_path_declarative": cfg.AutoAuthDeclared,
	}
}

// identityConfigWarnings says that cfg stands in for a stored config that
// cannot be read, and what in cfg has no effect: an exempt mount that admits
// humans (their tickets are never judged by identity), and an exempt accessor
// no mount carries any more.
func (b *SystemBackend) identityConfigWarnings(ctx context.Context, cfg *identityConfig) []string {
	var warnings []string
	if cfg.unreadable {
		warnings = append(warnings, "the stored identity config cannot be read (see the server log); this namespace "+
			"runs under unknown_aliases=deny with no exempt mounts and no auto_auth_path, so no raw credential is "+
			"admitted on its own paths, until the config is written or reset")
	}
	for _, acc := range cfg.ExemptMounts {
		path := b.core.aliasMountPath(acc)
		if path == "" {
			warnings = append(warnings, fmt.Sprintf("exempt mount %s names no auth mount any more; it has no effect", acc))
			continue
		}
		if _, kind, err := b.core.resolveAliasMount(ctx, path); err == nil && kind == logical.EntityKindHuman {
			warnings = append(warnings, fmt.Sprintf("exempt mount %s admits humans, whom unknown_aliases never refuses; it has no effect", path))
		}
	}
	if acc := cfg.AutoAuthMount; acc != "" {
		path := b.core.aliasMountPath(acc)
		if path == "" {
			warnings = append(warnings, fmt.Sprintf("auto_auth_path %s names no auth mount any more (it was disabled); "+
				"no raw credential is admitted through it until it is set again", cfg.AutoAuthPath))
		} else if _, kind, err := b.core.resolveAliasMount(ctx, path); err == nil && kind == logical.EntityKindHuman {
			warnings = append(warnings, fmt.Sprintf("auto_auth_path %s admits humans now; implicit auth admits agents only, "+
				"so nothing is admitted through it", path))
		}
	}
	return warnings
}

// resolveAutoAuthMount checks path as the auto_auth_path of the namespace in
// ctx and returns the mount's accessor and its path, slash-terminated. The
// mount must be one of the namespace's auth mounts, named exactly and not
// tainted (resolveAliasMount); take a raw credential, which an oidc mount
// doesn't (it issues tickets); and admit agents, since implicit auth never
// admits a human.
func (c *Core) resolveAutoAuthMount(ctx context.Context, path string) (accessor, normalized string, err error) {
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	accessor, kind, err := c.resolveAliasMount(ctx, path)
	if err != nil {
		return "", "", err
	}
	if _, ok := c.router.MatchingBackend(ctx, path).(logical.CredentialFormatProvider); !ok {
		return "", "", logical.ErrBadRequestf("the auth method at %q takes no raw credential (an oidc mount issues tickets); "+
			"name a jwt, kubernetes, cert or spiffe mount", path)
	}
	if kind == logical.EntityKindHuman {
		return "", "", logical.ErrBadRequestf("the auth mount at %q admits humans; implicit auth admits agents only", path)
	}
	return accessor, path, nil
}

// handleIdentityConfigRead handles GET sys/identity/config.
func (b *SystemBackend) handleIdentityConfigRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg, err := b.core.identityStore.IdentityConfig(ctx)
	if err != nil {
		return b.entityErrorResponse("", err), nil
	}
	data := b.identityConfigToMap(cfg)
	appendWarnings(data, b.identityConfigWarnings(ctx, cfg)...)
	return b.respondSuccess(data), nil
}

// handleIdentityConfigWrite handles POST and PUT sys/identity/config: the
// fields present replace the stored ones, the others are kept. A config that
// would refuse the writer's own requests is refused unless force.
func (b *SystemBackend) handleIdentityConfigWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	prev, err := b.core.identityStore.IdentityConfig(ctx)
	if err != nil {
		return b.entityErrorResponse("", err), nil
	}
	cfg := prev.clone()
	if v, ok := d.GetOk("unknown_aliases"); ok {
		mode, err := parseUnknownAliases(v.(string))
		if err != nil {
			return logical.ErrorResponse(err), nil
		}
		cfg.UnknownAliases = mode
	}
	if v, ok := d.GetOk("exempt_mounts"); ok {
		accessors := make([]string, 0, len(v.([]string)))
		for _, path := range v.([]string) {
			accessor, _, err := b.core.resolveAliasMount(ctx, path)
			if err != nil {
				return logical.ErrorResponse(fmt.Errorf("exempt_mounts: %w", err)), nil
			}
			accessors = append(accessors, accessor)
		}
		slices.Sort(accessors)
		cfg.ExemptMounts = slices.Compact(accessors)
	}
	if v, ok := d.GetOk("auto_auth_path"); ok {
		if path := v.(string); path == "" {
			cfg.AutoAuthMount, cfg.AutoAuthPath = "", ""
		} else {
			accessor, normalized, err := b.core.resolveAutoAuthMount(ctx, path)
			if err != nil {
				return logical.ErrorResponse(fmt.Errorf("auto_auth_path: %w", err)), nil
			}
			cfg.AutoAuthMount, cfg.AutoAuthPath = accessor, normalized
		}
	}

	// Before the lock-out guard, so a declared value is refused for what it is
	// rather than after a force that could not help. The store checks again.
	if err := refuseDeclaredAutoAuth(ctx, prev, cfg); err != nil {
		return logical.ErrorResponse(err), nil
	}
	forced, err := forceLockout("this config", writerLockout(ctx, prev, cfg, req.TokenEntry()), d.Get("force").(bool))
	if err != nil {
		return logical.ErrorResponse(err), nil
	}
	if err := b.core.identityStore.SetIdentityConfig(ctx, cfg); err != nil {
		return b.entityErrorResponse("", err), nil
	}
	data := b.identityConfigToMap(cfg)
	appendWarnings(data, forced...)
	appendWarnings(data, b.identityConfigWarnings(ctx, cfg)...)
	// Accepted, but said: under deny a group of the bootstrap block that
	// grants through a mount the config doesn't exempt grants nobody.
	appendWarnings(data, b.core.denyWarnings(ctx, cfg)...)
	return b.respondSuccess(data), nil
}

// handleIdentityConfigDelete handles DELETE sys/identity/config: the defaults,
// which refuse no one but the suspended and retired, and name no
// auto_auth_path. A reset that would refuse the writer's own requests is
// refused unless force.
func (b *SystemBackend) handleIdentityConfigDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	prev, err := b.core.identityStore.IdentityConfig(ctx)
	if err != nil {
		return b.entityErrorResponse("", err), nil
	}
	if err := refuseDeclaredAutoAuth(ctx, prev, nil); err != nil {
		return logical.ErrorResponse(err), nil
	}
	forced, err := forceLockout("the defaults", writerLockout(ctx, prev, &identityConfig{}, req.TokenEntry()), d.Get("force").(bool))
	if err != nil {
		return logical.ErrorResponse(err), nil
	}
	if err := b.core.identityStore.SetIdentityConfig(ctx, nil); err != nil {
		return b.entityErrorResponse("", err), nil
	}
	cfg, err := b.core.identityStore.IdentityConfig(ctx)
	if err != nil {
		return b.entityErrorResponse("", err), nil
	}
	data := b.identityConfigToMap(cfg)
	appendWarnings(data, forced...)
	return b.respondSuccess(data), nil
}

// forceLockout refuses with 409 a write of what (the config it writes) for
// reason, why what would refuse the writer's own requests, unless force.
// Forced, it returns the warning for the write's response. No reason, no
// refusal and no warning.
func forceLockout(what, reason string, force bool) ([]string, error) {
	if reason == "" {
		return nil, nil
	}
	if !force {
		return nil, logical.ErrConflictf("%s would refuse the writer's own requests (%s); pass force=true to write it anyway", what, reason)
	}
	return []string{fmt.Sprintf("forced: %s refuses the writer's own requests (%s)", what, reason)}, nil
}

// writerLockout returns why next, the config about to replace prev in the
// namespace in ctx, would refuse the requests of the writer te, or "": the
// identity verdict next gives it, an agent with the native identity and
// entity its own request resolved; or te was admitted through the mount
// prev's auto_auth_path names, and next names another or none. A token no
// mount issued (root) and a human's ticket are never caught, so they are
// never locked out, and root stays the way back. A writer of another
// namespace (a parent's token writing a child's config) is judged by its own
// namespace's config, not this one.
func writerLockout(ctx context.Context, prev, next *identityConfig, te *logical.TokenEntry) string {
	if te == nil || te.Admission == nil || te.MountAccessor == "" {
		return ""
	}
	if ns, err := namespace.FromContext(ctx); err != nil || ns.ID != te.NamespaceID {
		return ""
	}
	if reason, refused := identityVerdict(next, te.Admission, &logical.Membership{Naming: te.Admission.Mount.Load(), Entity: te.Entity}); refused {
		return reason
	}
	if prev.AutoAuthMount == te.MountAccessor && next.AutoAuthMount != te.MountAccessor {
		return fmt.Sprintf("they are admitted through auto_auth_path %s, which it no longer names", prev.AutoAuthPath)
	}
	return ""
}
