package core

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/go-secure-stdlib/parseutil"

	"github.com/stephnangue/warden/helper/selector"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// forceKey is the request field that overrides an identity guard. It is taken
// out of the request before routing, so the backend never sees it.
const forceKey = "force"

// takeForce removes force from req.Data and reports whether it was true.
func takeForce(req *logical.Request) bool {
	raw, ok := req.Data[forceKey]
	if !ok {
		return false
	}
	delete(req.Data, forceKey)
	force, err := parseutil.ParseBool(raw)
	return err == nil && force
}

// guardAuthConfigWrite runs the guards on a write to an auth mount's config
// that the backend can't judge alone, since auth backends can't consult the
// identity store: refuseAliasChange and refuseKeyProofOff. Each refuses with
// 409 unless the write carries force=true, which is logged; force is taken
// out of every config write either way, so the backend never sees it. The
// caller calls it for non-streaming requests on auth paths only, after the
// token check, and puts the forced guards' warnings on the write's response.
func (c *Core) guardAuthConfigWrite(ctx context.Context, req *logical.Request) (warnings []string, err error) {
	// The cheap tests first: every other auth request (logins, discovery's
	// admissions) leaves here without a mount lookup.
	if req.Operation != logical.CreateOperation && req.Operation != logical.UpdateOperation ||
		!strings.HasSuffix(req.Path, "/config") {
		return nil, nil
	}
	entry, backend := c.router.MatchingMountEntryAndBackend(ctx, req.Path)
	if entry == nil || entry.Class != mountClassAuth ||
		strings.TrimSuffix(strings.TrimPrefix(req.Path, authRoutePrefix), "config") != entry.Path {
		return nil, nil
	}
	force := takeForce(req)
	for _, guard := range []func(context.Context, *MountEntry, logical.Backend, map[string]any, bool) (string, error){
		c.refuseAliasChange, c.refuseKeyProofOff,
	} {
		w, err := guard(ctx, entry, backend, req.Data, force)
		if err != nil {
			return nil, err
		}
		if w != "" {
			warnings = append(warnings, w)
		}
	}
	return warnings, nil
}

// refuseAliasChange guards a write to an auth mount's config that changes how
// the mount derives aliases (its entity_kind, alias_name_source, or the facts
// mapping behind the alias fact) while native identities are claimed on the
// mount: those identities were derived the old way, so every claim on the
// mount would stop matching the credentials it was made for. A write that
// derives aliases as before passes, and so does one the backend refuses
// anyway. A forced change returns a warning.
func (c *Core) refuseAliasChange(_ context.Context, entry *MountEntry, backend logical.Backend, data map[string]any, force bool) (warning string, err error) {
	fp, ok := backend.(logical.FactsProvider)
	if !ok {
		return "", nil
	}
	from, to := fp.AliasChange(data)
	if from == "" || to == "" || from == to {
		return "", nil
	}
	mount := authRoutePrefix + entry.Path
	bound := c.identityStore.AliasesBoundTo(entry.Accessor)
	if bound == 0 {
		return "", nil
	}
	if !force {
		return "", logical.ErrConflictf(
			"after this write %s would derive native identities as %s (now %s) while %d are claimed on it: "+
				"they would no longer match the credentials they were claimed for; release or move them first, "+
				"or pass force=true", mount, to, from, bound)
	}
	c.logger.Warn("alias derivation changed while native identities are claimed on the mount (force)",
		logger.String("mount", mount),
		logger.String("mount_accessor", entry.Accessor),
		logger.String("from", from),
		logger.String("to", to),
		logger.Int("claimed", bound))
	return fmt.Sprintf("forced: %s now derives native identities as %s (was %s); the %d claimed on it no "+
		"longer match the credentials they were claimed for until they are claimed again", mount, to, from, bound), nil
}

// refuseKeyProofOff guards a write to an auth mount's config that turns off
// the key binding of the tickets it issues (an oidc mount's dpop_enabled)
// while a group grants, through the mount, a built-in role that needs a key
// proof from a ticket: from the next sign-in, nobody signing in there holds
// it, the writer included, and on a cluster with no root token only a config
// rollout gives it back. A forced write returns a warning naming the groups.
func (c *Core) refuseKeyProofOff(ctx context.Context, entry *MountEntry, backend logical.Backend, data map[string]any, force bool) (warning string, err error) {
	kp, ok := backend.(logical.KeyProofProvider)
	if !ok || !kp.KeyProofTurnedOff(data) {
		return "", nil
	}
	groups := c.keyProofGrantsThrough(ctx, entry)
	if len(groups) == 0 {
		return "", nil
	}
	mount := authRoutePrefix + entry.Path
	named := strings.Join(groups, ", ")
	if !force {
		return "", logical.ErrConflictf(
			"after this write the tickets %s issues prove no key, and the groups %s grant through it a role that "+
				"needs one: from the next sign-in nobody signing in there would hold it; pass force=true to write it anyway",
			mount, named)
	}
	c.logger.Warn("key binding turned off on an auth mount through which groups grant roles that need it (force)",
		logger.String("mount", mount), logger.String("groups", named))
	return fmt.Sprintf("forced: the tickets %s issues prove no key from the next sign-in; the groups %s grant through it "+
		"a role nobody signing in there can hold", mount, named), nil
}

// keyProofGrantsThrough returns the names of the groups of entry's namespace,
// sorted, whose rules trust entry and that grant a built-in role needing a key
// proof from a ticket. A group past its valid_until grants nothing and is
// left out.
func (c *Core) keyProofGrantsThrough(ctx context.Context, entry *MountEntry) []string {
	groups, _, err := c.identityStore.ListGroups(ctx, "")
	if err != nil {
		return nil
	}
	now := time.Now()
	var out []string
	for _, g := range groups {
		if !g.ValidUntil.IsZero() && now.After(g.ValidUntil) {
			continue
		}
		if !slices.ContainsFunc(g.Roles, func(r string) bool {
			v := builtinRoleValue(r)
			return v != nil && (v.TicketKeyProof || v.KeyProofOnly)
		}) {
			continue
		}
		if slices.ContainsFunc(g.Rules, func(rule logical.GroupRule) bool {
			return slices.ContainsFunc(rule[selector.NameMount], func(m string) bool { return ruleMountPath(m) == entry.Path })
		}) {
			out = append(out, g.Name)
		}
	}
	slices.Sort(out)
	return out
}

// refuseAuthMountDisable guards disabling the auth mount at path (relative to
// auth/) while native identities are claimed on it: enabling it again makes a
// new accessor, so every claim on it would be left on a mount that no longer
// exists. Refused unless force is set, which is logged and returns a warning
// for the disable's response. A mount the server's bootstrap block owns is
// refused first, as unmountInternal refuses it: no force gets past that.
func (c *Core) refuseAuthMountDisable(ctx context.Context, path string, force bool) (warning string, err error) {
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	entry := c.router.MatchingMountEntry(ctx, authRoutePrefix+path)
	if entry == nil || entry.Class != mountClassAuth || entry.Path != path {
		return "", nil
	}
	if err := refuseOwnedAuthMount(ctx, entry); err != nil {
		return "", err
	}
	bound := c.identityStore.AliasesBoundTo(entry.Accessor)
	if bound == 0 {
		return "", nil
	}
	if !force {
		return "", logical.ErrConflictf(
			"auth mount %s cannot be disabled while %d native identities are claimed on it: a mount enabled again "+
				"is a new mount, and the claims would be left on this one; release or move them first, or pass force=true",
			authRoutePrefix+path, bound)
	}
	c.logger.Warn("auth mount disabled while native identities are claimed on it (force)",
		logger.String("mount", authRoutePrefix+path),
		logger.String("mount_accessor", entry.Accessor),
		logger.Int("claimed", bound))
	return fmt.Sprintf("forced: %d native identities claimed on %s are orphaned (mount_accessor %s); "+
		"list them with LIST sys/identity/entity?orphaned=true", bound, authRoutePrefix+path, entry.Accessor), nil
}
