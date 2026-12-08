package core

import (
	"context"
	"fmt"
	"strings"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
)

// storeActingUserMount replaces the auth mount a written spec config pins its user
// to (delegated_user_auth_mount), when it is given by path, with the mount's
// accessor, which is what the spec stores: a mount enabled later at the same path
// is another mount. Anything else is left for checkActingUserMount.
func (c *Core) storeActingUserMount(ctx context.Context, config map[string]string) error {
	path := config[credential.DelegatedUserAuthMountKey]
	if !strings.HasPrefix(path, authRoutePrefix) {
		return nil
	}
	accessor, _, err := c.resolveAliasMount(ctx, path)
	if err != nil {
		return logical.ErrBadRequestf("'%s': %s", credential.DelegatedUserAuthMountKey, err.Error())
	}
	config[credential.DelegatedUserAuthMountKey] = accessor
	return nil
}

// showActingUserMount is storeActingUserMount's reverse, for a spec config on its
// way out: it shows the mount by its current path, as in auth/jwt-users/, however
// the mount was given. Written back, that names the same mount. A mount that is
// gone is left as its accessor.
func (c *Core) showActingUserMount(config map[string]string) {
	if accessor := config[credential.DelegatedUserAuthMountKey]; accessor != "" {
		if path := c.aliasMountPath(accessor); path != "" {
			config[credential.DelegatedUserAuthMountKey] = path
		}
	}
}

// checkActingUserMount refuses an accessor that does not name an auth mount of the
// namespace in ctx that people sign in through, with a credential they present on
// each request: what a provider's user_auth_path can name.
func (c *Core) checkActingUserMount(ctx context.Context, accessor string) error {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return ErrNamespaceNotInContext
	}
	entry, backend := c.router.MatchingBackendByAccessor(accessor)
	if entry == nil || entry.Class != mountClassAuth || entry.NamespaceID != ns.ID || entry.Tainted {
		return logical.ErrBadRequestf("'%s': no auth mount %.64q in this namespace; give its path, as in auth/jwt-users/, or its accessor",
			credential.DelegatedUserAuthMountKey, accessor)
	}
	if _, ok := backend.(logical.CredentialFormatProvider); !ok {
		return logical.ErrBadRequestf("'%s': %s%s is of type %s, which takes no credential on a provider request, so it can't be a user_auth_path",
			credential.DelegatedUserAuthMountKey, authRoutePrefix, entry.Path, entry.Type)
	}
	if fp, ok := backend.(logical.FactsProvider); !ok || fp.EntityKind() != logical.EntityKindHuman {
		return logical.ErrBadRequestf("'%s': %s%s is not a human auth mount: set entity_kind=%s on it first",
			credential.DelegatedUserAuthMountKey, authRoutePrefix, entry.Path, logical.EntityKindHuman)
	}
	return nil
}

// authMountIssuer returns the issuer of the credentials an auth mount accepts, or ""
// when there is no such mount or it names none.
func (c *Core) authMountIssuer(accessor string) string {
	_, backend := c.router.MatchingBackendByAccessor(accessor)
	if provider, ok := backend.(logical.AuthorizationServerProvider); ok {
		if issuer, ok := provider.AuthorizationServerURL(); ok {
			return issuer
		}
	}
	return ""
}

// actingUserWarnings warns about a spec that acts for a user while no provider
// mount of the namespace takes users from the auth mount the spec pins: until one
// does, the spec is never minted. A warning, since the provider may be configured
// after the spec.
func (c *Core) actingUserWarnings(ctx context.Context, config credential.Config) []string {
	if !credential.SpecDeclaresActingUser(config) {
		return nil
	}
	mount := c.aliasMountPath(config.Get(credential.DelegatedUserAuthMountKey))
	if mount == "" {
		return nil
	}

	// The lock is held only for the copy.
	c.mountsLock.RLock()
	entries, err := c.mounts.findAllProviderMountsInNamespace(ctx)
	paths := make([]string, 0, len(entries))
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	c.mountsLock.RUnlock()
	if err != nil {
		return nil
	}

	for _, path := range paths {
		userAuthPath, _ := c.resolveUserAuthConfig(ctx, c.router.MatchingBackend(ctx, path))
		if userAuthPath != "" && normalizeAuthPath(userAuthPath) == mount {
			return nil
		}
	}
	return []string{fmt.Sprintf("no provider mount has user_auth_path %s yet: until one does, every request for this spec is refused for want of a user",
		mount)}
}
