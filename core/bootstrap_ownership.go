package core

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/helper/selector"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// An object the server's bootstrap block owns is written only by the block.
// Ownership is recorded on the object itself, a mark the stores keep: an auth
// mount's entry, a group, and root's identity config for its auto_auth_path.
// Each check sits where the object is written or removed, after the request
// is authorized and audited, and reads that mark.

// bootstrapWriteKey is the context key of the bootstrap marker.
type bootstrapWriteKey struct{}

// bootstrapMarker is what the bootstrap marker carries: the hash of the
// declaration the request applies, and whether it releases the object
// instead of owning it.
type bootstrapMarker struct {
	hash    string
	release bool
}

// withBootstrapWrite returns ctx carrying the bootstrap marker: the requests
// the bootstrap block is applied with, applying the declaration whose hash is
// hash. Only core sets it, and no HTTP input maps to it. It lets the request
// past the ownership refusals, and makes the store mark the object it writes
// as owned.
func withBootstrapWrite(ctx context.Context, hash string) context.Context {
	return context.WithValue(ctx, bootstrapWriteKey{}, bootstrapMarker{hash: hash})
}

// withBootstrapRelease is withBootstrapWrite for the write that releases an
// object the block no longer declares: the store keeps the block's mark,
// with the time of the release, and drops its ownership.
func withBootstrapRelease(ctx context.Context, hash string) context.Context {
	return context.WithValue(ctx, bootstrapWriteKey{}, bootstrapMarker{hash: hash, release: true})
}

// bootstrapWrite returns the marker of the request in ctx, and whether it
// carries one.
func bootstrapWrite(ctx context.Context) (bootstrapMarker, bool) {
	m, ok := ctx.Value(bootstrapWriteKey{}).(bootstrapMarker)
	return m, ok
}

// ownedRefusal is the refusal of a write through the API to what, an object
// the server's bootstrap block owns.
func ownedRefusal(what string) error {
	return logical.ErrBadRequestf("%s is owned by the server's bootstrap block; edit the server config and restart instead", what)
}

// bootstrapNames are the names this node's bootstrap block declares in the
// root namespace: what an API create may not take. An object that doesn't
// exist yet carries no mark, so the marks' refusals can't cover it while a
// run waits on its IdP or a group is blocked. Built once from the config at
// process start and never changed; nil without a block.
type bootstrapNames struct {
	// mounts are the auth mounts' paths, each with one trailing slash, as the
	// mount table compares them.
	mounts []string
	groups map[string]struct{}
}

func newBootstrapNames(b *config.BootstrapBlock) *bootstrapNames {
	if b == nil {
		return nil
	}
	n := &bootstrapNames{groups: make(map[string]struct{}, len(b.Groups))}
	for _, a := range b.Auths {
		n.mounts = append(n.mounts, strings.TrimSuffix(a.Path, "/")+"/")
	}
	for _, g := range b.Groups {
		n.groups[g.Name] = struct{}{}
	}
	return n
}

// declaredNames returns the names the bootstrap block declares, nil without a
// block (or a core, as an identity store's tests have none): a pointer load,
// and nothing more for a server without one.
func (c *Core) declaredNames() *bootstrapNames {
	if c == nil || c.bootstrap == nil {
		return nil
	}
	return c.bootstrap.names
}

// declaredRefusal is the refusal of an API create of what, which the
// bootstrap block declares.
func declaredRefusal(what string) error {
	return logical.ErrBadRequestf("%s is declared by the server's bootstrap block, which creates it; edit the server config and restart instead", what)
}

// refuseDeclaredMount refuses an API create of an auth mount at path (with one
// trailing slash) in the root namespace of ctx when the bootstrap block
// declares that path, or one under or above it: the mount table refuses a
// path that overlaps another, so an API mount there would keep the declared
// one out for good. The bootstrap's own create passes.
func (c *Core) refuseDeclaredMount(ctx context.Context, path string) error {
	n := c.declaredNames()
	if n == nil {
		return nil
	}
	if ns, err := namespace.FromContext(ctx); err != nil || ns.ID != namespace.RootNamespaceID {
		return nil
	}
	for _, d := range n.mounts {
		if !strings.HasPrefix(path, d) && !strings.HasPrefix(d, path) {
			continue
		}
		if _, ok := bootstrapWrite(ctx); ok {
			return nil
		}
		if d == path {
			return declaredRefusal(fmt.Sprintf("auth mount %q", authRoutePrefix+path))
		}
		return logical.ErrBadRequestf("auth mount %q overlaps %q, which the server's bootstrap block declares and creates; "+
			"edit the server config and restart instead", authRoutePrefix+path, authRoutePrefix+d)
	}
	return nil
}

// blockGrantsEnded returns the groups the server's bootstrap block owns, with
// roles, whose rules pin the native identity (accessor, alias) of a root auth
// mount, sorted: the grants a claim of it would end, since virtual groups
// never apply to a claimed identity. An identity an entity already claims has
// no grant left to end. Block rules name their mount and pin its alias fact
// exactly, so this is a lookup among the owned groups' rules, the block's 512
// selectors at most, on the write path only.
func (c *Core) blockGrantsEnded(ctx context.Context, accessor, alias string) []string {
	ns, err := namespace.FromContext(ctx)
	if err != nil || ns.ID != namespace.RootNamespaceID || c.identityStore == nil {
		return nil
	}
	if c.identityStore.namespaceIndex(ns.ID).entities.byAlias(accessor, alias) != nil {
		return nil
	}
	path := c.aliasMountPath(accessor)
	fact := c.mountAliasFact(ctx, path)
	if fact == "" {
		return nil
	}
	groups, _, _ := c.identityStore.ListGroups(ctx, "")
	var out []string
	for _, g := range groups {
		if !g.Declarative || len(g.Roles) == 0 {
			continue
		}
		for _, rule := range g.Rules {
			if ruleTrustsMount(rule, path) && selectorValuesMatch(rule[fact], alias) {
				out = append(out, g.Name)
				break
			}
		}
	}
	return out
}

// mountAliasFact returns the fact the auth mount at path (auth/<path>/) takes
// its aliases from; "" for none, or no such mount.
func (c *Core) mountAliasFact(ctx context.Context, path string) string {
	if path == "" || c.router == nil {
		return ""
	}
	if fp, ok := c.router.MatchingBackend(ctx, path).(logical.FactsProvider); ok {
		if n := fp.MountFacts().Load(); n != nil {
			return n.AliasSource
		}
	}
	return ""
}

// claimEndsBlockGrant decides a claim of the native identity (mount, alias)
// that ends the roles the bootstrap groups named grant it: refused with 409
// unless force, and with force, the warning for the write's response. No
// group, no refusal and no warning. With force a leaked pipeline key stops
// granting at once; releasing the claim gives the grant back.
func claimEndsBlockGrant(mount, alias string, groups []string, force bool) (string, error) {
	if len(groups) == 0 {
		return "", nil
	}
	quoted := make([]string, len(groups))
	for i, g := range groups {
		quoted[i] = fmt.Sprintf("%q", g)
	}
	grants := "the bootstrap group " + quoted[0] + " grants"
	if len(groups) > 1 {
		grants = "the bootstrap groups " + strings.Join(quoted, ", ") + " grant"
	}
	if !force {
		return "", logical.ErrConflictf("this claim ends the roles %s native identity (%s, %s); pass force=true to claim it anyway",
			grants, mount, alias)
	}
	return fmt.Sprintf("forced: native identity (%s, %s) is claimed, and %s it nothing while it is", mount, alias, grants), nil
}

// bootstrapClaimNotes returns, by group name, what each group the bootstrap
// block owns grants nothing to: every native identity its rules pin that an
// entity of root claims, since virtual groups never apply to a claimed
// identity. Computed when the status is read, from the entity index, so a
// claim made before the group existed shows too, and a released claim goes.
func (c *Core) bootstrapClaimNotes(ctx context.Context) map[string]string {
	if c.identityStore == nil {
		return nil
	}
	ctx = namespace.ContextWithNamespace(ctx, namespace.RootNamespace)
	ents := c.identityStore.namespaceIndex(namespace.RootNamespaceID).entities
	if ents.count() == 0 {
		return nil
	}
	groups, _, _ := c.identityStore.ListGroups(ctx, "")
	notes := map[string]string{}
	for _, g := range groups {
		if !g.Declarative {
			continue
		}
		var parts []string
		for _, rule := range g.Rules {
			for _, path := range rule[selector.NameMount] {
				fact := c.mountAliasFact(ctx, path)
				if fact == "" {
					continue
				}
				accessor, _, err := c.resolveAliasMount(ctx, path)
				if err != nil {
					continue
				}
				for _, value := range rule[fact] {
					// As the claim guard reads a rule (selectorValuesMatch): a
					// pattern pins no identity, and an escaped value is its
					// literal.
					if selector.IsPattern(value) {
						continue
					}
					alias, err := selector.Unescape(value)
					if err != nil {
						continue
					}
					if en := ents.byAlias(accessor, alias); en != nil {
						parts = append(parts, fmt.Sprintf("grants nothing to (%s, %s): claimed by entity %q", path, alias, en.Name))
					}
				}
			}
		}
		if len(parts) > 0 {
			notes[g.Name] = strings.Join(parts, "; ")
		}
	}
	return notes
}

// denyWarning returns the warning for g, a group the bootstrap block owns,
// under cfg, root's identity config: with unknown_aliases=deny, a group that
// grants through an agent mount cfg doesn't exempt grants nobody, since an
// unclaimed caller is refused and virtual groups never apply to a claimed
// one. "" when it doesn't apply.
func (c *Core) denyWarning(ctx context.Context, cfg *identityConfig, g *logical.Group) string {
	if cfg.mode() != unknownAliasesDeny || !g.Declarative || len(g.Roles) == 0 {
		return ""
	}
	for _, rule := range g.Rules {
		for _, path := range rule[selector.NameMount] {
			accessor, kind, err := c.resolveAliasMount(ctx, path)
			if err != nil || kind == logical.EntityKindHuman || cfg.exempt(accessor) {
				continue
			}
			return fmt.Sprintf("unknown_aliases=deny: the bootstrap group %q grants through %s, which is not exempt, so it "+
				"grants nobody: an unclaimed caller is refused, and virtual groups never apply to a claimed one; exempt "+
				"the mount to keep its grant", g.Name, path)
		}
	}
	return ""
}

// denyWarnings returns denyWarning for every group the bootstrap block owns
// in root, when ctx's namespace is root: what a write of cfg there says.
func (c *Core) denyWarnings(ctx context.Context, cfg *identityConfig) []string {
	ns, err := namespace.FromContext(ctx)
	if err != nil || ns.ID != namespace.RootNamespaceID || cfg.mode() != unknownAliasesDeny {
		return nil
	}
	groups, _, _ := c.identityStore.ListGroups(ctx, "")
	var out []string
	for _, g := range groups {
		if w := c.denyWarning(ctx, cfg, g); w != "" {
			out = append(out, w)
		}
	}
	return out
}

// refuseDeclaredGroup refuses an API create of the group name in namespace
// ns when it is root and the bootstrap block declares the name. A group of
// the same name in another namespace is another object. The bootstrap's own
// create passes.
func (c *Core) refuseDeclaredGroup(ctx context.Context, ns *namespace.Namespace, name string) error {
	n := c.declaredNames()
	if n == nil || ns.ID != namespace.RootNamespaceID {
		return nil
	}
	if _, ok := n.groups[name]; !ok {
		return nil
	}
	if _, ok := bootstrapWrite(ctx); ok {
		return nil
	}
	return declaredRefusal(fmt.Sprintf("group %q", name))
}

// The ownership of an auth mount, as its entry's ownership holds it.
const (
	// mountAPI is a mount the block never owned, or one it released that the
	// API has written since.
	mountAPI uint32 = iota

	// mountOwned is a mount the block owns (Declarative), whether or not it
	// carries the block's mark.
	mountOwned

	// mountReleased is a mount the block released, untouched since: the mark
	// alone.
	mountReleased
)

// ownershipState returns the entry's ownership, one of the mount* states. It
// takes no lock and does not allocate.
func (e *MountEntry) ownershipState() uint32 {
	return e.ownership.Load()
}

// setOwnership sets Declarative and Declared, and the copy the request path
// reads. The caller holds the auth table's lock, or has not published the
// entry yet.
func (e *MountEntry) setOwnership(declarative bool, mark *logical.DeclaredMark) {
	e.Declarative, e.Declared = declarative, mark
	e.syncOwnership()
}

// syncOwnership sets the copy the request path reads from Declarative and
// Declared. Ownership is decided by Declarative alone.
func (e *MountEntry) syncOwnership() {
	state := mountAPI
	switch {
	case e.Declarative:
		state = mountOwned
	case e.Declared != nil:
		state = mountReleased
	}
	e.ownership.Store(state)
}

// refuseOwnedAuthMount refuses removing the auth mount entry through the API
// while the bootstrap block owns it. The bootstrap's own requests pass.
func refuseOwnedAuthMount(ctx context.Context, entry *MountEntry) error {
	if entry.Class != mountClassAuth || entry.ownershipState() != mountOwned {
		return nil
	}
	if _, ok := bootstrapWrite(ctx); ok {
		return nil
	}
	return ownedRefusal(fmt.Sprintf("auth mount %q", authRoutePrefix+entry.Path))
}

// authMountWrite decides a request of operation op to a control path of the
// auth mount entry, one that writes: refused while the bootstrap block owns
// the mount; for a mount the block released, its mark is dropped first. A
// read or a list, the bootstrap's own requests, and a mount the block never
// owned pass untouched, the last after one atomic load.
func (c *Core) authMountWrite(ctx context.Context, entry *MountEntry, op logical.Operation) error {
	state := entry.ownershipState()
	if state == mountAPI {
		return nil
	}
	switch op {
	case logical.CreateOperation, logical.UpdateOperation, logical.PatchOperation, logical.DeleteOperation:
	default:
		return nil
	}
	if _, ok := bootstrapWrite(ctx); ok {
		return nil
	}
	if state == mountOwned {
		return ownedRefusal(fmt.Sprintf("auth mount %q", authRoutePrefix+entry.Path))
	}
	// Released, and this server's block declares it: its run takes it back,
	// and a write first would make it a conflict for good. A declared name
	// is refused to the API whether its object exists yet or not.
	if n := c.declaredNames(); n != nil && entry.NamespaceID == namespace.RootNamespaceID && slices.Contains(n.mounts, entry.Path) {
		return releasedRefusal(fmt.Sprintf("auth mount %q", authRoutePrefix+entry.Path))
	}
	return c.dropReleasedAuthMark(ctx, entry)
}

// dropReleasedAuthMark removes the bootstrap block's mark from entry, a mount
// the block released, ahead of the API's first write to it: from then on it
// is an API mount, which the block never takes back. It is dropped before
// that write, so no failure between the two can leave a mount the API changed
// looking untouched. A mount whose mark another write dropped first, or that
// has left the table, is left alone. One the block re-adopted since the
// request looked is owned, and the write is refused.
func (c *Core) dropReleasedAuthMark(ctx context.Context, entry *MountEntry) error {
	c.authLock.Lock()
	defer c.authLock.Unlock()

	switch {
	case entry.ownershipState() == mountOwned:
		return ownedRefusal(fmt.Sprintf("auth mount %q", authRoutePrefix+entry.Path))
	case entry.ownershipState() != mountReleased || c.auth == nil || !slices.Contains(c.auth.Entries, entry):
		return nil
	}
	mark := entry.Declared
	entry.setOwnership(false, nil)
	if err := c.persistAuth(ctx, nil, c.auth, entry.UUID); err != nil {
		entry.setOwnership(false, mark)
		c.logger.Error("failed to drop the bootstrap block's mark from a released auth mount",
			logger.String("path", authRoutePrefix+entry.Path), logger.Err(err))
		return logical.ErrInternal("failed to update the auth table")
	}
	c.logger.Info("an auth mount the bootstrap block released is written through the API: it is an API mount from now on",
		logger.String("path", authRoutePrefix+entry.Path),
		logger.String("declaration_hash", mark.Hash))
	return nil
}

// stampGroupOwnership sets g's ownership from the request in ctx, whatever g
// carried: owned, with the mark of the declaration applied, for the
// bootstrap's own write; released, the mark kept with the time of the
// release, for its release; an API group for any other. So an API write to a
// group the block released drops the block's mark in the same write.
func stampGroupOwnership(ctx context.Context, g *logical.Group) {
	m, ok := bootstrapWrite(ctx)
	switch {
	case !ok:
		g.Declarative, g.Declared = false, nil
	case m.release:
		g.Declarative, g.Declared = false, &logical.DeclaredMark{Hash: m.hash, ReleasedAt: time.Now().UTC()}
	default:
		g.Declarative, g.Declared = true, &logical.DeclaredMark{Hash: m.hash}
	}
}

// refuseOwnedGroup decides a write to g, the stored group of the namespace in
// ctx. Through the API it is refused while the bootstrap block owns g, and
// while the block released g and this server's block, names, declares it in
// root: the run takes it back, and a write first would drop its mark and keep
// it a conflict for good, so it is refused as a create of a declared name is.
// The bootstrap's own write is refused unless the block owns g or released it
// untouched: the block never takes a group it didn't create, nor one written
// through the API since.
func refuseOwnedGroup(ctx context.Context, g *logical.Group, names *bootstrapNames) error {
	if g == nil {
		return nil
	}
	if _, ok := bootstrapWrite(ctx); ok {
		if g.Declarative || g.Declared != nil {
			return nil
		}
		return logical.ErrConflictf("group %q exists and was not created by the server's bootstrap block", g.Name)
	}
	if g.Declarative {
		return ownedRefusal(fmt.Sprintf("group %q", g.Name))
	}
	if g.Declared != nil && names.declaresRootGroup(ctx, g.Name) {
		return releasedRefusal(fmt.Sprintf("group %q", g.Name))
	}
	return nil
}

// declaresRootGroup reports whether n declares a group named name and ctx is
// the root namespace; a nil n declares nothing.
func (n *bootstrapNames) declaresRootGroup(ctx context.Context, name string) bool {
	if n == nil {
		return false
	}
	if ns, err := namespace.FromContext(ctx); err != nil || ns.ID != namespace.RootNamespaceID {
		return false
	}
	_, ok := n.groups[name]
	return ok
}

// releasedRefusal is the refusal of an API write to what, which a bootstrap
// block released and this server's block declares: its run takes it back.
func releasedRefusal(what string) error {
	return logical.ErrBadRequestf("%s is declared by the server's bootstrap block, whose run takes it back from its release; "+
		"edit the server config and restart instead", what)
}

// checkRootGrantWindow refuses g, a group the bootstrap block declares that
// grants warden-root, unless its valid_until is set and at most
// maxRootGrantAhead after now: root is for emergencies and ends on its own.
// valid_until is absolute, so a group that passed stays within the window.
func checkRootGrantWindow(g *logical.Group, now time.Time) error {
	switch {
	case g.ValidUntil.IsZero():
		return logical.ErrBadRequestf("a group granting %q ends on its own: set valid_until, at most 7 days ahead", builtinRootRole)
	case g.ValidUntil.After(now.Add(maxRootGrantAhead)):
		return logical.ErrBadRequestf("valid_until %s is more than 7 days after this write (%s); a group granting %q ends within 7 days",
			g.ValidUntil.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339), builtinRootRole)
	}
	return nil
}

// refuseDeclaredAutoAuth refuses a write through the API that would change or
// clear prev's auto_auth_path while the bootstrap block declares it: next,
// the config about to be written, or nil for a reset. A write that keeps the
// value, whatever else it changes, passes, and so do the bootstrap's own
// writes.
func refuseDeclaredAutoAuth(ctx context.Context, prev, next *identityConfig) error {
	if prev == nil || !prev.AutoAuthDeclared {
		return nil
	}
	if _, ok := bootstrapWrite(ctx); ok {
		return nil
	}
	what := fmt.Sprintf("auto_auth_path %s", prev.AutoAuthPath)
	if next == nil {
		return logical.ErrBadRequestf("%s is owned by the server's bootstrap block, and a reset would clear it; "+
			"write the other fields back to their defaults instead (unknown_aliases=%s, exempt_mounts=\"\")",
			what, unknownAliasesObserve)
	}
	if next.AutoAuthMount != prev.AutoAuthMount {
		return ownedRefusal(what)
	}
	return nil
}
