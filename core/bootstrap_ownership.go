package core

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stephnangue/warden/config"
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
// block: a pointer load, and nothing more for a server without one.
func (c *Core) declaredNames() *bootstrapNames {
	if c.bootstrap == nil {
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

// refuseOwnedGroup decides a write to g, the stored group. Through the API it
// is refused while the bootstrap block owns g. The bootstrap's own write is
// refused unless the block owns g or released it untouched: the block never
// takes a group it didn't create, nor one written through the API since.
func refuseOwnedGroup(ctx context.Context, g *logical.Group) error {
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
	return nil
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
