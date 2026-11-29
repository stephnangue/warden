package core

import (
	"context"
	"fmt"
	"slices"
	"time"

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

// withBootstrapWrite returns ctx carrying the bootstrap marker: the requests
// the bootstrap block is applied with, applying the declaration whose hash is
// hash. Only core sets it, and no HTTP input maps to it. It lets the request
// past the ownership refusals, and makes the store mark the object it writes.
func withBootstrapWrite(ctx context.Context, hash string) context.Context {
	return context.WithValue(ctx, bootstrapWriteKey{}, hash)
}

// bootstrapWrite returns the hash of the declaration the request in ctx
// applies, and whether it carries the bootstrap marker.
func bootstrapWrite(ctx context.Context) (hash string, ok bool) {
	hash, ok = ctx.Value(bootstrapWriteKey{}).(string)
	return hash, ok
}

// ownedRefusal is the refusal of a write through the API to what, an object
// the server's bootstrap block owns.
func ownedRefusal(what string) error {
	return logical.ErrBadRequestf("%s is owned by the server's bootstrap block; edit the server config and restart instead", what)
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
// has left the table, is left alone.
func (c *Core) dropReleasedAuthMark(ctx context.Context, entry *MountEntry) error {
	c.authLock.Lock()
	defer c.authLock.Unlock()

	if entry.ownershipState() != mountReleased || c.auth == nil || !slices.Contains(c.auth.Entries, entry) {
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
// bootstrap's own write; an API group for any other. So an API write to a
// group the block released drops the block's mark in the same write.
func stampGroupOwnership(ctx context.Context, g *logical.Group) {
	if hash, ok := bootstrapWrite(ctx); ok {
		g.Declarative, g.Declared = true, &logical.DeclaredMark{Hash: hash}
		return
	}
	g.Declarative, g.Declared = false, nil
}

// refuseOwnedGroup refuses a write through the API to g, the stored group,
// while the bootstrap block owns it. The bootstrap's own writes pass.
func refuseOwnedGroup(ctx context.Context, g *logical.Group) error {
	if g == nil || !g.Declarative {
		return nil
	}
	if _, ok := bootstrapWrite(ctx); ok {
		return nil
	}
	return ownedRefusal(fmt.Sprintf("group %q", g.Name))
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
