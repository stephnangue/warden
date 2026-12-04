package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"

	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// How a namespace treats a caller whose native identity no entity claims, or
// who presents none (unknown_aliases).
const (
	// unknownAliasesObserve admits them as before; the default.
	unknownAliasesObserve = "observe"

	// unknownAliasesDeny refuses them, and a claimed caller whose entity is
	// not governed, unless their mount is exempt.
	unknownAliasesDeny = "deny"
)

// identityConfig is a namespace's identity verdict settings, as stored and as
// published on its nsIndex. Immutable once published; a nil *identityConfig
// reads as the defaults, which is what a namespace that never wrote one has.
type identityConfig struct {
	// UnknownAliases is one of the unknownAliases* modes.
	UnknownAliases string `json:"unknown_aliases"`

	// ExemptMounts are the accessors of the auth mounts whose callers are
	// never refused for an unknown or ungoverned native identity, sorted and
	// without repeats.
	ExemptMounts []string `json:"exempt_mounts"`

	// AutoAuthMount is the accessor of the auth mount that admits a raw
	// credential on the namespace's paths off any provider's surface (the
	// namespace's auto_auth_path), "" for none. AutoAuthPath is that mount's
	// path, "auth/<path>/", as it was named: an accessor is one mount for
	// life and a mount never moves, so the path stays true while the mount
	// exists. The accessor decides: a mount enabled again at the same path is
	// a new accessor, and is not adopted.
	AutoAuthMount string `json:"auto_auth_mount,omitempty"`
	AutoAuthPath  string `json:"auto_auth_path,omitempty"`

	// AutoAuthDeclared is set while the server's bootstrap block declares
	// auto_auth_path (root's only): a write through the API that changes or
	// clears it, and a reset, are refused. Only the bootstrap's own write sets
	// it; every other write keeps it as stored.
	AutoAuthDeclared bool `json:"auto_auth_declared,omitempty"`

	// unreadable marks the config a namespace runs under because its stored
	// one could not be read (deny, nothing exempt). Never stored; a write or a
	// reset replaces it.
	unreadable bool
}

// unreadableIdentityConfig is what a namespace whose stored config cannot be
// read runs under: deny with nothing exempt, the strictest the record could
// have said.
func unreadableIdentityConfig() *identityConfig {
	return &identityConfig{UnknownAliases: unknownAliasesDeny, unreadable: true}
}

// mode returns the unknown_aliases mode, the default for a nil config.
func (c *identityConfig) mode() string {
	if c == nil || c.UnknownAliases == "" {
		return unknownAliasesObserve
	}
	return c.UnknownAliases
}

// exempt reports whether the auth mount with accessor is exempt. It does not
// allocate.
func (c *identityConfig) exempt(accessor string) bool {
	if c == nil {
		return false
	}
	_, ok := slices.BinarySearch(c.ExemptMounts, accessor)
	return ok
}

// isDefault reports whether c changes nothing from the defaults, so a write of
// it removes the stored config.
func (c *identityConfig) isDefault() bool {
	return c.mode() == unknownAliasesObserve && len(c.ExemptMounts) == 0 && c.AutoAuthMount == ""
}

// clone returns a copy of c that shares nothing with it, the defaults for nil.
func (c *identityConfig) clone() *identityConfig {
	if c == nil {
		return &identityConfig{UnknownAliases: unknownAliasesObserve}
	}
	return &identityConfig{UnknownAliases: c.mode(), ExemptMounts: slices.Clone(c.ExemptMounts),
		AutoAuthMount: c.AutoAuthMount, AutoAuthPath: c.AutoAuthPath, AutoAuthDeclared: c.AutoAuthDeclared,
		unreadable: c.unreadable}
}

// parseUnknownAliases checks a mode.
func parseUnknownAliases(s string) (string, error) {
	switch s {
	case unknownAliasesObserve, unknownAliasesDeny:
		return s, nil
	}
	return "", logical.ErrBadRequestf("unknown_aliases must be %q or %q, got %q",
		unknownAliasesObserve, unknownAliasesDeny, s)
}

// Storage layout, beside the groups and entities:
//
//	{namespace-uuid}/config -> JSON-encoded storedIdentityConfig
//
// Absent while the namespace keeps the defaults.
const identityConfigSegment = "config"

func identityConfigKey(nsUUID string) string { return nsUUID + "/" + identityConfigSegment }

const storedIdentityConfigVersion = 1

type storedIdentityConfig struct {
	Version int             `json:"version"`
	Config  *identityConfig `json:"config"`
}

// IdentityConfig returns a copy of the identity config of the namespace in
// ctx, the defaults when it has none.
func (s *IdentityStore) IdentityConfig(ctx context.Context) (*identityConfig, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, ErrNamespaceNotInContext
	}
	return s.namespaceIndex(ns.ID).config.clone(), nil
}

// SetIdentityConfig makes cfg the identity config of the namespace in ctx:
// stored and published under the next generation, so every cached membership
// computes again on its next request. A config equal to the defaults removes
// the stored one. cfg is normalized in place; the store keeps its own copy. A
// nil cfg is a reset to the defaults.
//
// While the bootstrap block declares auto_auth_path, a write through the API
// that changes or clears it, and a reset, are refused; every other write keeps
// the mark. The bootstrap's own write marks the value it writes, and its
// release drops the mark and keeps the value.
func (s *IdentityStore) SetIdentityConfig(ctx context.Context, cfg *identityConfig) error {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return ErrNamespaceNotInContext
	}
	reset := cfg == nil
	if reset {
		cfg = &identityConfig{}
	}
	marker, declaring := bootstrapWrite(ctx)
	if declaring {
		cfg.AutoAuthDeclared = !marker.release && cfg.AutoAuthMount != ""
	}
	// What is written is read back, whatever the namespace ran under before.
	cfg.unreadable = false
	mode, err := parseUnknownAliases(cfg.mode())
	if err != nil {
		return err
	}
	cfg.UnknownAliases = mode
	cfg.ExemptMounts = slices.Compact(slices.Sorted(slices.Values(cfg.ExemptMounts)))
	for _, acc := range cfg.ExemptMounts {
		if !validAccessor(acc) {
			return logical.ErrBadRequest("every exempt mount names an auth mount")
		}
	}
	// A mount by accessor and its path, or neither.
	if (cfg.AutoAuthMount == "") != (cfg.AutoAuthPath == "") || (cfg.AutoAuthMount != "" && !validAccessor(cfg.AutoAuthMount)) {
		return logical.ErrBadRequest("auto_auth_path names an auth mount by its accessor and its path")
	}

	err = func() error {
		s.mu.Lock()
		defer s.mu.Unlock()

		if err := s.writableLocked(); err != nil {
			return err
		}
		// Under mu, where the mark changes: the caller's own check ran on an
		// earlier read.
		prev := s.namespaceIndex(ns.ID).config
		next := cfg
		if reset {
			next = nil
		}
		if err := refuseDeclaredAutoAuth(ctx, prev, next); err != nil {
			return err
		}
		if !declaring {
			cfg.AutoAuthDeclared = prev != nil && prev.AutoAuthDeclared
		}
		var published *identityConfig
		if cfg.isDefault() {
			if err := s.storage.Delete(ctx, identityConfigKey(ns.UUID)); err != nil {
				return fmt.Errorf("failed to delete the identity config: %w", err)
			}
		} else {
			published = cfg.clone()
			data, err := json.Marshal(&storedIdentityConfig{Version: storedIdentityConfigVersion, Config: published})
			if err != nil {
				return fmt.Errorf("failed to marshal the identity config: %w", err)
			}
			if err := s.storage.Put(ctx, &sdklogical.StorageEntry{Key: identityConfigKey(ns.UUID), Value: data}); err != nil {
				return fmt.Errorf("failed to write the identity config: %w", err)
			}
		}
		s.publishConfigLocked(ns.ID, published)
		return nil
	}()
	if err != nil {
		return err
	}
	s.logger.Info("set identity config",
		logger.String("namespace", ns.Path),
		logger.String("unknown_aliases", cfg.mode()),
		logger.Int("exempt_mounts", len(cfg.ExemptMounts)),
		logger.String("auto_auth_path", cfg.AutoAuthPath))
	return nil
}

// publishConfigLocked makes cfg (nil for the defaults) the namespace's config
// under the next generation, keeping its groups and entities as published.
// Caller holds mu.
func (s *IdentityStore) publishConfigLocked(nsID string, cfg *identityConfig) {
	snap := s.snapshot.Load()
	cur := snap.namespace(nsID)
	var next *nsIndex
	if len(cur.groupsByName) > 0 || cur.entities.count() > 0 || cfg != nil {
		n := *cur
		n.gen = s.gen.Add(1)
		n.config = cfg
		next = &n
	}
	s.snapshot.Store(snap.withNamespace(nsID, next))
}

// loadConfigLocked reads the stored identity config of a namespace, nil when it
// has none. A record that does not decode or validate (one a newer version
// wrote, say) is logged and loaded as unreadableIdentityConfig: the record
// may have said deny, so the namespace fails closed rather than admitting
// callers the operator chose to refuse, and a read of the config warns. A
// token no mount issued is never judged, so root can always write or reset it.
// Failing the load instead would keep every namespace sealed over one record.
// Caller holds mu.
func (s *IdentityStore) loadConfigLocked(ctx context.Context, ns *namespace.Namespace) (*identityConfig, error) {
	entry, err := s.storage.Get(ctx, identityConfigKey(ns.UUID))
	if err != nil {
		return nil, fmt.Errorf("failed to read the identity config of namespace %q: %w", ns.Path, err)
	}
	if entry == nil {
		return nil, nil
	}
	var stored storedIdentityConfig
	err = json.Unmarshal(entry.Value, &stored)
	if err == nil && stored.Version != storedIdentityConfigVersion {
		err = fmt.Errorf("unknown storage version %d", stored.Version)
	}
	if err == nil && stored.Config == nil {
		err = fmt.Errorf("record holds no config")
	}
	if err == nil {
		_, err = parseUnknownAliases(stored.Config.mode())
	}
	if err == nil && (stored.Config.AutoAuthMount == "") != (stored.Config.AutoAuthPath == "") {
		err = fmt.Errorf("auto_auth_path holds a mount accessor without its path, or a path without its accessor")
	}
	if err != nil {
		s.logger.Error("the stored identity config cannot be loaded; the namespace runs under unknown_aliases=deny "+
			"with no exempt mounts and no auto_auth_path until it is written or reset",
			logger.String("namespace", ns.Path), logger.Err(err))
		return unreadableIdentityConfig(), nil
	}
	cfg := stored.Config.clone()
	slices.Sort(cfg.ExemptMounts)
	if cfg.isDefault() {
		return nil, nil
	}
	return cfg, nil
}

// legacyAutoAuthPathKey is the custom_metadata key a namespace's
// auto_auth_path was kept under before it moved into its identity config.
const legacyAutoAuthPathKey = "auto_auth_path"

// legacyAutoAuthPathMount checks value, the legacy auto_auth_path of the
// namespace in ctx, as requests resolved it before it moved: verbatim, no
// slash added, under the checks a sys/identity/config write applies. It
// returns the mount's accessor, or why the value admitted no one.
func (c *Core) legacyAutoAuthPathMount(ctx context.Context, value string) (string, error) {
	if !strings.HasSuffix(value, "/") {
		return "", errors.New("it doesn't end in a slash, so it names no auth mount")
	}
	accessor, _, err := c.resolveAutoAuthMount(ctx, value)
	return accessor, err
}

// moveLegacyAutoAuthPaths moves each namespace's auto_auth_path out of its
// custom_metadata into its identity config. It runs at unseal on the active
// node, once the identity store has loaded. The key's presence is the only
// marker: each unseal runs it again, and a namespace without the key costs
// nothing. An unseal never fails for it.
//
// A value that passes legacyAutoAuthPathMount is written to a config that
// names no mount yet, then removed from the record; a crash between the two
// leaves the config written, and the next unseal removes the key only. A
// value that doesn't pass admitted no one: it is left, with a warning, and
// admits no one still. Nothing that was off is turned on.
//
// A namespace whose config can't be read keeps its key: a write would
// replace a record the operator may still recover. A namespace that fails is
// logged and the others are moved; its key is tried again at the next unseal,
// and until then no raw credential is admitted on its own paths.
func (c *Core) moveLegacyAutoAuthPaths(ctx context.Context) {
	namespaces, err := c.namespaceStore.ListAllNamespaces(ctx, false)
	if err != nil {
		c.logger.Error("could not list namespaces to move their auto_auth_path into their identity config", logger.Err(err))
		return
	}
	for _, ns := range namespaces {
		value, ok := ns.CustomMetadata[legacyAutoAuthPathKey]
		if !ok || ns.Tainted {
			continue
		}
		moved, err := c.moveLegacyAutoAuthPath(ctx, ns, value)
		switch {
		case err != nil && moved:
			// The config names it: only the key is left behind, and the next
			// unseal removes it.
			c.logger.Warn("moved the namespace's auto_auth_path into its identity config, but its custom_metadata "+
				"still holds the key; it is removed at the next unseal",
				logger.String("namespace", ns.Path), logger.String("auto_auth_path", value), logger.Err(err))
		case err != nil:
			c.logger.Warn("the auto_auth_path in the namespace's custom_metadata is not moved into its identity config, "+
				"and admits no one; set auto_auth_path with sys/identity/config inside the namespace, then remove the key",
				logger.String("namespace", ns.Path), logger.String("auto_auth_path", value), logger.Err(err))
		case moved:
			c.logger.Info("moved the namespace's auto_auth_path from its custom_metadata into its identity config",
				logger.String("namespace", ns.Path), logger.String("auto_auth_path", value))
		default:
			c.logger.Info("removed the auto_auth_path from the namespace's custom_metadata: its identity config names one already",
				logger.String("namespace", ns.Path), logger.String("auto_auth_path", value))
		}
	}
}

// moveLegacyAutoAuthPath moves value, the legacy auto_auth_path of namespace
// ns, into its identity config and removes the key from its record. moved is
// false when the config named a mount already, or value is empty: the key is
// only removed.
func (c *Core) moveLegacyAutoAuthPath(ctx context.Context, ns *namespace.Namespace, value string) (moved bool, err error) {
	if value != "" {
		nsCtx := namespace.ContextWithNamespace(ctx, ns)
		accessor, err := c.legacyAutoAuthPathMount(nsCtx, value)
		if err != nil {
			return false, err
		}
		cfg, err := c.identityStore.IdentityConfig(nsCtx)
		if err != nil {
			return false, err
		}
		if cfg.unreadable {
			return false, errors.New("the namespace's identity config can't be read")
		}
		if cfg.AutoAuthMount == "" {
			cfg.AutoAuthMount, cfg.AutoAuthPath = accessor, value
			if err := c.identityStore.SetIdentityConfig(nsCtx, cfg); err != nil {
				return false, err
			}
			moved = true
		}
	}
	rootCtx := namespace.ContextWithNamespace(ctx, namespace.RootNamespace)
	// Update only: a namespace deleted since it was listed is not brought back.
	_, err = c.namespaceStore.UpdateNamespaceByPath(rootCtx, ns.Path, func(_ context.Context, n *namespace.Namespace) (*namespace.Namespace, error) {
		delete(n.CustomMetadata, legacyAutoAuthPathKey)
		return n, nil
	})
	return moved, err
}
