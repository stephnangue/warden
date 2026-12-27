package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

const (
	// policySubPath is the sub-path used for the policy store view. This is
	// nested under the system view.
	policySubPath = "policy/"

	// cbpSubPath is the sub-path used for the policy of type CBP. This is
	// nested under policySubPath.
	cbpSubPath = "cbp/"

	// mcpSubPath is the sub-path used for the policy of type MCP. This is
	// nested under policySubPath, beside cbpSubPath.
	mcpSubPath = "mcp/"

	// gitSubPath is the sub-path used for the policy of type git. This is
	// nested under policySubPath, beside cbpSubPath.
	gitSubPath = "git/"

	// policyCacheSize is the number of policies that are kept cached
	policyCacheSize = 1024
)

var (
	immutablePolicies = []string{
		"root",
	}
)

// PolicyStore is used to provide durable storage of policy, and to
// manage CBPs associated with them.
type PolicyStore struct {
	core *Core

	// tokenPoliciesLRU caches parsed policies by namespace and name. Parsing is
	// the expensive step — it compiles every CEL condition — and this cache is
	// kept correct by explicit maintenance: a write replaces the entry, a delete
	// removes it.
	//
	// Compiled CBPs are deliberately NOT cached. Building one from already-parsed
	// policies costs single-digit microseconds (see BenchmarkNewCBP), which is
	// noise beside the credential mint and upstream round trip on the same
	// request. A cache keyed on policy identity previously served a compiled CBP
	// belonging to a policy that had since been deleted and recreated, so
	// removing a permission did not revoke it. Any future cache here must be keyed
	// so that no sequence of writes and deletes can produce a stale hit — content,
	// not identity — and must carry a benchmark showing it earns that risk.
	tokenPoliciesLRU *lru.TwoQueueCache[policyCacheKey, *Policy]

	modifyLock *sync.RWMutex

	// missingBuiltins remembers, per (namespace, type, name) cache key, a
	// built-in policy found missing, tagged with builtinGen at the time it was
	// looked for (see appendDefaultPolicies). builtinGen moves on every write or
	// delete of a built-in name, so an entry recorded before such a change no
	// longer counts.
	missingBuiltins sync.Map
	builtinGen      atomic.Uint64

	logger *logger.GatedLogger
}

// policyVersionShortForm is the Version stored since a gateway request is judged
// on its <mount>/gateway path. A policy stored under an earlier one may have
// been written for role paths (see Policy.shortForm).
const policyVersionShortForm = 3

// PolicyEntry is used to store a policy by name
type PolicyEntry struct {
	Version     int
	DataVersion int
	CASRequired bool
	Raw         string
	Templated   bool
	Type        PolicyType
	Expiration  time.Time
	Modified    time.Time
}

// NewPolicyStore creates a new PolicyStore
func NewPolicyStore(ctx context.Context, core *Core, logger *logger.GatedLogger) (*PolicyStore, error) {
	ps := &PolicyStore{
		modifyLock: new(sync.RWMutex),
		logger:     logger,
		core:       core,
	}

	cache, _ := lru.New2Q[policyCacheKey, *Policy](policyCacheSize)
	ps.tokenPoliciesLRU = cache

	return ps, nil
}

// setupPolicyStore is used to initialize the policy store
// when the Warden is being unsealed.
func (c *Core) setupPolicyStore(ctx context.Context) error {
	// Create the policy store
	var err error
	psLogger := c.logger.WithSystem("policy")
	c.policyStore, err = NewPolicyStore(ctx, c, psLogger)
	if err != nil {
		return err
	}

	return nil
}

// seedNamespacePolicies seeds the built-in policies into every namespace, on
// the active node only, once the mounts are set up: the root namespace's
// policies live in the system mount's storage. A namespace created later is
// seeded when it is created.
func (c *Core) seedNamespacePolicies(ctx context.Context) error {
	namespaces, err := c.namespaceStore.ListAllNamespaces(ctx, true)
	if err != nil {
		return err
	}
	for _, ns := range namespaces {
		if err := c.policyStore.seedDefaultPolicies(namespace.ContextWithNamespace(ctx, ns)); err != nil {
			return fmt.Errorf("namespace %q: %w", ns.Path, err)
		}
	}
	return nil
}

// teardownPolicyStore is used to reverse setupPolicyStore
// when the Warden is being sealed.
func (c *Core) teardownPolicyStore() error {
	c.policyStore = nil
	return nil
}

// SetPolicy is used to create or update the given policy
func (ps *PolicyStore) SetPolicy(ctx context.Context, p *Policy, casVersion *int) error {
	if p == nil {
		return errors.New("nil policy passed in for storage")
	}
	if p.Name == "" {
		return errors.New("policy name missing")
	}
	name, ok := logical.CanonicalPolicyName(p.Name)
	if !ok {
		return logical.ErrBadRequestf("invalid policy name %.64q: %s", p.Name, logical.PolicyNameRule)
	}
	p.Name = name
	if slices.Contains(immutablePolicies, p.Name) {
		return fmt.Errorf("cannot update %q policy", p.Name)
	}
	if isReservedPolicyName(p.Name) && !isBuiltinPolicy(p.Name, p.Type) {
		return errReservedPolicyName
	}
	if err := refuseRoleForm(p); err != nil {
		return err
	}

	return ps.setPolicyInternal(ctx, p, casVersion)
}

func (ps *PolicyStore) setPolicyInternal(ctx context.Context, p *Policy, casVersion *int) error {
	ps.modifyLock.Lock()
	defer ps.modifyLock.Unlock()
	return ps.setPolicyLocked(ctx, p, casVersion)
}

// setPolicyLocked stores p. The caller holds modifyLock exclusively.
func (ps *PolicyStore) setPolicyLocked(ctx context.Context, p *Policy, casVersion *int) error {
	// Get the appropriate view based on policy type and namespace
	view := ps.getBarrierView(p.namespace, p.Type)
	if view == nil {
		return errors.New("unknown policy type, cannot set")
	}

	// Policy names are unique across types. Token attachment is a flat list of
	// names with no type dimension, so a name resolving in two views would
	// attach ambiguously.
	otherType, held, err := ps.nameHeldByOtherType(ctx, p.namespace, p.Name, p.Type)
	if err != nil {
		return err
	}
	if held {
		return logical.ErrBadRequest(fmt.Sprintf(
			"policy name %q is already in use by a %s policy; policy names are unique across types",
			p.Name, otherType))
	}

	p.Modified = time.Now()

	existingEntry, err := view.Get(ctx, p.Name)
	if err != nil {
		return fmt.Errorf("unable to get existing policy for check-and-set: %w", err)
	}

	var existing PolicyEntry
	if existingEntry != nil {
		if err := existingEntry.DecodeJSON(&existing); err != nil {
			return fmt.Errorf("failed to decode existing policy: %w", err)
		}
	}

	// A failed check-and-set is the caller's race to lose, not a server fault.
	// These carry their own status because a plain error falls through the wire
	// mapping's default and answers 500, which tells a caller who was overtaken
	// that the server broke.
	casRequired := existing.CASRequired || p.CASRequired
	if casVersion == nil && casRequired {
		return logical.ErrBadRequest("check-and-set parameter required for this call")
	}
	if casVersion != nil {
		if *casVersion == -1 && existingEntry != nil {
			return logical.ErrBadRequest("check-and-set parameter set to -1 on existing entry")
		}

		if *casVersion != -1 && *casVersion != existing.DataVersion {
			return logical.ErrBadRequest("check-and-set parameter did not match the current version")
		}
	}

	// Create the entry
	p.DataVersion = existing.DataVersion + 1
	entry, err := sdklogical.StorageEntryJSON(p.Name, &PolicyEntry{
		Version:     policyVersionShortForm,
		DataVersion: p.DataVersion,
		CASRequired: p.CASRequired,
		Raw:         p.Raw,
		Type:        p.Type,
		Templated:   p.Templated,
		Expiration:  p.Expiration,
		Modified:    p.Modified,
	})
	if err != nil {
		return fmt.Errorf("failed to create entry: %w", err)
	}

	// Construct the cache key
	index := ps.cacheKey(p.namespace, p.Name, p.Type)

	switch p.Type {
	case PolicyTypeCBP, PolicyTypeMCP, PolicyTypeGit:
		if err := view.Put(ctx, entry); err != nil {
			return fmt.Errorf("failed to persist policy: %w", err)
		}

		p.markShortForm()
		p.finalize()
		if ps.tokenPoliciesLRU != nil {
			ps.tokenPoliciesLRU.Add(index, p)
		}
		if isBuiltinPolicy(p.Name, p.Type) {
			ps.builtinGen.Add(1)
		}
	default:
		return errors.New("unknown policy type, cannot set")
	}

	return nil
}

// nameHeldByOtherType reports whether a policy of another type than policyType
// has this name in ns, and which type. The caller holds modifyLock exclusively:
// the views are read directly, since switchedGetPolicy would take it again.
func (ps *PolicyStore) nameHeldByOtherType(ctx context.Context, ns *namespace.Namespace, name string, policyType PolicyType) (PolicyType, bool, error) {
	for _, otherType := range policyTypes {
		if otherType == policyType {
			continue
		}
		held, err := ps.getBarrierView(ns, otherType).Get(ctx, name)
		if err != nil {
			return 0, false, fmt.Errorf("unable to check policy name against %s policies: %w", otherType, err)
		}
		if held != nil {
			return otherType, true, nil
		}
	}
	return 0, false, nil
}

// getBarrierView returns the appropriate barrier view for the given namespace
// and policy type, or nil for a type that has no view.
func (ps *PolicyStore) getBarrierView(ns *namespace.Namespace, policyType PolicyType) BarrierView {
	var subPath string
	switch policyType {
	case PolicyTypeCBP:
		subPath = policySubPath + cbpSubPath
	case PolicyTypeMCP:
		subPath = policySubPath + mcpSubPath
	case PolicyTypeGit:
		subPath = policySubPath + gitSubPath
	default:
		return nil
	}
	if ns.ID == namespace.RootNamespaceID {
		return ps.core.systemBarrierView.SubView(subPath)
	}
	return ps.core.namespaceMountEntryView(ns, systemBarrierPrefix+subPath)
}

// GetPolicy is used to fetch the named policy
func (ps *PolicyStore) GetPolicy(ctx context.Context, name string, policyType PolicyType) (*Policy, error) {
	return ps.switchedGetPolicy(ctx, name, policyType, true)
}

func (ps *PolicyStore) switchedGetPolicy(ctx context.Context, name string, policyType PolicyType, grabLock bool) (*Policy, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	// A name with no canonical form names no policy. Refusing it here, before
	// the cache, is what keeps a crafted name off another policy's entry.
	name, ok := logical.CanonicalPolicyName(name)
	if !ok {
		return nil, nil
	}
	index := ps.cacheKey(ns, name, policyType)

	var cache *lru.TwoQueueCache[policyCacheKey, *Policy]

	switch policyType {
	case PolicyTypeCBP, PolicyTypeMCP, PolicyTypeGit:
		cache = ps.tokenPoliciesLRU
	default:
		return nil, fmt.Errorf("unknown policy type %d", policyType)
	}

	if cache != nil {
		// Check for cached policy.
		if raw, ok := cache.Get(index); ok {
			// Check for expiration of cached policy.
			if !raw.Expiration.IsZero() && time.Now().After(raw.Expiration) {
				// Only remove the entry from cache; we have not locked the
				// store so a change might have modified it but hasn't yet
				// invalidated the cache entry.
				//
				// We remove it from cache and fall through to fetching the
				// actual policy here.
				cache.Remove(index)
			} else {
				return raw, nil
			}
		}
	}

	// Special case the root policy
	if policyType == PolicyTypeCBP && name == "root" && ns.ID == namespace.RootNamespaceID {
		// Paths empty, not nil: nil reads as "never parsed" to CBP(), which
		// would try to parse root's (empty) body on every root request.
		p := &Policy{
			Name:      "root",
			namespace: namespace.RootNamespace,
			Type:      PolicyTypeCBP,
			Paths:     []*PathRules{},

			roleSpelling: roleSpellingNever,
			shortForm:    true,
		}
		p.finalize()
		if cache != nil {
			cache.Add(index, p)
		}
		return p, nil
	}

	// The storage view is built only past the cache: building one allocates,
	// and a cache hit, the common case on the request path, never reads it.
	view := ps.getBarrierView(ns, policyType)

	if grabLock {
		ps.modifyLock.Lock()
		defer ps.modifyLock.Unlock()
	}

	// See if anything has added it since we got the lock. At this point,
	// any subsequent writes would be committed, so if this policy were then
	// read ahead of us getting the write lock, it would be up-to-date (as
	// write would've removed the policy). However, all this could've occurred
	// after our earlier cache read above.
	if cache != nil {
		if raw, ok := cache.Get(index); ok {
			// Check for expiration of cached policy.
			if !raw.Expiration.IsZero() && time.Now().After(raw.Expiration) {
				// This is an odd edge case. We have the entry in cache and we
				// know nobody else has yet modified it in storage, otherwise
				// we wouldn't have held the modifyLock. Remove it both from
				// cache and from storage.
				if err := view.Delete(ctx, name); err != nil {
					return nil, fmt.Errorf("failed to remove expired policy: %w", err)
				}

				cache.Remove(index)
				return nil, nil
			}

			return raw, nil
		}
	}

	// Nil-check on the view before proceeding to retrieve from storage
	if view == nil {
		return nil, fmt.Errorf("unable to get the barrier subview for policy type %q", policyType)
	}

	out, err := view.Get(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("failed to read policy: %w", err)
	}

	if out == nil {
		return nil, nil
	}

	policyEntry := new(PolicyEntry)
	policy := new(Policy)
	err = out.DecodeJSON(policyEntry)
	if err != nil {
		return nil, fmt.Errorf("failed to parse policy: %w", err)
	}

	// Handle expiration, removing the entry if it is expired.
	if !policyEntry.Expiration.IsZero() && time.Now().After(policyEntry.Expiration) {
		if err := view.Delete(ctx, name); err != nil {
			return nil, fmt.Errorf("failed to remove expired policy: %w", err)
		}

		return nil, nil
	}

	// Set these up here so that they're available for loading into
	// Sentinel
	policy.Name = name
	policy.DataVersion = policyEntry.DataVersion
	policy.CASRequired = policyEntry.CASRequired
	policy.Raw = policyEntry.Raw
	policy.Type = policyEntry.Type
	policy.Templated = policyEntry.Templated
	policy.Expiration = policyEntry.Expiration
	policy.Modified = policyEntry.Modified
	policy.namespace = ns
	var parsed *Policy
	switch policyEntry.Type {
	case PolicyTypeCBP:
		parsed, err = ParseCBPPolicy(ns, policyEntry.Raw)
	case PolicyTypeMCP:
		parsed, err = ParseMCPPolicy(ns, policyEntry.Raw)
	case PolicyTypeGit:
		parsed, err = ParseGitPolicy(ns, policyEntry.Raw)
	default:
		return nil, fmt.Errorf("unknown policy type %d", policyEntry.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to parse policy: %w", err)
	}
	// What the parser found, and not the name: the body may set another.
	policy.Paths = parsed.Paths
	policy.roleForm, policy.roleSpelling = parsed.roleForm, parsed.roleSpelling
	if policyEntry.Version >= policyVersionShortForm {
		policy.markShortForm()
	}
	// Once for each load into the cache, not for each request. One written since
	// this version holds at most what the write already warned about.
	if len(policy.roleForm) > 0 && !policy.shortForm {
		ps.logger.Warn("stored policy: "+roleFormNotice,
			logger.String("namespace", ns.Path),
			logger.String("policy", policy.Name),
			logger.String("type", policy.Type.String()),
			logger.Any("found", policy.roleFormAdvice()))
	}

	policy.finalize()
	if cache != nil {
		// Update the LRU cache
		cache.Add(index, policy)
	}

	return policy, nil
}

// ListPolicies is used to list the available policies
func (ps *PolicyStore) ListPolicies(ctx context.Context, policyType PolicyType, omitNonAssignable bool) ([]string, error) {
	return ps.ListPoliciesWithPrefix(ctx, policyType, "", omitNonAssignable)
}

// ListPoliciesWithPrefix is used to list policies with the given prefix in the specified namespace
// omitNonAssignable dictates whether result list
// should also contain the nonAssignable policies
func (ps *PolicyStore) ListPoliciesWithPrefix(ctx context.Context, policyType PolicyType, prefix string, omitNonAssignable bool) ([]string, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, err
	}
	if ns == nil {
		return nil, namespace.ErrNoNamespace
	}

	// Get the appropriate view based on policy type and namespace
	view := ps.getBarrierView(ns, policyType)

	// Scan the view, since the policy names are the same as the
	// key names.
	var keys []string
	switch policyType {
	case PolicyTypeCBP, PolicyTypeMCP, PolicyTypeGit:
		keys, err = sdklogical.CollectKeysWithPrefix(ctx, view, prefix)
	default:
		return nil, fmt.Errorf("unknown policy type %d", policyType)
	}

	if omitNonAssignable {
		keys = slices.DeleteFunc(keys, logical.IsNonAssignablePolicy)
	}

	return keys, err
}

// DeletePolicy is used to delete the named policy
func (ps *PolicyStore) DeletePolicy(ctx context.Context, name string, policyType PolicyType) error {
	return ps.switchedDeletePolicy(ctx, name, policyType, true, false)
}

// deletePolicyForce is used to delete the named policy and force it even if
// default or a singleton. It's used for invalidations or namespace deletion
// where we internally need to actually remove a policy that the user normally
// isn't allowed to remove.
func (ps *PolicyStore) deletePolicyForce(ctx context.Context, name string, policyType PolicyType) error {
	return ps.switchedDeletePolicy(ctx, name, policyType, true, true)
}

func (ps *PolicyStore) switchedDeletePolicy(ctx context.Context, name string, policyType PolicyType, physicalDeletion, force bool) error {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return err
	}
	// If not set, the call comes from invalidation, where we'll already have
	// grabbed the lock
	if physicalDeletion {
		ps.modifyLock.Lock()
		defer ps.modifyLock.Unlock()
	}

	canonical, ok := logical.CanonicalPolicyName(name)
	if !ok {
		return logical.ErrBadRequestf("invalid policy name %.64q: %s", name, logical.PolicyNameRule)
	}
	name = canonical
	index := ps.cacheKey(ns, name, policyType)

	view := ps.getBarrierView(ns, policyType)

	switch policyType {
	case PolicyTypeCBP, PolicyTypeMCP, PolicyTypeGit:
		if !force {
			if slices.Contains(immutablePolicies, name) {
				return fmt.Errorf("cannot delete %q policy", name)
			}
			// A built-in is edited, never deleted: emptying it is how its
			// grants are withdrawn. A policy left under another reserved name
			// can be deleted, to clean it up.
			if isBuiltinPolicy(name, policyType) {
				return logical.ErrBadRequestf("cannot delete built-in policy %q; edit it instead", name)
			}
		}

		if physicalDeletion {
			err := view.Delete(ctx, name)
			if err != nil {
				return fmt.Errorf("failed to delete policy: %w", err)
			}
		}

		if ps.tokenPoliciesLRU != nil {
			// Clear the cache
			ps.tokenPoliciesLRU.Remove(index)
		}
		if isBuiltinPolicy(name, policyType) {
			ps.builtinGen.Add(1)
		}
	default:
		// Previously an unrouted type fell out of this switch reporting success
		// while deleting nothing.
		return fmt.Errorf("unknown policy type %d", policyType)
	}

	return nil
}

// getPolicyAnyType resolves a token-attached policy name across the policy
// types. Token attachment is a flat list of names with no type dimension, so a
// name has to be looked for in each view; names are unique across types, so at
// most one view can answer.
//
// It resolves through GetPolicy rather than reading the barrier views
// directly. That path owns two things a raw read would lose: the root policy is
// synthesized and never stored, so a direct view read returns nil for it and
// every root token would end up with an empty CBP; and the locked branch
// deletes an expired policy from the correct typed view.
//
// The cache is probed under every typed key first so a warm MCP name costs one
// extra map lookup, and a git name two, instead of a miss against the CBP view
// on every request. Only a name in no view reaches storage once for each type,
// and such a name grants and restricts nothing either way.
func (ps *PolicyStore) getPolicyAnyType(ctx context.Context, name string) (*Policy, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, err
	}

	saneName, ok := logical.CanonicalPolicyName(name)
	if !ok {
		// Grants and restricts nothing, like a name in no view.
		return nil, nil
	}

	if ps.tokenPoliciesLRU != nil {
		for _, policyType := range policyTypes {
			raw, ok := ps.tokenPoliciesLRU.Get(ps.cacheKey(ns, saneName, policyType))
			if !ok {
				continue
			}
			if !raw.Expiration.IsZero() && time.Now().After(raw.Expiration) {
				// Leave the eviction to the locked path below, which also
				// removes it from storage.
				break
			}
			return raw, nil
		}
	}

	for _, policyType := range policyTypes {
		p, err := ps.GetPolicy(ctx, saneName, policyType)
		if err != nil {
			return nil, err
		}
		if p != nil {
			return p, nil
		}
	}

	return nil, nil
}

// policyNamespaceUUID returns a policy's namespace UUID, or "" when it carries
// no namespace, so ordering stays total over a mixed set.
func policyNamespaceUUID(p *Policy) string {
	if p == nil || p.namespace == nil {
		return ""
	}
	return p.namespace.UUID
}

// CBP is used to return an CBP which is built using the
// named policies and pre-fetched policies if given.
func (ps *PolicyStore) CBP(ctx context.Context, policyNames map[string][]string, additionalPolicies ...*Policy) (*CBP, error) {
	var allPolicies []*Policy

	// Fetch the named policies
	for nsID, nsPolicyNames := range policyNames {
		policyNS, err := ps.core.NamespaceByID(ctx, nsID)
		if err != nil {
			return nil, err
		}
		if policyNS == nil {
			return nil, namespace.ErrNoNamespace
		}
		policyCtx := namespace.ContextWithNamespace(ctx, policyNS)
		for _, nsPolicyName := range nsPolicyNames {
			p, err := ps.getPolicyAnyType(policyCtx, nsPolicyName)
			if err != nil {
				return nil, fmt.Errorf("failed to get policy: %w", err)
			}
			if p != nil {
				allPolicies = append(allPolicies, p)
			}
		}
	}

	// Order the named policies before anything depends on their sequence. They
	// were gathered by ranging a map, so their order is randomised per call, and
	// compilation is not order-independent: the first policy carrying a
	// list_scan_response_keys_filter_path for a path wins. Left unordered, a
	// token whose policies disagree on that field would get a different filter
	// from one request to the next.
	slices.SortFunc(allPolicies, func(a, b *Policy) int {
		if c := strings.Compare(policyNamespaceUUID(a), policyNamespaceUUID(b)); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})

	return ps.compile(ctx, allPolicies, additionalPolicies)
}

// cbpForNamespace is the request path's entry: every name is resolved in the
// namespace ctx carries, which is also the namespace the CBP is compiled in.
// It takes no map and looks the namespace up no second time, and the policies
// are gathered in a fixed buffer that reaches the heap only past eight.
func (ps *PolicyStore) cbpForNamespace(ctx context.Context, names []string, additional []*Policy) (*CBP, error) {
	var buf [8]*Policy
	all := buf[:0]
	for _, name := range names {
		p, err := ps.getPolicyAnyType(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("failed to get policy: %w", err)
		}
		if p != nil {
			all = append(all, p)
		}
	}
	// One namespace, so CBP()'s order reduces to the name order.
	slices.SortFunc(all, func(a, b *Policy) int { return strings.Compare(a.Name, b.Name) })
	return ps.compile(ctx, all, additional)
}

// compile compiles the named policies, already ordered, followed by the
// pre-fetched ones, parsing any that arrives without parsed paths.
func (ps *PolicyStore) compile(ctx context.Context, allPolicies []*Policy, additionalPolicies []*Policy) (*CBP, error) {
	// Pre-fetched policies keep their caller-given order, appended after the
	// named ones. The caller chose that sequence; sorting it would be discarding
	// information rather than adding determinism.
	allPolicies = append(allPolicies, additionalPolicies...)

	for i, policy := range allPolicies {
		// Reuse the parse already performed and cached by GetPolicy. Re-parse
		// only when a prefetched policy arrived without parsed paths. No policy
		// type carries per-request templating, so a cached parse is
		// always reusable and never identity-dependent.
		if policy.Paths != nil {
			continue
		}

		var p *Policy
		var err error
		switch policy.Type {
		case PolicyTypeCBP:
			p, err = parseCBPPolicy(policy.namespace, policy.Raw)
		case PolicyTypeMCP:
			p, err = ParseMCPPolicy(policy.namespace, policy.Raw)
		case PolicyTypeGit:
			p, err = ParseGitPolicy(policy.namespace, policy.Raw)
		default:
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("error parsing policy %q: %w", policy.Name, err)
		}
		p.Name = policy.Name
		if policy.shortForm {
			p.markShortForm()
		}
		p.finalize()
		allPolicies[i] = p
	}

	// Compiled fresh every time. The policies themselves come from a cache; only
	// the assembly is repeated, and it is cheap enough that caching it bought
	// less than the staleness it risked.
	cbp, err := NewCBP(ctx, allPolicies)
	if err != nil {
		return nil, fmt.Errorf("failed to construct CBP: %w", err)
	}

	return cbp, nil
}

// policyCacheKey is the LRU key for a policy. Its fields are compared one by
// one, never joined into a string, so no name can be spelled to equal another
// namespace's or another type's key. The type is part of the key because each
// type lives in a storage view of its own and all share one cache — without it,
// a CBP and an MCP policy of the same name would collide.
type policyCacheKey struct {
	nsUUID     string
	policyType PolicyType
	name       string
}

// cacheKey builds the LRU key for a policy. name must already be canonical.
func (ps *PolicyStore) cacheKey(ns *namespace.Namespace, name string, policyType PolicyType) policyCacheKey {
	return policyCacheKey{nsUUID: ns.UUID, policyType: policyType, name: name}
}
