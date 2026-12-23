package badge

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/hashicorp/hcl/v2"

	"github.com/stephnangue/warden/config"
)

// Set is every badge the server config declares. It never changes once built,
// so it needs no lock. It gives out badges only: a consumer has no way to
// reach a custodian.
type Set struct {
	custodians []setCustodian
	badges     map[string]setBadge
}

type setCustodian struct {
	Custodian
	block config.CustodianBlock
}

type setBadge struct {
	Badge
	custodian string
	block     config.BadgeBlock
	// user is the consumer in the config that names the badge, nil for none.
	user *Use
}

// Use is a consumer in the server config and the badge it names.
type Use struct {
	Consumer Consumer
	Badge    string
	DefRange hcl.Range
}

// NewSet builds the custodians and their badges from their blocks, and gives
// each badge to the use that names it. It checks that each badge's type is one
// its custodian issues, and that each use names a badge of a type its consumer
// takes and that no other consumer names. It does no I/O.
//
// The error joins every finding, each naming the block it is about.
func NewSet(blocks []config.CustodianBlock, uses []Use, types map[string]CustodianType, opts Options) (*Set, error) {
	s := &Set{badges: make(map[string]setBadge)}
	var errs []error
	for _, block := range blocks {
		errs = append(errs, s.addCustodian(block, types, opts)...)
	}
	// A badge that failed to build is missing from the set: the uses would
	// only repeat that.
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	for _, use := range uses {
		if err := s.assign(use); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", use.DefRange, err))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return s, nil
}

func (s *Set) addCustodian(block config.CustodianBlock, types map[string]CustodianType, opts Options) []error {
	fail := func(at hcl.Range, err error) error {
		return fmt.Errorf("%s: custodian %q: %w", at, block.Type, err)
	}
	typ, ok := types[block.Type]
	if !ok {
		return []error{fail(block.DefRange, unknownCustodian(block.Type, types))}
	}
	c, err := typ.NewCustodian(block.Attrs, opts)
	if err != nil {
		return []error{fail(block.DefRange, err)}
	}
	s.custodians = append(s.custodians, setCustodian{Custodian: c, block: block})

	var errs []error
	for _, bb := range block.Badges {
		b, err := newBadge(c, Type(bb.Type), typ.Issues(), bb)
		if err != nil {
			errs = append(errs, fail(bb.DefRange, fmt.Errorf("badge %q %q: %w", bb.Type, bb.Name, err)))
			continue
		}
		s.badges[bb.Name] = setBadge{Badge: b, custodian: block.Type, block: bb}
	}
	return errs
}

func newBadge(c Custodian, typ Type, issues []Type, block config.BadgeBlock) (Badge, error) {
	switch {
	case !slices.Contains(allTypes, typ):
		return nil, fmt.Errorf("unknown badge type; this custodian issues %s", ABadge(issues...))
	case !slices.Contains(issues, typ):
		return nil, fmt.Errorf("this custodian issues no badge of that type; it issues %s", ABadge(issues...))
	}
	b, err := c.NewBadge(typ, block.Name, block.Attrs)
	if err != nil {
		return nil, err
	}
	if !yields(typ, b) {
		return nil, fmt.Errorf("internal: %T doesn't yield what %s does", b, ABadge(typ))
	}
	return b, nil
}

func unknownCustodian(typ string, types map[string]CustodianType) error {
	what := "unknown custodian type"
	if slices.Contains(reservedCustodians, typ) {
		what = "this custodian type is reserved for a later release"
	}
	known := slices.Sorted(maps.Keys(types))
	if len(known) == 0 {
		return fmt.Errorf("%s; this release has none", what)
	}
	return fmt.Errorf("%s; this release has: %s", what, strings.Join(known, ", "))
}

// assign gives use's badge to its consumer. Two uses of one kind, such as the
// two seal blocks of a migration, are one consumer.
func (s *Set) assign(use Use) error {
	b, err := s.find(use.Badge, use.Consumer)
	if err != nil {
		return err
	}
	if b.user != nil && b.user.Consumer.Kind != use.Consumer.Kind {
		return b.alreadyNamed(use.Consumer)
	}
	b.user = &use
	s.badges[use.Badge] = b
	return nil
}

// Lookup returns the badge named name for c, if c takes a badge of its type
// and no other consumer names it. A consumer in the config gets the badge its
// use names; one outside it, the publisher, a badge that no use names.
func (s *Set) Lookup(name string, c Consumer) (Badge, error) {
	b, err := s.find(name, c)
	if err != nil {
		return nil, err
	}
	if b.user != nil && b.user.Consumer.Kind != c.Kind {
		return nil, b.alreadyNamed(c)
	}
	return b.Badge, nil
}

// find returns the badge named name, if c takes a badge of its type.
func (s *Set) find(name string, c Consumer) (setBadge, error) {
	b, ok := s.badges[name]
	if !ok {
		declared := "none"
		if len(s.badges) > 0 {
			declared = strings.Join(slices.Sorted(maps.Keys(s.badges)), ", ")
		}
		return setBadge{}, fmt.Errorf("%s: no badge named %q in this server's config; declared: %s", c, name, declared)
	}
	if len(c.Takes) == 0 {
		return setBadge{}, fmt.Errorf("%s takes no badge", c)
	}
	if !slices.Contains(c.Takes, Type(b.block.Type)) {
		return setBadge{}, fmt.Errorf("%s: badge %q is %s; this %s takes %s", c, name, ABadge(Type(b.block.Type)), c.Kind, ABadge(c.Takes...))
	}
	return b, nil
}

func (b setBadge) alreadyNamed(c Consumer) error {
	return fmt.Errorf("%s: badge %q is already named by %s at %s; a badge has one consumer",
		c, b.block.Name, b.user.Consumer, b.user.DefRange)
}

func (b setBadge) String() string {
	return fmt.Sprintf("custodian %q: badge %q %q", b.custodian, b.block.Type, b.block.Name)
}

// Warnings returns what is likely a mistake and stops nothing: a custodian
// with no badge, and a badge that nothing names. The second only for a badge of
// one of inConfig, the types that only consumers in the config take: a badge of
// another type may be named by a consumer the config doesn't show.
func (s *Set) Warnings(inConfig []Type) []string {
	var warnings []string
	for _, c := range s.custodians {
		if len(c.block.Badges) == 0 {
			warnings = append(warnings, fmt.Sprintf("%s: custodian %q: it holds no badge, so nothing signs in through it",
				c.block.DefRange, c.block.Type))
		}
		for _, bb := range c.block.Badges {
			b := s.badges[bb.Name]
			if b.user == nil && slices.Contains(inConfig, Type(bb.Type)) {
				warnings = append(warnings, fmt.Sprintf("%s: %s: nothing names it", bb.DefRange, b))
			}
		}
	}
	return warnings
}

// Check runs every custodian's local checks, and returns their warnings. The
// error joins every finding.
func (s *Set) Check(ctx context.Context) (warnings []string, err error) {
	var errs []error
	for _, c := range s.custodians {
		at := fmt.Sprintf("%s: custodian %q", c.block.DefRange, c.block.Type)
		found, err := c.Check(ctx)
		for _, w := range found {
			warnings = append(warnings, at+": "+w)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", at, err))
		}
	}
	return warnings, errors.Join(errs...)
}

// SignIn signs in, once, with the badge each use of a consumer of one of kinds
// names, and returns the badges' warnings. The error joins every finding.
func (s *Set) SignIn(ctx context.Context, kinds ...string) (warnings []string, err error) {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(s.badges)) {
		b := s.badges[name]
		if b.user == nil || !slices.Contains(kinds, b.user.Consumer.Kind) {
			continue
		}
		found, err := b.SignIn(ctx)
		for _, w := range found {
			warnings = append(warnings, fmt.Sprintf("%s: %s: %s", b.block.DefRange, b, w))
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return warnings, errors.Join(errs...)
}

// Description is one custodian and its badges in words, for the banner.
type Description struct {
	Type      string
	Custodian string
	Badges    []string
}

// Describe describes every custodian, in the order of the config.
func (s *Set) Describe() []Description {
	all := make([]Description, 0, len(s.custodians))
	for _, c := range s.custodians {
		d := Description{Type: c.block.Type, Custodian: c.Describe()}
		for _, bb := range c.block.Badges {
			b := s.badges[bb.Name]
			user := "nothing in this config"
			if b.user != nil {
				user = b.user.Consumer.String()
			}
			d.Badges = append(d.Badges, fmt.Sprintf("%s %q (%s, used by: %s)", bb.Type, bb.Name, b.Describe(), user))
		}
		all = append(all, d)
	}
	return all
}

// Forget drops what every badge holds. It is for the server's shutdown, once
// nothing uses a badge any more.
func (s *Set) Forget() {
	// At once: each may wait on its custodian, which may be down.
	var wg sync.WaitGroup
	for _, b := range s.badges {
		wg.Go(b.Forget)
	}
	wg.Wait()
}
