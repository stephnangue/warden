package core

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"

	authhelper "github.com/stephnangue/warden/auth/helper"
	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/helper/selector"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logical"
)

// The bootstrap block's own limits. Its groups don't count against a
// namespace's caps on virtual groups and selectors, so the block has its own.
const (
	MaxBootstrapGroups    = 32
	MaxBootstrapSelectors = 512

	// maxRootGrantAhead bounds how long a group granting warden-root may
	// grant it, from the start of the process: root is for emergencies and
	// ends on its own.
	maxRootGrantAhead = 7 * 24 * time.Hour
)

// BootstrapPreflightInput is what PreflightBootstrap checks a bootstrap block
// against.
type BootstrapPreflightInput struct {
	Block *config.BootstrapBlock

	// Methods are the registered auth methods' descriptions, by type.
	Methods map[string]authhelper.Description

	// Listeners are the config's listener blocks, to find whether a client
	// certificate reaches Warden through a TLS handshake.
	Listeners []config.ListenerBlock

	// Audits is the number of audit devices the config declares.
	Audits int

	// SealShamir says the seal the server uses is Shamir, which nothing
	// unseals unattended.
	SealShamir bool

	// ValidateOnly is -validate-config: a reference that doesn't resolve is a
	// warning, since a CI job has neither the Secret nor the variable, and
	// the checks that need its value are skipped.
	ValidateOnly bool

	// Now is the start of the process; the zero time is time.Now.
	Now time.Time

	// Dev is dev mode's block, built in code: its findings name it, since it
	// has no position in a file, and no warning says that no audit device is
	// declared, which dev mode never does.
	Dev bool
}

// devBlockOrigin is what a finding of dev mode's block names it by.
const devBlockOrigin = "dev mode's bootstrap block"

// BootstrapFinding is one finding of PreflightBootstrap: where in the file,
// and what is wrong, naming the block, the field and the rule. It never holds
// the value of a sensitive field, nor a library's own error text.
type BootstrapFinding struct {
	Warning bool
	Range   hcl.Range
	Message string

	// Origin names a block with no position in a file, in place of Range.
	Origin string
}

func (f BootstrapFinding) String() string {
	level := "error"
	if f.Warning {
		level = "warning"
	}
	where := f.Range.String()
	if f.Origin != "" {
		where = f.Origin
	}
	return fmt.Sprintf("%s: %s: %s", where, level, f.Message)
}

// BootstrapPreflight is what PreflightBootstrap found.
type BootstrapPreflight struct {
	// Findings are every finding, in one pass: errors and warnings.
	Findings []BootstrapFinding

	// Checked is the block as preflight checked it, every non-sensitive
	// reference resolved: what every run of the process applies, so a file
	// that changes after the start is not applied unchecked. A sensitive
	// field keeps its reference, which each write resolves again. Nil when a
	// finding is an error.
	Checked *config.BootstrapBlock
}

// Err returns the errors among the findings, one per line, or nil.
func (p *BootstrapPreflight) Err() error {
	var lines []string
	for _, f := range p.Findings {
		if !f.Warning {
			lines = append(lines, f.String())
		}
	}
	if len(lines) == 0 {
		return nil
	}
	return errors.New("the bootstrap block is refused:\n" + strings.Join(lines, "\n"))
}

// PreflightBootstrap checks a bootstrap block at process start, before
// storage is touched or a listener starts, and under -validate-config. It
// reports every finding at once. A block that passes is one the cluster can
// apply, and every grant it declares is one that can be used; what preflight
// can't know (whether an identity provider answers, whether a name is taken
// through the API) the apply reports per object.
func PreflightBootstrap(in BootstrapPreflightInput) *BootstrapPreflight {
	out := &BootstrapPreflight{}
	b := in.Block
	if b == nil {
		return out
	}
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	p := &preflight{in: in, auths: map[string]*preflightAuth{}}
	checked := &config.BootstrapBlock{DefRange: b.DefRange, Attrs: b.Attrs}

	if in.SealShamir {
		p.errorf(b.DefRange, "bootstrap: the seal in use is Shamir, which nothing unseals unattended; declare an auto-unseal seal")
	}
	for _, a := range b.Auths {
		checked.Auths = append(checked.Auths, p.auth(a))
	}
	p.prefixes()
	checked.AutoAuthPath = p.autoAuthPath(b)

	if len(b.Groups) > MaxBootstrapGroups {
		p.errorf(b.DefRange, "bootstrap: %d group blocks; a bootstrap block holds at most %d", len(b.Groups), MaxBootstrapGroups)
	}
	selectors := 0
	names := map[string]bool{}
	for _, g := range b.Groups {
		for _, r := range g.Rules {
			selectors += len(r)
		}
		if names[g.Name] {
			p.errorf(g.DefRange, "bootstrap: group %q: a second group block with this name", g.Name)
			continue
		}
		names[g.Name] = true
		checked.Groups = append(checked.Groups, p.group(g))
	}
	if selectors > MaxBootstrapSelectors {
		p.errorf(b.DefRange, "bootstrap: %d selectors across the groups' rules; a bootstrap block holds at most %d",
			selectors, MaxBootstrapSelectors)
	}
	p.mounts()
	p.blockWarnings(b)

	out.Findings = p.findings
	if out.Err() == nil {
		out.Checked = checked
	}
	return out
}

type preflight struct {
	in       BootstrapPreflightInput
	findings []BootstrapFinding
	auths    map[string]*preflightAuth // by mount path, "auth/<path>/"
	order    []*preflightAuth
	autoAuth *preflightAuth
	// autoAuthUnknown says auto_auth_path is a reference that didn't resolve
	// under -validate-config: which mount it names is unknown.
	autoAuthUnknown bool
	admin           bool // a group grants warden-admin
}

// preflightAuth is one auth block as preflight checks it.
type preflightAuth struct {
	block *config.BootstrapAuth
	path  string // "auth/<path>/"
	known bool   // its type is a registered auth method
	desc  authhelper.Description

	// data is the config as the method reads it, sensitive values resolved,
	// for the checks only; unresolved lists the fields whose reference
	// didn't resolve under -validate-config.
	data       *framework.FieldData
	unresolved []string

	facts   []string            // the facts it publishes, built in and mapped
	alias   string              // the fact its aliases are taken from
	anchors []*x509.Certificate // a cert mount's trust anchors

	trusted   bool // a group's rule trusts it
	rootGrant bool // a group grants warden-root through it
}

// workload reports whether pa admits workloads by a raw credential: the
// mounts the pinning rules apply to.
func (pa *preflightAuth) workload() bool {
	return pa.known && pa.desc.TakesRawCredential && !pa.desc.PeopleOnly
}

// resolved reports whether every one of fields resolved, so a check that
// reads them may run.
func (pa *preflightAuth) resolved(fields ...string) bool {
	for _, f := range fields {
		if slices.Contains(pa.unresolved, f) {
			return false
		}
	}
	return true
}

func (p *preflight) errorf(rng hcl.Range, format string, args ...any) {
	p.findings = append(p.findings, BootstrapFinding{Range: rng, Message: fmt.Sprintf(format, args...), Origin: p.origin()})
}

func (p *preflight) warnf(rng hcl.Range, format string, args ...any) {
	p.findings = append(p.findings, BootstrapFinding{Warning: true, Range: rng, Message: fmt.Sprintf(format, args...), Origin: p.origin()})
}

// origin is what the findings name the block by when it has no position in a
// file: dev mode's.
func (p *preflight) origin() string {
	if p.in.Dev {
		return devBlockOrigin
	}
	return ""
}

// attrRange is where attribute name is written, or def when it isn't.
func attrRange(attrs hcl.Attributes, name string, def hcl.Range) hcl.Range {
	if a, ok := attrs[name]; ok {
		return a.Expr.Range()
	}
	return def
}

// value resolves value, a string of the block named by field, when it is a
// reference. A sensitive value must be one: a secret is never written in the
// file. ok is false when the value is unknown: its reference didn't resolve,
// or it is refused. The finding never holds the value.
func (p *preflight) value(rng hcl.Range, field, value string, sensitive bool) (resolved string, ok bool) {
	switch {
	case config.IsBareReference(value):
		p.errorf(rng, "%s: a reference names nothing after its prefix", field)
		return "", false
	case sensitive && !config.IsReference(value):
		p.errorf(rng, "%s: a secret is given by reference only (file:// or env://); it is never written in the file", field)
		return "", false
	}
	resolved, _, err := config.ResolveValue(field, value)
	if err == nil {
		return resolved, true
	}
	if p.in.ValidateOnly && !config.ReferenceWrongEverywhere(err) {
		p.warnf(rng, "%s; the checks that need it are skipped", err)
	} else {
		p.errorf(rng, "%s", err)
	}
	return "", false
}

// tree resolves every string of v, at any depth. kept is what the run
// applies: a non-sensitive reference resolved, a sensitive one as written.
// check is what the checks read: every reference resolved.
func (p *preflight) tree(rng hcl.Range, field string, v any, sensitive bool) (kept, check any, ok bool) {
	switch t := v.(type) {
	case string:
		r, ok := p.value(rng, field, t, sensitive)
		if !ok {
			return t, nil, false
		}
		if sensitive {
			return t, r, true
		}
		return r, r, true
	case []any:
		if sensitive {
			p.errorf(rng, "%s: a secret is given by reference only (file:// or env://); it is never written in the file", field)
			return t, nil, false
		}
		kl, cl, all := make([]any, len(t)), make([]any, len(t)), true
		for i, e := range t {
			k, c, ok := p.tree(rng, fmt.Sprintf("%s[%d]", field, i), e, false)
			kl[i], cl[i], all = k, c, all && ok
		}
		return kl, cl, all
	case map[string]any:
		if sensitive {
			p.errorf(rng, "%s: a secret is given by reference only (file:// or env://); it is never written in the file", field)
			return t, nil, false
		}
		km, cm, all := make(map[string]any, len(t)), make(map[string]any, len(t)), true
		for _, key := range slices.Sorted(maps.Keys(t)) {
			k, c, ok := p.tree(rng, field+"."+key, t[key], false)
			km[key], cm[key], all = k, c, all && ok
		}
		return km, cm, all
	}
	if sensitive {
		p.errorf(rng, "%s: a secret is given by reference only (file:// or env://); it is never written in the file", field)
		return v, nil, false
	}
	return v, v, true
}

// strictMountPath reports whether each segment of path holds letters, digits,
// "_", "-" and "." only, and is not "." or "..". The API takes more; a "*" or
// "?" in a declared path would turn a group's mount selector into a glob, and
// a dot segment names a mount no URL reaches.
func strictMountPath(path string) bool {
	if path == "" {
		return false
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, r := range seg {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
				return false
			}
		}
	}
	return true
}

func (p *preflight) auth(a *config.BootstrapAuth) *config.BootstrapAuth {
	where := fmt.Sprintf("bootstrap: auth %q", a.Path)
	out := &config.BootstrapAuth{Type: a.Type, Path: a.Path, Config: a.Config, DefRange: a.DefRange, Attrs: a.Attrs}
	pa := &preflightAuth{block: a, path: "auth/" + a.Path + "/"}
	if _, dup := p.auths[pa.path]; dup {
		p.errorf(a.DefRange, "%s: a second auth block at this path", where)
		return out
	}
	p.auths[pa.path] = pa
	p.order = append(p.order, pa)

	if !strictMountPath(a.Path) {
		p.errorf(a.DefRange, "%s: each segment of a path holds letters, digits, \"_\", \"-\" and \".\" only", where)
	} else if err := ValidateMountPath(a.Path); err != nil {
		p.errorf(a.DefRange, "%s: %v", where, err)
	} else if err := refuseTuneSegmentAuthPath(a.Path); err != nil {
		p.errorf(a.DefRange, "%s: %v", where, err)
	}
	desc, ok := p.in.Methods[a.Type]
	if !ok {
		p.errorf(a.DefRange, "%s: %q is not a registered auth method", where, a.Type)
		return out
	}
	pa.known, pa.desc = true, desc
	if !desc.ConfigDecidesAdmission {
		p.errorf(a.DefRange, "%s: a %s mount admits through paths the block can't declare, so it would admit nobody", where, a.Type)
	}

	rng := attrRange(a.Attrs, "config", a.DefRange)
	kept := make(map[string]any, len(a.Config))
	check := make(map[string]any, len(a.Config))
	for _, k := range slices.Sorted(maps.Keys(a.Config)) {
		kv, cv, ok := p.tree(rng, where+": config."+k, a.Config[k], slices.Contains(desc.SensitiveFields, k))
		kept[k] = kv
		if ok {
			check[k] = cv
		} else {
			pa.unresolved = append(pa.unresolved, k)
		}
	}
	out.Config = kept

	// Each field as the method's own config path reads it, the way it reads
	// a JSON body: a reference to "true" is a bool, to "a,b" a list.
	pa.data = &framework.FieldData{Raw: check, Schema: desc.ConfigFields}
	for _, k := range slices.Sorted(maps.Keys(a.Config)) {
		schema, known := desc.ConfigFields[k]
		switch {
		case !known:
			p.errorf(rng, "%s: config.%s: the %s method has no such field", where, k, a.Type)
			delete(check, k)
		case check[k] == nil:
		default:
			if _, _, err := pa.data.GetOkErr(k); err != nil {
				p.errorf(rng, "%s: config.%s: the value doesn't convert to a %s", where, k, schema.Type)
				delete(check, k)
			}
		}
	}

	if kind, _ := check["entity_kind"].(string); kind == string(logical.EntityKindHuman) && !desc.PeopleOnly {
		p.errorf(rng, "%s: config.entity_kind: \"human\" on a %s mount removes its controls, and implicit auth never admits through it",
			where, a.Type)
	}
	if one := desc.ExactlyOneOf; len(one) > 0 && pa.resolved(one...) {
		n := 0
		for _, f := range one {
			if pa.set(f) {
				n++
			}
		}
		if n != 1 {
			p.errorf(rng, "%s: config: set exactly one of %s, its key source (%d set)", where, strings.Join(one, ", "), n)
		}
	}
	pa.facts = slices.Clone(desc.BuiltinFacts)
	if facts, ok := check["facts"].(map[string]any); ok {
		for _, name := range facts {
			if s, ok := name.(string); ok {
				pa.facts = append(pa.facts, s)
			}
		}
	}
	pa.alias = desc.AliasPolicy.Default
	if s, ok := check["alias_name_source"].(string); ok && s != "" {
		pa.alias = s
	}
	if pemText, ok := check["trusted_ca_pem"].(string); ok {
		pa.anchors = parseAnchors(pemText)
	}
	return out
}

// prefixes refuses a declared path that is a prefix of another.
func (p *preflight) prefixes() {
	for _, a := range p.order {
		for _, b := range p.order {
			if a != b && strings.HasPrefix(b.path, a.path) {
				p.errorf(b.block.DefRange, "bootstrap: auth %q: its path is under the declared path %q", b.block.Path, a.block.Path)
			}
		}
	}
}

// parseAnchors returns the certificates of a PEM bundle.
func parseAnchors(pemText string) []*x509.Certificate {
	var out []*x509.Certificate
	rest := []byte(pemText)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

func (p *preflight) autoAuthPath(b *config.BootstrapBlock) string {
	if b.AutoAuthPath == "" {
		return ""
	}
	rng := attrRange(b.Attrs, "auto_auth_path", b.DefRange)
	v, ok := p.value(rng, "bootstrap: auto_auth_path", b.AutoAuthPath, false)
	if !ok {
		p.autoAuthUnknown = true
		return b.AutoAuthPath
	}
	pa := p.auths[v]
	switch {
	case pa == nil:
		p.errorf(rng, "bootstrap: auto_auth_path: %q is not exactly auth/<path>/ of an auth block of this bootstrap", v)
	case pa.known && !pa.desc.TakesRawCredential:
		p.errorf(rng, "bootstrap: auto_auth_path: the %s mount %q takes no raw credential", pa.block.Type, v)
	default:
		p.autoAuth = pa
	}
	return v
}

// str resolves one string attribute of a group.
func (p *preflight) str(g *config.BootstrapGroup, where, name, v string) (string, bool) {
	if v == "" {
		return "", true
	}
	return p.value(attrRange(g.Attrs, name, g.DefRange), where+": "+name, v, false)
}

func (p *preflight) group(g *config.BootstrapGroup) *config.BootstrapGroup {
	where := fmt.Sprintf("bootstrap: group %q", g.Name)
	out := &config.BootstrapGroup{Name: g.Name, DefRange: g.DefRange, Attrs: g.Attrs}
	if !validSysName(g.Name) {
		p.errorf(g.DefRange, "%s: invalid group name: %s", where, sysNameRule)
	}

	// Every string resolved, then checked as the API checks a group.
	out.Description, _ = p.str(g, where, "description", g.Description)
	validUntil, untilOK := p.str(g, where, "valid_until", g.ValidUntil)
	out.ValidUntil = validUntil
	// A value whose reference didn't resolve is left as written; the checks
	// that need it are skipped (rolesKnown, rulesKnown), the finding already
	// made.
	rolesRange := attrRange(g.Attrs, "roles", g.DefRange)
	rolesKnown := true
	for i, r := range g.Roles {
		v, ok := p.value(rolesRange, fmt.Sprintf("%s: roles[%d]", where, i), r, false)
		if !ok {
			v, rolesKnown = r, false
		}
		out.Roles = append(out.Roles, v)
	}
	if g.Metadata != nil {
		out.Metadata = make(map[string]string, len(g.Metadata))
		mdRange := attrRange(g.Attrs, "metadata", g.DefRange)
		for _, k := range slices.Sorted(maps.Keys(g.Metadata)) {
			v, ok := p.value(mdRange, where+": metadata."+k, g.Metadata[k], false)
			if !ok {
				v = g.Metadata[k]
			}
			out.Metadata[k] = v
		}
	}
	rulesRange := attrRange(g.Attrs, "rules", g.DefRange)
	rulesKnown := true
	// unknown[i] holds the keys of rule i with a value that didn't resolve:
	// the checks that read them wait for the start that resolves them, the
	// others run now.
	unknown := make([]map[string]bool, len(g.Rules))
	for i, rule := range g.Rules {
		r := make(map[string][]string, len(rule))
		for _, k := range slices.Sorted(maps.Keys(rule)) {
			for j, v := range rule[k] {
				rv, ok := p.value(rulesRange, fmt.Sprintf("%s: rules[%d].%s[%d]", where, i, k, j), v, false)
				if !ok {
					rv, rulesKnown = v, false
					if unknown[i] == nil {
						unknown[i] = map[string]bool{}
					}
					unknown[i][k] = true
				}
				r[k] = append(r[k], rv)
			}
		}
		out.Rules = append(out.Rules, r)
	}

	if len(out.Description) > logical.MaxGroupDescriptionBytes {
		p.errorf(attrRange(g.Attrs, "description", g.DefRange), "%s: description exceeds %d bytes", where, logical.MaxGroupDescriptionBytes)
	}
	if err := validateObjectMetadata(out.Metadata); err != nil {
		p.errorf(attrRange(g.Attrs, "metadata", g.DefRange), "%s: metadata: %v", where, err)
	}
	var roles []string
	if rolesKnown {
		var err error
		roles, err = normalizeGroupRoles(out.Roles)
		switch {
		case err != nil:
			p.errorf(rolesRange, "%s: %v", where, err)
		case len(roles) == 0:
			p.errorf(rolesRange, "%s: roles: a group grants at least one role", where)
		}
	}
	for _, r := range roles {
		if !isBuiltinRoleName(r) {
			p.errorf(rolesRange, "%s: roles: %q is not a built-in role; a bootstrap group grants built-in roles only", where, r)
		}
		if r == "warden-admin" {
			p.admin = true
		}
	}
	root := slices.Contains(roles, builtinRootRole)
	p.validUntil(g, where, validUntil, untilOK, root)

	switch {
	case len(out.Rules) == 0:
		p.errorf(rulesRange, "%s: rules: a group needs at least one rule", where)
	case len(out.Rules) > logical.MaxGroupRules:
		p.errorf(rulesRange, "%s: rules: a group has at most %d rules, got %d", where, logical.MaxGroupRules, len(out.Rules))
	}
	structural := false
	for i, rule := range out.Rules {
		if len(rule[selector.NameMount]) == 0 {
			p.errorf(rulesRange, "%s: rules[%d]: a rule names the mounts it trusts in \"mount\"", where, i)
			structural = true
		}
	}
	if !structural && len(out.Rules) > 0 {
		// The API's own checks of the selectors (names, values, globs), once
		// every value is known, then the block's, which run even when a value
		// is refused or unknown: every finding in one pass.
		lg := &logical.Group{Name: g.Name, Type: logical.GroupTypeVirtual, Roles: roles}
		for _, r := range out.Rules {
			lg.Rules = append(lg.Rules, r)
		}
		var err error
		if rulesKnown {
			if _, err = compileGroup(lg); err != nil {
				p.errorf(rulesRange, "%s: rules: %v", where, err)
			}
		}
		for i, rule := range out.Rules {
			p.rule(rulesRange, fmt.Sprintf("%s: rules[%d]", where, i), rule, roles, unknown[i])
		}
		if rulesKnown && err == nil {
			p.groupWarnings(rulesRange, where, lg)
		}
	}
	return out
}

// validUntil checks a group's valid_until: RFC 3339, and for a group granting
// warden-root, required and at most maxRootGrantAhead after the start. One
// already past is a warning: the group grants nothing.
func (p *preflight) validUntil(g *config.BootstrapGroup, where, v string, ok, root bool) {
	rng := attrRange(g.Attrs, "valid_until", g.DefRange)
	if v == "" {
		if root && ok {
			p.errorf(g.DefRange, "%s: valid_until: a group granting %s ends on its own; set valid_until, at most 7 days ahead", where, builtinRootRole)
		}
		return
	}
	t, err := time.Parse(time.RFC3339, v)
	switch {
	case err != nil:
		p.errorf(rng, "%s: valid_until: not an RFC 3339 instant", where)
	case root && t.After(p.in.Now.Add(maxRootGrantAhead)):
		p.errorf(rng, "%s: valid_until: %s is more than 7 days after this node's time, %s; a group granting %s ends within 7 days",
			where, t.UTC().Format(time.RFC3339), p.in.Now.UTC().Format(time.RFC3339), builtinRootRole)
	case t.Before(p.in.Now):
		p.warnf(rng, "%s: valid_until is in the past; the group grants nothing", where)
	}
}

// rule checks one rule of a group granting roles: the mounts it trusts, its
// selectors, and the key proof its roles need. unknown holds the keys whose
// values didn't resolve: a check that reads one of them is left to the start
// that resolves it.
func (p *preflight) rule(rng hcl.Range, where string, rule map[string][]string, roles []string, unknown map[string]bool) {
	// A rule must narrow its mounts' callers. mount and kind don't; iss and
	// aud are the same for every caller of one mount (an oidc mount's issuer
	// and client, a jwt mount's bound ones); a selector one of whose values is
	// made of wildcards alone matches anyone. An empty value, as an unset
	// {{ env }} renders, is refused by the selectors' own check (compileGroup).
	narrows := false
	for k, values := range rule {
		if k == selector.NameMount || k == selector.NameKind || k == "iss" || k == "aud" {
			continue
		}
		if unknown[k] || (len(values) > 0 && !slices.ContainsFunc(values, matchesAnyone)) {
			narrows = true
		}
	}
	if !narrows {
		p.errorf(rng, "%s: the rule grants its roles to everyone the mount admits: it selects on nothing but mount, kind, iss "+
			"and aud, or only with a value made of wildcards; select who, with sub or another fact", where)
	}

	var trusted []*preflightAuth
	mounts := rule[selector.NameMount]
	if unknown[selector.NameMount] {
		mounts = nil
	}
	for _, m := range mounts {
		pa := p.auths[m]
		if pa == nil {
			p.errorf(rng, "%s.mount: %q is not exactly auth/<path>/ of an auth block of this bootstrap", where, m)
			continue
		}
		pa.trusted = true
		trusted = append(trusted, pa)
		if pa.known && !pa.desc.PeopleOnly && pa != p.autoAuth && !p.autoAuthUnknown {
			p.errorf(rng, "%s.mount: %s takes a raw credential, which reaches control paths only through auto_auth_path, "+
				"and auto_auth_path doesn't name it", where, m)
		}
	}

	for _, k := range slices.Sorted(maps.Keys(rule)) {
		if k == selector.NameMount || k == selector.NameKind {
			continue
		}
		published, decided := false, true
		for _, pa := range trusted {
			decided = decided && pa.known && pa.resolved("facts")
			published = published || slices.Contains(pa.facts, k)
		}
		if decided && len(trusted) > 0 && !published {
			p.errorf(rng, "%s.%s: no mount the rule trusts publishes the fact %q", where, k, k)
		}
	}

	for _, pa := range trusted {
		if !pa.workload() {
			continue
		}
		// A workload mount: the rule names identities, as a static group
		// does, so it selects the mount's alias fact exactly.
		if values := rule[pa.alias]; !unknown[pa.alias] && pa.resolved("alias_name_source") && (len(values) == 0 || slices.ContainsFunc(values, hasGlob)) {
			p.errorf(rng, "%s: a rule through the %s mount %s selects its alias fact %q with exact values",
				where, pa.block.Type, pa.path, pa.alias)
		}
		for _, k := range slices.Sorted(maps.Keys(rule)) {
			if !unknown[k] && slices.ContainsFunc(rule[k], hasGlob) {
				p.errorf(rng, "%s.%s: a glob in a rule through a workload mount names a class, not a workload", where, k)
			}
		}
		if len(pa.anchors) > 1 && len(rule["ca"]) == 0 {
			p.errorf(rng, "%s: the cert mount %s holds %d anchors; a rule through it pins ca", where, pa.path, len(pa.anchors))
		}
		if pa.anchors != nil && !unknown["ca"] {
			for _, v := range rule["ca"] {
				if !slices.ContainsFunc(pa.anchors, func(c *x509.Certificate) bool { return authhelper.CertFingerprint(c) == v }) {
					p.errorf(rng, "%s.ca: %q is the SHA-256 of no anchor in %s's trusted_ca_pem", where, v, pa.path)
				}
			}
		}
	}

	for _, r := range roles {
		v := builtinRoleValue(r)
		operator := v != nil && (v.TicketKeyProof || v.KeyProofOnly)
		for _, pa := range trusted {
			switch {
			case !pa.known:
			case pa.desc.PeopleOnly && operator && !p.dpop(pa):
				p.errorf(rng, "%s: %q is granted through the oidc mount %s with dpop_enabled = false; its tickets prove no key, "+
					"so the role could never be used", where, r, pa.path)
			case r == builtinRootRole && !pa.desc.ProvesKey:
				p.errorf(rng, "%s: %s is granted through the %s mount %s, whose credential is a bearer token and never proves a key",
					where, r, pa.block.Type, pa.path)
			case r == builtinRootRole && pa == p.autoAuth && pa.workload():
				pa.rootGrant = true
			}
		}
	}
}

// dpop reports whether an oidc mount binds its tickets to a key: on unless
// dpop_enabled is false.
func (p *preflight) dpop(pa *preflightAuth) bool {
	if _, set := pa.data.Raw["dpop_enabled"]; !set || !pa.resolved("dpop_enabled") {
		return true
	}
	v, _, err := pa.data.GetOkErr("dpop_enabled")
	on, ok := v.(bool)
	return err != nil || !ok || on
}

func hasGlob(v string) bool { return strings.ContainsAny(v, "*?") }

// matchesAnyone reports whether a selector value is made of wildcards alone:
// "*", "**", "?*".
func matchesAnyone(v string) bool { return v != "" && strings.Trim(v, "*?") == "" }

// groupWarnings are the warnings a group write through the API gives for a
// built-in granted through a mount admitting agents, in the same words.
func (p *preflight) groupWarnings(rng hcl.Range, where string, g *logical.Group) {
	var mounts []authMountFacts
	for _, pa := range p.order {
		if !pa.known {
			continue
		}
		kind := string(logical.EntityKindAgent)
		if pa.desc.PeopleOnly {
			kind = string(logical.EntityKindHuman)
		}
		mounts = append(mounts, authMountFacts{path: pa.path, kind: kind})
	}
	for _, r := range g.Roles {
		// A name that is no built-in is already an error.
		if !isBuiltinRoleName(r) {
			continue
		}
		for _, w := range builtinRoleGroupWarnings(namespace.RootNamespace, g, r, mounts) {
			p.warnf(rng, "%s: %s", where, w)
		}
	}
}

// set reports whether field holds a value in pa's config: present, and not
// zero or empty.
func (pa *preflightAuth) set(field string) bool {
	v, ok, err := pa.data.GetOkErr(field)
	if err != nil || !ok {
		return false
	}
	switch t := v.(type) {
	case string:
		return t != ""
	case int:
		return t != 0
	case []string:
		return len(t) > 0
	}
	return v != nil
}

// mounts checks what each trusted workload mount must hold for a group to
// trust it: an alias source that names one workload, its pin fields, a
// token_ttl no longer than its max_age, and with a cn alias one anchor. It
// then checks how a certificate reaches the auto_auth_path cert mount.
func (p *preflight) mounts() {
	for _, pa := range p.order {
		if !pa.trusted || !pa.known {
			continue
		}
		where := fmt.Sprintf("bootstrap: auth %q", pa.block.Path)
		rng := attrRange(pa.block.Attrs, "config", pa.block.DefRange)
		p.keyChannel(pa, where, rng)
		if !pa.workload() {
			continue
		}
		if pa.resolved("alias_name_source") && !slices.Contains(pa.desc.SingleWorkloadAliases, pa.alias) {
			p.errorf(rng, "%s: config.alias_name_source: %q can name more than one workload; a group trusts a mount whose alias is one of %q",
				where, pa.alias, pa.desc.SingleWorkloadAliases)
		}
		for _, f := range pa.desc.PinFields {
			if pa.resolved(f) && !pa.set(f) {
				p.errorf(rng, "%s: config.%s: a group trusts this mount, so it sets %s", where, f, f)
			}
		}
		if slices.Contains(pa.desc.PinFields, "max_age") && pa.set("max_age") && pa.set("token_ttl") {
			if pa.data.Get("token_ttl").(int) > pa.data.Get("max_age").(int) {
				p.errorf(rng, "%s: config.token_ttl: longer than max_age; a cached admission would outlive the credential's window", where)
			}
		}
		if len(pa.anchors) > 1 && pa.alias == "cn" {
			p.errorf(rng, "%s: config.alias_name_source: \"cn\" on a mount with %d anchors, any of which can issue one cn",
				where, len(pa.anchors))
		}
	}
	if pa := p.autoAuth; pa != nil && pa.block.Type == "cert" && pa.resolved("trusted_ca_pem") {
		p.handshake(pa)
	}
}

// keyChannel refuses a trusted mount whose key channel isn't authenticated:
// a URL it fetches keys or verdicts from that is plain http to a host other
// than loopback, or the servers' certificate checks turned off. The pins
// (issuer, audience, age, alias) assume what that server answers is its own.
func (p *preflight) keyChannel(pa *preflightAuth, where string, rng hcl.Range) {
	ch := pa.desc.KeyChannel
	urls := map[string]string{}
	for _, f := range ch.URLFields {
		if !pa.resolved(f) || !pa.set(f) {
			continue
		}
		if s, ok := pa.data.Get(f).(string); ok {
			urls[f] = s
		}
	}
	skip := false
	if f := ch.SkipVerifyField; f != "" && pa.resolved(f) {
		if v, ok, err := pa.data.GetOkErr(f); err == nil && ok {
			skip, _ = v.(bool)
		}
	}
	for _, gap := range authhelper.ChannelPinningGaps(urls, ch.SkipVerifyField, skip) {
		p.errorf(rng, "%s: a group trusts this mount, and %s: whoever answers in that server's place is admitted as anyone", where, gap)
	}
}

// handshake checks that a certificate admitted through the auto_auth_path
// cert mount reaches Warden in a TLS handshake, the only way it proves its
// key. warden-root needs that proof: without it, a group granting it is an
// error. The other operator roles don't: it is a warning, which says whether
// the certificate reaches Warden in a trusted proxy's header instead, or in
// no way at all.
func (p *preflight) handshake(pa *preflightAuth) {
	where := fmt.Sprintf("bootstrap: auth %q", pa.block.Path)
	listenerCAs, spiffe, handshake, unreadable := listenerCAs(p.in.Listeners)
	var missing []string
	if !spiffe {
		for _, a := range pa.anchors {
			if !slices.ContainsFunc(listenerCAs, func(der []byte) bool { return bytes.Equal(der, a.Raw) }) {
				missing = append(missing, authhelper.CertFingerprint(a))
			}
		}
	}
	// -validate-config runs where the listener's files may not be, a CI job:
	// an anchor missing from files it couldn't read is checked at start.
	if p.in.ValidateOnly && len(missing) > 0 && len(unreadable) > 0 {
		p.warnf(pa.block.DefRange, "%s: the listener's tls_client_ca_file %s can't be read here; whether it holds the mount's "+
			"anchors is checked at start", where, unreadable[0])
		missing = nil
	}
	switch {
	case pa.rootGrant && !handshake:
		p.errorf(pa.block.DefRange, "%s: %s is granted through it, and no listener hands over a certificate in the TLS handshake: "+
			"none has TLS on with tls_client_ca_file, nor tls_spiffe", where, builtinRootRole)
	case pa.rootGrant && len(missing) > 0:
		p.errorf(pa.block.DefRange, "%s: %s is granted through it, and the anchor %s is in no listener's tls_client_ca_file: "+
			"such a certificate fails in the handshake", where, builtinRootRole, missing[0])
	case !pa.rootGrant && (!handshake || len(missing) > 0) && proxyCertHeader(p.in.Listeners):
		p.warnf(pa.block.DefRange, "%s: the certificate proves no key: no listener takes it in a TLS handshake, or its anchor "+
			"is in no listener's tls_client_ca_file, so it reaches Warden only in a trusted proxy's "+
			"trusted_proxy_client_cert_header; it holds the operator roles without key proof", where)
	case !pa.rootGrant && (!handshake || len(missing) > 0):
		p.warnf(pa.block.DefRange, "%s: the certificate reaches Warden in no way: no listener takes it in a TLS handshake, "+
			"or its anchor is in no listener's tls_client_ca_file, and no listener with trusted_proxies names a "+
			"trusted_proxy_client_cert_header; no one holding it is admitted through this mount", where)
	}
}

// proxyCertHeader reports whether some listener takes a certificate a trusted
// proxy forwards: it has trusted_proxies and a trusted_proxy_client_cert_header
// other than "none".
func proxyCertHeader(listeners []config.ListenerBlock) bool {
	return slices.ContainsFunc(listeners, func(l config.ListenerBlock) bool {
		certs, err := listener.NewCertHeaders(l.TrustedProxyClientCertHeader, l.TrustedProxyClientCertFormat)
		return err == nil && certs.Reads() && len(l.TrustedProxies) > 0
	})
}

// listenerCAs returns the certificates of every listener's
// tls_client_ca_file, compared by content so two names for one file are one;
// whether a listener has tls_spiffe, which hands over a certificate without
// verifying it against a file; whether any listener hands over a certificate
// in the handshake at all; and the files that couldn't be read.
func listenerCAs(listeners []config.ListenerBlock) (ders [][]byte, spiffe, handshake bool, unreadable []string) {
	for _, l := range listeners {
		if l.TLSDisable {
			continue
		}
		if l.TLSSPIFFE {
			spiffe, handshake = true, true
		}
		if l.TLSClientCAFile == "" {
			continue
		}
		handshake = true
		b, err := os.ReadFile(l.TLSClientCAFile)
		if err != nil {
			unreadable = append(unreadable, l.TLSClientCAFile)
			continue
		}
		for _, c := range parseAnchors(string(b)) {
			ders = append(ders, c.Raw)
		}
	}
	return ders, spiffe, handshake, unreadable
}

// requiresClientCert reports whether a listener refuses a connection without
// a client certificate: by default when it has a tls_client_ca_file.
func requiresClientCert(l config.ListenerBlock) bool {
	if l.TLSDisable {
		return false
	}
	if l.TLSRequireClientCert != nil {
		return *l.TLSRequireClientCert
	}
	return l.TLSClientCAFile != ""
}

func (p *preflight) blockWarnings(b *config.BootstrapBlock) {
	oidc := false
	for _, pa := range p.order {
		if !pa.known || !pa.desc.PeopleOnly {
			continue
		}
		oidc = true
		if len(p.in.Listeners) > 0 && !slices.ContainsFunc(p.in.Listeners, func(l config.ListenerBlock) bool { return !requiresClientCert(l) }) {
			p.warnf(pa.block.DefRange, "bootstrap: auth %q: every listener requires a client certificate, so people can't connect to sign in",
				pa.block.Path)
		}
	}
	if !oidc {
		p.warnf(b.DefRange, "bootstrap: no oidc mount is declared: no person can sign in, and break-glass will be a certificate")
	}
	if !p.admin {
		p.warnf(b.DefRange, "bootstrap: no group grants warden-admin: only the config can administer the cluster")
	}
	if p.in.Audits == 0 && !p.in.Dev {
		p.warnf(b.DefRange, "bootstrap: no audit device is declared, so the bootstrap's writes would go unaudited")
	}
	for _, pa := range p.order {
		if !pa.trusted {
			p.warnf(pa.block.DefRange, "bootstrap: auth %q: no group trusts it", pa.block.Path)
		}
	}
}
