package core

import (
	"fmt"
	"slices"
	"strings"

	"cel.dev/cel-go/cel"
	celast "cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"github.com/stephnangue/warden/logical"
)

// This file finds, when a policy is parsed, what it writes in the role form: a
// path <mount>/role/<role>/gateway/<api>, or a condition comparing request.path
// with one. The role form is deprecated: a write that holds it is refused, and a
// policy stored with it keeps working. <mount>/gateway/<api> is the policy path
// of a gateway request. The URL /v1/<mount>/role/<role>/gateway/<api> is not
// deprecated.
//
// Two readings of a stanza's path, on purpose. readGatewayPattern reads the
// path as the operator wrote it, and says what to write instead.
// classifyRoleSpelling reads the parsed path as the matcher does, and says
// whether it can match a role path at all: a wrong "never" there would skip a
// deny, so it errs the other way. Everything the first finds is "always" for
// the second.

// pathForm is how a policy's text reads as the path of a gateway request.
type pathForm uint8

const (
	// pathFormShort names no role segment: a <mount>/gateway path, one wide
	// enough to cover it, or no gateway path at all.
	pathFormShort pathForm = iota
	// pathFormRole names a role segment.
	pathFormRole
	// pathFormUnclear may stand for a role path, and can't be told.
	pathFormUnclear
	// pathFormReaches is a gateway path in the short form whose "+" can match a
	// role path all the same: +/+/gateway*. Only noteRoleForm gives it.
	pathFormReaches
)

// gatewayPattern is what a path pattern reads as. short is the same pattern
// without its role, for pathFormRole. role is the role it names, "" for any
// role; rolePrefix is set when it names only the start of one.
type gatewayPattern struct {
	form       pathForm
	short      string
	role       string
	rolePrefix bool
}

// readGatewayPattern reads a path pattern, as written, the way the gateway
// routes read a path: by position. It looks no mount up, so a pattern written in
// a parent namespace reads the same.
//
// The pattern is in the role form when a segment is exactly "role", after at
// least one segment and before any segment "gateway", and what follows can still
// read <one segment>/gateway. A "role" after the gateway segment is part of the
// upstream's path.
func readGatewayPattern(pattern string) gatewayPattern {
	p, glob := strings.CutSuffix(strings.TrimPrefix(pattern, "/"), "*")
	segs := strings.Split(p, "/")
	last := len(segs) - 1
	// cut reports whether segment i is one the trailing "*" cuts short.
	cut := func(i int) bool { return glob && i == last }

	for i, s := range segs {
		if s == "gateway" {
			// "+" where "role" would stand: github/+/+/gateway/*.
			if i >= 3 && segs[i-2] == "+" {
				return gatewayPattern{form: pathFormUnclear}
			}
			return gatewayPattern{}
		}
		if s == "role" && i > 0 {
			return readRolePattern(segs, i, glob)
		}
	}
	// A pattern cut short inside the word: github/r*.
	if s := segs[last]; last > 0 && cut(last) && s != "" && strings.HasPrefix("role", s) {
		return gatewayPattern{form: pathFormUnclear}
	}
	return gatewayPattern{}
}

// readRolePattern reads the pattern whose segment r is "role". glob is whether a
// trailing "*" cuts its last segment short.
func readRolePattern(segs []string, r int, glob bool) gatewayPattern {
	last := len(segs) - 1
	mount := strings.Join(segs[:r], "/")
	p := gatewayPattern{form: pathFormRole, short: mount + "/gateway*"}

	// What the pattern gives after "role", without the "*".
	rest := segs[r+1:]
	if len(rest) > 0 && rest[0] != "+" {
		p.role, p.rolePrefix = rest[0], glob && r+1 == last && rest[0] != ""
	}
	switch {
	case len(rest) >= 2 && (rest[1] == "gateway" || rest[1] == "+") && (len(rest) > 2 || !glob || rest[1] == "gateway"):
		// The gateway segment is there: github/role/+/gateway/repos/*.
		p.short = strings.Join(append([]string{mount, "gateway"}, rest[2:]...), "/")
		if glob {
			p.short += "*"
		}
		return p
	case !glob || len(rest) > 2 || (len(rest) == 2 && !strings.HasPrefix("gateway", rest[1])):
		// It ends before the gateway segment, or names another: github/role/x,
		// github/role/x/config.
		return gatewayPattern{}
	}
	// Cut short before the gateway segment: github/role*, github/role/x/*. Under
	// auth/ and sys/ that is no gateway path.
	for _, s := range segs[:r] {
		if s == "auth" || s == "sys" {
			return gatewayPattern{}
		}
	}
	return p
}

// conditionPath is how a condition uses request.path. text is the constant it
// compares it with, and pattern.short that constant without its role, "" when
// it can't be given; both are set for pathFormRole only. floating is set when
// every such constant may stand anywhere in the path (floatingText), so that on
// a stanza that matches no role path it names a part of the upstream's:
// contains('/approle/role/').
type conditionPath struct {
	pattern  gatewayPattern
	text     string
	floating bool
}

// readConditionPath reads how a checked condition uses request.path. It is in
// the role form when a constant request.path is compared with names a role
// segment. It is unclear when the condition may tell a role path from a short
// one in a way that can't be read: request.path goes anywhere but into a
// comparison with constants, or a constant holds part of a role path's front
// without the word.
//
// A constant that holds nothing but a role's name (contains('/intern/')) reads
// as short: it can't be told from a segment of the upstream's path.
func readConditionPath(a *cel.Ast) conditionPath {
	native := a.NativeRep()
	if native == nil || native.Expr() == nil {
		return conditionPath{pattern: gatewayPattern{form: pathFormUnclear}}
	}

	var found conditionPath
	unclear := false
	// Every request.path, and those a comparison with constants accounts for.
	read, accounted := 0, 0
	// request itself, outside request.<field>: request["path"], or the whole map.
	requests, selected := 0, 0
	required := requiredCalls(native.Expr(), nil)

	celast.PreOrderVisit(native.Expr(), celast.NewExprVisitor(func(e celast.Expr) {
		switch e.Kind() {
		case celast.IdentKind:
			if e.AsIdent() == "request" {
				requests++
			}
		case celast.SelectKind:
			if isRequest(e.AsSelect().Operand()) {
				selected++
			}
			if isRequestPath(e) {
				read++
			}
		case celast.CallKind:
			op, texts, ok := requestPathComparison(e.AsCall())
			if !ok {
				return
			}
			accounted++
			for _, text := range texts {
				switch p := readPathText(op, text); p.form {
				case pathFormRole:
					floating := floatingText(op, text)
					if found.pattern.form == pathFormRole && (floating || !found.floating) {
						continue
					}
					// The text without its role, with a test of the role beside
					// it, stands for the comparison only where the condition
					// asks for it to hold.
					if !slices.Contains(required, e.ID()) || e.AsCall().FunctionName() == "_!=_" {
						p.short = ""
					}
					found = conditionPath{pattern: p, text: text, floating: floating}
				case pathFormUnclear:
					unclear = true
				}
			}
		}
	}))
	if found.pattern.form != pathFormRole && (unclear || read != accounted || requests != selected) {
		found.pattern.form = pathFormUnclear
	}
	return found
}

// requiredCalls appends to ids the calls that e joins with && and || only: those
// not under a "!", nor under any other operator that could turn their answer.
func requiredCalls(e celast.Expr, ids []int64) []int64 {
	if e.Kind() != celast.CallKind {
		return ids
	}
	switch e.AsCall().FunctionName() {
	case "_&&_", "_||_":
		for _, arg := range e.AsCall().Args() {
			ids = requiredCalls(arg, ids)
		}
		return ids
	default:
		return append(ids, e.ID())
	}
}

// floatingText reports whether text, which names a role segment and is compared
// with request.path by op, may stand anywhere in it. A regular expression may
// unless "^" ties its start, and "^.*" ties nothing. A text that names the
// gateway too is a role path wherever it stands.
func floatingText(op, text string) bool {
	if strings.Contains(text, "gateway") {
		return false
	}
	switch op {
	case "contains", "endsWith":
		return true
	case "matches":
		return !strings.HasPrefix(text, "^") || strings.HasPrefix(text, "^.*")
	default:
		return false
	}
}

func isRequest(e celast.Expr) bool {
	return e.Kind() == celast.IdentKind && e.AsIdent() == "request"
}

func isRequestPath(e celast.Expr) bool {
	return e.Kind() == celast.SelectKind && e.AsSelect().FieldName() == "path" && isRequest(e.AsSelect().Operand())
}

// requestPathComparison returns the operator and the constants of a call that
// compares request.path with string constants only; ok is false for any other
// call. "!=" reads as "==": the text is what matters, not the answer.
func requestPathComparison(c celast.CallExpr) (op string, texts []string, ok bool) {
	var against []celast.Expr
	switch op = c.FunctionName(); op {
	case "_==_", "_!=_":
		args := c.Args()
		op = "=="
		switch {
		case len(args) == 2 && isRequestPath(args[0]):
			against = args[1:]
		case len(args) == 2 && isRequestPath(args[1]):
			against = args[:1]
		default:
			return "", nil, false
		}
	case "@in":
		args := c.Args()
		op = "=="
		if len(args) != 2 || !isRequestPath(args[0]) || args[1].Kind() != celast.ListKind {
			return "", nil, false
		}
		against = args[1].AsList().Elements()
	case "startsWith", "endsWith", "contains", "matches":
		if !c.IsMemberFunction() || !isRequestPath(c.Target()) {
			return "", nil, false
		}
		against = c.Args()
	default:
		return "", nil, false
	}
	texts = make([]string, 0, len(against))
	for _, e := range against {
		if e.Kind() != celast.LiteralKind {
			return "", nil, false
		}
		s, isString := e.AsLiteral().(types.String)
		if !isString {
			return "", nil, false
		}
		texts = append(texts, string(s))
	}
	return op, texts, true
}

// readPathText reads the constant text request.path is compared with by op, as
// the path pattern it stands for.
func readPathText(op, text string) gatewayPattern {
	switch op {
	case "==":
		return readGatewayPattern(text)
	case "startsWith":
		p := readGatewayPattern(text + "*")
		p.short = strings.TrimSuffix(p.short, "*")
		return p
	case "matches":
		// A regular expression can match a role segment without naming one.
		if regexNamesRole(text) {
			return gatewayPattern{form: pathFormRole}
		}
		return gatewayPattern{form: pathFormUnclear}
	}

	// contains and endsWith: the text starts anywhere, so a mount is put in
	// front of it, whole.
	mount, tail := "m", ""
	if !strings.HasPrefix(text, "/") {
		mount = "m/"
	}
	if op == "contains" {
		tail = "*"
	}
	p := readGatewayPattern(mount + text + tail)
	p.short = strings.TrimPrefix(strings.TrimSuffix(p.short, "*"), mount)
	if p.form == pathFormShort && (startsInsideRole(text) || gatewayAfterSegment(text)) {
		p.form = pathFormUnclear
	}
	return p
}

// startsInsideRole reports whether text can start inside the segment "role":
// "ole/", "e/reader", "ol".
func startsInsideRole(text string) bool {
	first, _, more := strings.Cut(text, "/")
	if more {
		return first != "" && strings.HasSuffix("role", first)
	}
	return first != "" && strings.Contains("role", first)
}

// gatewayAfterSegment reports whether text holds a segment "gateway" after
// another segment, which may be a role's name: "/reader/gateway/", "x/gateway".
// "/gateway/repos/" and "gateway/x" do not.
func gatewayAfterSegment(text string) bool {
	head, _, ok := cutSegment(text, "gateway")
	return ok && strings.Trim(head, "/") != ""
}

// cutSegment cuts text around its first whole segment that is word.
func cutSegment(text, word string) (before, after string, ok bool) {
	for from := 0; ; {
		i := strings.Index(text[from:], word)
		if i < 0 {
			return "", "", false
		}
		at, end := from+i, from+i+len(word)
		if (at == 0 || text[at-1] == '/') && (end == len(text) || text[end] == '/') {
			return text[:at], text[end:], true
		}
		from = end
	}
}

// regexNamesRole reports whether a regular expression names a role segment: it
// holds "role" as a whole word, before a slash or at its end, and no segment
// "gateway", "auth" or "sys" before it. After one of those the word belongs to
// another path: ^vault/gateway/v1/auth/approle/role/.
func regexNamesRole(re string) bool {
	for from := 0; ; {
		i := strings.Index(re[from:], "role")
		if i < 0 {
			return false
		}
		at, end := from+i, from+i+len("role")
		if !continuesName(re, at) && (end == len(re) || regexSlash(re[end:])) {
			return !regexHasSegment(re[:at], "gateway") && !regexHasSegment(re[:at], "auth") && !regexHasSegment(re[:at], "sys")
		}
		from = end
	}
}

// regexHasSegment reports whether re holds word whole, before a slash.
func regexHasSegment(re, word string) bool {
	for from := 0; ; {
		i := strings.Index(re[from:], word)
		if i < 0 {
			return false
		}
		at, end := from+i, from+i+len(word)
		if !continuesName(re, at) && regexSlash(re[end:]) {
			return true
		}
		from = end
	}
}

// regexSlash reports whether re starts with a slash, written plain or escaped.
func regexSlash(re string) bool {
	return strings.HasPrefix(re, "/") || strings.HasPrefix(re, `\/`) || strings.HasPrefix(re, "[/]")
}

// continuesName reports whether the byte before s[at] is one of a name, so that
// what starts at s[at] is not a whole word: "myrole", "app-role".
func continuesName(s string, at int) bool {
	if at == 0 {
		return false
	}
	b := s[at-1]
	return b == '_' || b == '-' || b == '.' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// roleSpelling is whether a stanza can match the role path of a gateway request,
// <mount>/role/<role>/gateway[/<api>].
type roleSpelling uint8

const (
	// roleSpellingUnread is a policy no parser read. It counts as
	// roleSpellingAlways.
	roleSpellingUnread roleSpelling = iota
	// roleSpellingNever can't.
	roleSpellingNever
	// roleSpellingWide can, only through a trailing "*" at or before the role
	// segment, so it matches the same request's <mount>/gateway path too: "*",
	// "github/*", "git*".
	roleSpellingWide
	// roleSpellingAlways can, and may not match the same request's
	// <mount>/gateway path: github/role/+/gateway*, github/+/+/gateway/*,
	// github/r*.
	roleSpellingAlways
)

// classifyRoleSpelling reads a parsed stanza's path, segment by segment as the
// matcher does. Anything it can't read is roleSpellingAlways. nsPath is the path
// of the policy's namespace, which the parsed path starts with: a mount comes
// after it, and "role" after the mount.
//
// It takes the first segment "gateway" of a pattern for the request's own. That
// does not hold on a mount or in a namespace with a segment that starts with
// "gateway", which the router reports for each mount (GatewayPath.GatewayNamed).
func classifyRoleSpelling(pc *PathRules, nsPath string) roleSpelling {
	segs, glob := pc.segments, pc.IsPrefix
	if pc.HasSegmentWildcards {
		if segs == nil {
			return roleSpellingAlways
		}
		glob = strings.HasSuffix(pc.Path, "*")
	} else {
		segs = strings.Split(pc.Path, "/")
	}
	last := len(segs) - 1
	// canBe reports whether the pattern's segment i can be word.
	canBe := func(i int, word string) bool {
		switch {
		case i > last:
			return glob
		case i == last && glob:
			return strings.HasPrefix(word, segs[i])
		default:
			return segs[i] == word || segs[i] == "+"
		}
	}

	spelling := roleSpellingNever
	for i := strings.Count(nsPath, "/") + 1; i <= last+1; i++ {
		// Segments before i are the request's namespace and mount: none is a
		// gateway segment.
		if s := segs[i-1]; s == "gateway" || (i-1 == last && glob && strings.HasPrefix(s, "gateway")) {
			break
		}
		if !canBe(i, "role") || !canBe(i+2, "gateway") {
			continue
		}
		if glob && (i > last || (i == last && segs[i] == "")) {
			spelling = roleSpellingWide
			continue
		}
		return roleSpellingAlways
	}
	return spelling
}

// roleFormFinding is one stanza's path, or its condition, that reads in the role
// form or may. path is the path of stanza as written; condition is set when the
// finding is about its condition, and text is then the constant found.
type roleFormFinding struct {
	stanza    *PathRules
	path      string
	condition bool
	pattern   gatewayPattern
	text      string
}

// noteRoleForm records what one parsed stanza of p says about role paths. path
// is the stanza's path as written and pc the stanza as parsed; deny is whether
// it denies when its condition holds. conds are its conditions, nil ones
// skipped: only a git stanza has more than one. The parsers call it once per
// stanza.
//
// A condition that can't be read matters only on a deny that reaches role
// paths: a grant whose condition doesn't hold refuses. On a stanza that reaches
// none, a constant that may stand anywhere names a part of the upstream's path.
func (p *Policy) noteRoleForm(path string, pc *PathRules, deny bool, conds ...*compiledCondition) {
	spelling := classifyRoleSpelling(pc, p.namespace.Path)
	pattern := readGatewayPattern(path)
	if pattern.form == pathFormShort && spelling == roleSpellingAlways {
		if _, _, gateway := cutSegment(strings.TrimSuffix(path, "*"), "gateway"); gateway {
			pattern.form = pathFormReaches
		}
	}
	if pattern.form != pathFormShort {
		p.roleForm = append(p.roleForm, roleFormFinding{stanza: pc, path: path, pattern: pattern})
	}
	for _, cond := range conds {
		if cond == nil {
			continue
		}
		form, reaches := cond.Path.pattern.form, spelling != roleSpellingNever
		if (form == pathFormRole && (reaches || !cond.Path.floating)) || (form == pathFormUnclear && deny && reaches) {
			p.roleForm = append(p.roleForm, roleFormFinding{stanza: pc, path: path, condition: true, pattern: cond.Path.pattern, text: cond.Path.text})
			if spelling == roleSpellingWide {
				spelling = roleSpellingAlways
			}
		}
	}
	p.roleSpelling = max(p.roleSpelling, spelling)
}

// markShortForm marks p as written for <mount>/gateway paths, before p is
// published. It leaves p unmarked when one of its paths or conditions is in the
// role form (one that only may be does not count), or when no parser read it.
func (p *Policy) markShortForm() {
	p.shortForm = p.roleSpelling != roleSpellingUnread
	for i := range p.roleForm {
		if p.roleForm[i].pattern.form == pathFormRole {
			p.shortForm = false
		}
	}
}

// needsRolePath reports whether a gateway request under p must be judged on its
// role path too. It must when a stanza of p can match one, except when p is
// marked shortForm and only its wide stanzas can: those match the request's
// <mount>/gateway path as well.
func (p *Policy) needsRolePath() bool {
	switch p.roleSpelling {
	case roleSpellingNever:
		return false
	case roleSpellingWide:
		return !p.shortForm
	default:
		return true
	}
}

// onRolePath returns what the stanzas merged into this compiled entry grant on a
// role path: what those of policies not marked shortForm bring, nil when none
// does. A stanza of a marked policy still takes part in choosing which entry
// decides, so nothing broader stands in for it. It allocates only for an entry
// that mixes the two.
func (p *CBPPermissions) onRolePath() *CBPPermissions {
	ownerGrants := !p.owner.shortForm
	grants := 0
	for i := range p.extra {
		if !p.extra[i].policy.shortForm {
			grants++
		}
	}
	switch {
	case ownerGrants && grants == len(p.extra):
		return p
	case !ownerGrants && grants == 0:
		return nil
	}

	e := *p
	if !ownerGrants {
		e.ownerCaps = 0
	}
	e.CapabilitiesBitmap, e.unconditionalCaps = e.ownerCaps, 0
	if e.Condition == nil {
		e.unconditionalCaps = e.ownerCaps
	}
	e.extra = make([]grantRef, 0, grants)
	for _, g := range p.extra {
		if g.policy.shortForm {
			continue
		}
		e.extra = append(e.extra, g)
		e.CapabilitiesBitmap |= g.caps
		if g.cond == nil {
			e.unconditionalCaps |= g.caps
		}
	}
	return &e
}

// rulesOnRolePath is onRolePath for the rule-sets of the MCP entry that decides
// a role path. sets is not written.
func rulesOnRolePath(sets []*CBPMCPRules) []*CBPMCPRules {
	allow := 0
	for _, m := range sets {
		if !m.shortForm {
			allow++
		}
	}
	switch allow {
	case len(sets):
		return sets
	case 0:
		return nil
	}
	out := make([]*CBPMCPRules, 0, allow)
	for _, m := range sets {
		if !m.shortForm {
			out = append(out, m)
		}
	}
	return out
}

// roleFormNotice says what is deprecated and what is not: operators know the
// role form as a URL first.
const roleFormNotice = "the policy path <mount>/role/<role>/gateway/... is deprecated and stops working in v0.25.0; " +
	"write <mount>/gateway/... instead. The URL /v1/<mount>/role/<role>/gateway/... is not deprecated"

// refuseRoleForm is the answer to a write of p when a path or a condition of p
// is in the role form: it names each with what to write instead. One that only
// may be in that form is not refused.
func refuseRoleForm(p *Policy) error {
	var refused []string
	for i := range p.roleForm {
		if f := &p.roleForm[i]; f.pattern.form == pathFormRole {
			refused = append(refused, f.advice())
		}
	}
	if len(refused) == 0 {
		return nil
	}
	return logical.ErrBadRequestf("policy %q was not written: since v0.24.0 a policy can't hold the path <mount>/role/<role>/gateway/...; "+
		"write <mount>/gateway/... instead. The URL /v1/<mount>/role/<role>/gateway/... is not deprecated.\n  %s",
		p.Name, strings.Join(refused, "\n  "))
}

// roleFormWarnings lists what p writes in the role form, or may, each with what
// to write instead, after one line that says what is deprecated. That line is not
// for a git policy, which never applied to a role path.
func roleFormWarnings(p *Policy) []string {
	if len(p.roleForm) == 0 {
		return nil
	}
	if p.Type == PolicyTypeGit {
		return p.roleFormAdvice()
	}
	return append([]string{fmt.Sprintf("policy %q: %s", p.Name, roleFormNotice)}, p.roleFormAdvice()...)
}

// roleFormAdvice is the advice on each finding of p.
func (p *Policy) roleFormAdvice() []string {
	advice := make([]string, len(p.roleForm))
	for i := range p.roleForm {
		advice[i] = p.roleForm[i].advice()
	}
	return advice
}

// advice says what the finding is and what to write instead.
func (f *roleFormFinding) advice() string {
	role := f.pattern.role
	switch {
	case f.condition && f.pattern.form == pathFormUnclear:
		return fmt.Sprintf("path %q: its condition may tell a role from request.path: write it for <mount>/gateway/..., and read the role from agent.role", f.path)
	case f.condition && f.pattern.short == "":
		return fmt.Sprintf("path %q: its condition compares request.path with %q: write it for <mount>/gateway/..., and read the role from agent.role", f.path, f.text)
	case f.condition:
		s := fmt.Sprintf("path %q: its condition compares request.path with %q: compare it with %q", f.path, f.text, f.pattern.short)
		if role != "" {
			s += ", and test the role with " + f.pattern.roleTest()
		}
		return s
	case f.pattern.form != pathFormRole && f.stanza.git != nil:
		return fmt.Sprintf("path %q does not match the role in the URL of a push: a push is judged as <mount>/gateway/..., whatever its URL. "+
			"If the path is meant for role URLs, write <mount>/gateway/... instead", f.path)
	case f.pattern.form == pathFormReaches:
		return reachesRoleForm(f.path)
	case f.pattern.form == pathFormUnclear:
		return fmt.Sprintf("path %q may stand for <mount>/role/<role>/gateway/...: if it does, write <mount>/gateway/... instead", f.path)
	}
	s := fmt.Sprintf("path %q: write path %q", f.path, f.pattern.short)
	switch {
	case role == "":
		return s
	case f.pattern.rolePrefix:
		return s + fmt.Sprintf(" in the policies of the roles named %s*, or with condition = %q", role, f.pattern.roleTest())
	default:
		return s + fmt.Sprintf(" in a policy only role %s carries, or with condition = %q", role, f.pattern.roleTest())
	}
}

// reachesRoleForm is what is said of a path not in the role form that can match
// a role path all the same.
func reachesRoleForm(path string) string {
	return fmt.Sprintf("path %q can also match <mount>/role/<role>/gateway/...: from v0.25.0 it applies to a gateway request only where it matches <mount>/gateway/...", path)
}

// roleTest is the condition that holds for the role p names.
func (p gatewayPattern) roleTest() string {
	if p.rolePrefix {
		return fmt.Sprintf("agent.role.startsWith('%s')", p.role)
	}
	return fmt.Sprintf("agent.role == '%s'", p.role)
}
