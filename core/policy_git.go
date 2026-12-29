package core

import (
	"errors"
	"math"
	"strings"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"

	"github.com/stephnangue/warden/logical"
)

// The rule types of a git decision, beside the logical.GitPushParseKind* ones of
// a push that could not be read. They are audited, so they don't change.
const (
	gitRuleTypeAllowedRef           = "allowed_ref"
	gitRuleTypeDeniedRef            = "denied_ref"
	gitRuleTypeRefNotAllowed        = "ref_not_allowed"
	gitRuleTypeDeniedPushOption     = "denied_push_option"
	gitRuleTypePushOptionNotAllowed = "push_option_not_allowed"
	// gitRuleTypePushOptionUnknown refuses an option whose host would not
	// recognise it. No rule can allow one: it may be a spelling, not known here,
	// of an option that a rule denies.
	gitRuleTypePushOptionUnknown = "push_option_unknown"
	gitRuleTypeCondition         = "condition"
	gitRuleTypeConditionError    = "condition_error"
	// gitRuleTypeNoUpdate allows a push that moves nothing, which git sends
	// before a large one.
	gitRuleTypeNoUpdate = "no_update"
	// gitRuleTypeNoGitPolicy refuses a push to a path that no git policy covers,
	// the one with no update included. It names no policy and no rule: there is
	// none. A policy that covers the path and does not allow the push is
	// gitRuleTypeRefNotAllowed, even when all it does is deny.
	gitRuleTypeNoGitPolicy = "no_git_policy"
)

// ErrGitPolicyDenied is a push that git policies refused, or that could not be
// read. It unwraps to sdklogical.ErrPermissionDenied and reads the same, so
// whatever handles a permission denial handles it.
type ErrGitPolicyDenied struct {
	Decision *logical.GitDecision
}

func (e *ErrGitPolicyDenied) Error() string { return sdklogical.ErrPermissionDenied.Error() }

func (e *ErrGitPolicyDenied) Unwrap() error { return sdklogical.ErrPermissionDenied }

// GitDenyDescription is what the client is told of a refused push: the ref and
// the action, or the option, that was refused, and nothing of the policy.
func (e *ErrGitPolicyDenied) GitDenyDescription() string {
	d := e.Decision
	switch d.RuleType {
	case gitRuleTypeDeniedRef, gitRuleTypeRefNotAllowed, gitRuleTypeCondition, gitRuleTypeConditionError:
		return describeRefDenial(d.RuleType, d.Ref, d.Action)
	case gitRuleTypeDeniedPushOption, gitRuleTypePushOptionNotAllowed, gitRuleTypePushOptionUnknown:
		return describeOptionDenial(d.RuleType, d.PushOption)
	case gitRuleTypeNoGitPolicy:
		// Not about the ref: another branch would be refused too.
		return "no git policy covers this path"
	case logical.GitPushParseKindMalformed:
		return "the push is not one that git sends"
	case logical.GitPushParseKindTooLarge:
		return "the push has too many refs: push fewer at once"
	case logical.GitPushParseKindEncoded:
		return "a push can't have a Content-Encoding other than gzip"
	}
	return "the push is not allowed"
}

// GitRefDenyDescription implements logical.GitPushRefusal.
func (e *ErrGitPolicyDenied) GitRefDenyDescription(i int, update *logical.GitRefUpdate) string {
	if i >= len(e.Decision.Updates) || e.Decision.Updates[i].Decision != "deny" {
		if o := e.Decision.RefusedOption; o.Name != "" {
			return describeOptionDenial(o.RuleType, o.Name)
		}
		return ""
	}
	if e.Decision.RuleType == gitRuleTypeNoGitPolicy {
		return e.GitDenyDescription()
	}
	return describeRefDenial(e.Decision.Updates[i].RuleType, update.Ref, update.Action)
}

var _ logical.GitPushRefusal = (*ErrGitPolicyDenied)(nil)

// describeOptionDenial says that the push option of that name was refused, and
// why when ruleType is that of an option the host would not recognise.
func describeOptionDenial(ruleType, name string) string {
	if ruleType == gitRuleTypePushOptionUnknown {
		return "push option " + name + " is not one this host is known to take"
	}
	return "push option " + name + " is not allowed"
}

// describeRefDenial says that action on ref was refused, and why when ruleType is
// that of a condition.
func describeRefDenial(ruleType, ref string, action logical.GitRefAction) string {
	kind, short := splitRef(ref)
	if kind == "other" {
		kind = "ref"
	}
	noun := map[logical.GitRefAction]string{
		logical.GitRefActionCreate: "creation", logical.GitRefActionUpdate: "update", logical.GitRefActionDelete: "deletion",
	}[action]
	text := noun + " of " + kind + " " + short + " is not allowed"
	switch ruleType {
	case gitRuleTypeCondition:
		text += ": a condition on it does not hold"
	case gitRuleTypeConditionError:
		text += ": a condition on it could not be evaluated"
	}
	return text
}

// gitStanza is what one stanza says about a push, and the policy it is in.
type gitStanza struct {
	*gitRules
	policy string
}

// gitScope is what the git policies of a request say about pushes to one path.
type gitScope struct {
	// allows are the stanzas at the most specific path that matches: only they
	// can allow. A stanza that does nothing but deny is never one of them, or it
	// would shadow what a broader one allows.
	allows []gitStanza
	// denies are the stanzas that deny something, on every path that matches.
	denies []gitStanza
}

func (s *gitScope) empty() bool { return len(s.allows)+len(s.denies) == 0 }

// gitScopeFor returns what the git policies say about pushes to the canonical
// path. It ranks paths as the indexes of the other policy types do.
//
// It reads the policies as they are and keeps nothing: only a push asks, once.
func (a *CBP) gitScopeFor(path string, now time.Time) gitScope {
	var scope gitScope
	var best wcPathDescr
	for _, policy := range a.gitPolicies {
		for _, pc := range policy.Paths {
			if pc.git == nil || (!pc.Expiration.IsZero() && now.After(pc.Expiration)) {
				continue
			}
			wildcards, ok := pc.match(path)
			if !ok {
				continue
			}
			stanza := gitStanza{gitRules: pc.git, policy: stripCTL(policy.Name)}
			if pc.git.denies() {
				scope.denies = append(scope.denies, stanza)
				if !pc.git.allows() {
					continue
				}
			}
			rank := pc.pathDescr(wildcards)
			switch {
			case len(scope.allows) == 0 || best.less(&rank):
				best, scope.allows = rank, append(scope.allows[:0], stanza)
			case !rank.less(&best):
				scope.allows = append(scope.allows, stanza)
			}
		}
	}
	return scope
}

// pathDescr is the stanza's path as wcPathDescr.less ranks it, given how many
// "+" segments it has. An exact path is above every other.
func (pc *PathRules) pathDescr(wildcards int) wcPathDescr {
	switch {
	case pc.HasSegmentWildcards:
		path, isPrefix := strings.CutSuffix(pc.Path, "*")
		return wcPathDescr{firstWCOrGlob: strings.IndexByte(path, '+'), wildcards: wildcards, isPrefix: isPrefix, wcPath: path}
	case pc.IsPrefix:
		return wcPathDescr{firstWCOrGlob: len(pc.Path), isPrefix: true, wcPath: pc.Path}
	default:
		return wcPathDescr{firstWCOrGlob: math.MaxInt, wcPath: pc.Path}
	}
}

// allows reports whether r allows anything.
func (r *gitRules) allows() bool {
	for i := range r.refs {
		if r.refs[i].allowed != 0 {
			return true
		}
	}
	return len(r.allowedOptions) > 0
}

// decideGit judges a push on the git policies in scope: every update must be
// allowed, and every push option, or the push is refused whole. With none in
// scope it is refused too.
//
// path is what request.path reads in a condition, and now what now reads: one
// instant for the whole push.
func decideGit(scope *gitScope, push *logical.GitPushDescriptor, req *logical.Request, path string, te *logical.TokenEntry, now time.Time, nsPath string) *logical.GitDecision {
	if push.ParseErr != nil {
		return &logical.GitDecision{Decision: "deny", RuleType: push.ParseErr.Kind}
	}

	d := &logical.GitDecision{Decision: "allow", RuleType: gitRuleTypeNoUpdate}
	if len(push.Updates) > 0 {
		d.Updates = make([]logical.GitRefDecision, len(push.Updates))
	}
	if scope.empty() {
		d.Decision, d.RuleType = "deny", gitRuleTypeNoGitPolicy
		for i := range d.Updates {
			d.Updates[i] = logical.GitRefDecision{Decision: d.Decision, RuleType: d.RuleType}
		}
		return d
	}

	j := gitJudge{scope: scope, push: push, req: req, path: path, te: te, now: now, nsPath: nsPath}
	var deciding gitVerdict
	decidingUpdate := -1
	for i := range push.Updates {
		v := j.update(&push.Updates[i])
		d.Updates[i] = v.GitRefDecision
		if i == 0 || v.rank() > deciding.rank() {
			deciding, decidingUpdate = v, i
		}
	}
	var refusedOption gitVerdict
	for i := range push.Options {
		v := j.option(&push.Options[i])
		if v.rank() > refusedOption.rank() {
			refusedOption = v
			d.RefusedOption = logical.GitOptionRefusal{Name: cutName(stripCTL(push.Options[i].Name)), RuleType: v.RuleType}
		}
		if v.rank() > deciding.rank() {
			deciding, decidingUpdate = v, -1
			d.PushOption = push.Options[i].Name
		}
	}

	if deciding.Decision != "" {
		d.Decision, d.RuleType = deciding.Decision, deciding.RuleType
		d.PolicyName, d.MatchedRule = deciding.PolicyName, deciding.MatchedRule
	}
	if (d.RuleType == gitRuleTypeRefNotAllowed || d.RuleType == gitRuleTypePushOptionNotAllowed) && len(scope.allows) > 0 {
		d.PolicyName = scope.allows[0].policy
	}
	if decidingUpdate >= 0 {
		u := &push.Updates[decidingUpdate]
		d.Ref, d.Action = u.Ref, u.Action
		if c := deciding.condition; c != nil {
			j.act.update = u
			d.Condition = &logical.ConditionResult{
				Decision:   deciding.Decision,
				Expression: c.Source,
				ErrorKind:  deciding.errorKind,
				UserAbsent: deciding.userAbsent,
				Inputs:     resolveConditionInputs(c.RefPaths, c.RefSegs, j.act),
			}
		}
	}
	d.Ref, d.PushOption, d.MatchedRule = cutName(stripCTL(d.Ref)), cutName(stripCTL(d.PushOption)), stripCTL(d.MatchedRule)
	d.Condition.Sanitize()
	if d.Condition != nil {
		for name, value := range d.Condition.Inputs {
			if strings.HasPrefix(name, "ref.") {
				d.Condition.Inputs[name] = cutName(value)
			}
		}
	}
	return d
}

// gitVerdict is the answer to one update or option, with what an audit record of
// it needs. The record is built for the one that decides the push alone, since a
// push can hold thousands of updates.
type gitVerdict struct {
	logical.GitRefDecision

	// condition is the one of the rule that decided, and errorKind why it could
	// not be evaluated.
	condition *compiledCondition
	errorKind string
	// userAbsent says that a condition that failed reads the user, and that the
	// request has none.
	userAbsent bool
}

func refusedBy(ruleType, policy, rule string) gitVerdict {
	return gitVerdict{GitRefDecision: logical.GitRefDecision{Decision: "deny", RuleType: ruleType, PolicyName: policy, MatchedRule: rule}}
}

func allowedBy(policy string, r *gitRefRule) gitVerdict {
	return gitVerdict{
		GitRefDecision: logical.GitRefDecision{Decision: "allow", RuleType: gitRuleTypeAllowedRef, PolicyName: policy, MatchedRule: r.written},
		condition:      r.condition,
	}
}

// rank orders verdicts by which decides a push, the highest first and, among
// equals, the first. A refusal that nothing in the request can lift comes before
// a condition's: a user who signs in for the condition would be refused anyway.
func (v *gitVerdict) rank() int {
	switch v.RuleType {
	case gitRuleTypeDeniedRef, gitRuleTypeDeniedPushOption, gitRuleTypePushOptionUnknown:
		return 4
	case gitRuleTypeRefNotAllowed, gitRuleTypePushOptionNotAllowed:
		return 3
	case gitRuleTypeCondition, gitRuleTypeConditionError:
		if !v.userAbsent {
			return 2
		}
		return 1
	}
	return 0
}

// gitJudge judges the updates and options of one push.
type gitJudge struct {
	scope  *gitScope
	push   *logical.GitPushDescriptor
	req    *logical.Request
	path   string
	te     *logical.TokenEntry
	now    time.Time
	nsPath string

	// act is what conditions read, built for the first one.
	act *gitActivation
	// once holds the outcomes that came out without reading the update: each is
	// the same for all of them.
	once []gitOutcome
	// cost is what the conditions have cost so far (maxGitConditionCost).
	cost uint64
}

type gitOutcome struct {
	condition *compiledCondition
	held      bool
	err       error
}

// maxGitConditionCost bounds what the conditions of one push cost together, in
// the unit of maxConditionCost: once it is spent, no other condition holds. A
// push of thousands of updates is far under it, unless a condition goes through
// a list for each of them. One that goes through every ref of the push for every
// update stops at a few hundred.
const maxGitConditionCost = maxConditionCost

// errGitConditionCost reads as "cost_exceeded" to celErrorKind.
var errGitConditionCost = errors.New("cost limit of the conditions of a push exceeded")

// update judges one ref update. A rule that denies its action is final. If none
// does, any rule that allows it is enough: a narrower pattern doesn't override a
// broader one.
func (j *gitJudge) update(u *logical.GitRefUpdate) gitVerdict {
	action := gitActionSet(u.Action)
	for i := range j.scope.denies {
		s := &j.scope.denies[i]
		for k := range s.refs {
			if r := &s.refs[k]; r.denied&action != 0 && matchGlob(u.Ref, r.pattern) {
				return refusedBy(gitRuleTypeDeniedRef, s.policy, r.written)
			}
		}
	}

	// The rules with no condition first, so that no condition runs for an update
	// that one of them allows.
	conditional := false
	for i := range j.scope.allows {
		s := &j.scope.allows[i]
		for k := range s.refs {
			r := &s.refs[k]
			if r.allowed&action == 0 || !matchGlob(u.Ref, r.pattern) {
				continue
			}
			if r.condition == nil {
				return allowedBy(s.policy, r)
			}
			conditional = true
		}
	}
	if !conditional {
		return refusedBy(gitRuleTypeRefNotAllowed, "", "")
	}

	var refused gitVerdict
	for i := range j.scope.allows {
		s := &j.scope.allows[i]
		for k := range s.refs {
			r := &s.refs[k]
			if r.condition == nil || r.allowed&action == 0 || !matchGlob(u.Ref, r.pattern) {
				continue
			}
			held, err := j.holds(r.condition, u)
			if held {
				return allowedBy(s.policy, r)
			}
			if refused.condition == nil {
				refused = refusedBy(gitRuleTypeCondition, s.policy, r.written)
				refused.condition = r.condition
				if err != nil {
					refused.RuleType, refused.errorKind = gitRuleTypeConditionError, celErrorKind(err)
				}
			}
			if !j.act.usr.Present && conditionsReferenceUser([]*compiledCondition{r.condition}) {
				refused.userAbsent = true
			}
		}
	}
	return refused
}

// holds evaluates the condition of a rule for u.
func (j *gitJudge) holds(c *compiledCondition, u *logical.GitRefUpdate) (bool, error) {
	for i := range j.once {
		if o := &j.once[i]; o.condition == c {
			return o.held, o.err
		}
	}
	if j.act == nil {
		j.act = j.activation()
	}
	if j.cost >= maxGitConditionCost {
		return false, errGitConditionCost
	}
	j.act.update, j.act.updateRead = u, false
	held, cost, err := evalCELConditionCost(c, j.act)
	j.cost += cost
	// Asked of the evaluation, not of the expression: whatever way it names the
	// update, it got it from the activation or did without.
	if !j.act.updateRead {
		j.once = append(j.once, gitOutcome{condition: c, held: held, err: err})
	}
	return held, err
}

// activation builds what the conditions in scope read, with only the fields that
// one of them names.
func (j *gitJudge) activation() *gitActivation {
	var reqF, agtF, usrF fieldSet
	for i := range j.scope.allows {
		for k := range j.scope.allows[i].refs {
			if c := j.scope.allows[i].refs[k].condition; c != nil {
				reqF = unionFieldSets(reqF, c.ReqFields)
				agtF = unionFieldSets(agtF, c.AgtFields)
				usrF = unionFieldSets(usrF, c.UsrFields)
			}
		}
	}
	return &gitActivation{
		celActivation: celActivation{
			req: celRequestInputFromRequest(j.req, j.path, j.nsPath), reqFields: reqF,
			agt: celAgentInput(j.req, j.te, j.now), agtFields: agtF,
			usr: celUserInputFromRequest(j.req, j.now), usrFields: usrF,
			now: j.now,
		},
		push: j.push,
	}
}

// option judges one push option: refused unless a rule allows it, and none
// denies it.
func (j *gitJudge) option(o *logical.GitPushOption) gitVerdict {
	if !o.Known {
		return refusedBy(gitRuleTypePushOptionUnknown, "", "")
	}
	for i := range j.scope.denies {
		s := &j.scope.denies[i]
		if p := matchPushOption(o, s.deniedOptions); p != "" {
			return refusedBy(gitRuleTypeDeniedPushOption, s.policy, p)
		}
	}
	for i := range j.scope.allows {
		if matchPushOption(o, j.scope.allows[i].allowedOptions) != "" {
			return gitVerdict{} // ranks below any refusal
		}
	}
	return refusedBy(gitRuleTypePushOptionNotAllowed, "", "")
}

// matchPushOption returns the first pattern that matches o, "" when none does. A
// pattern with no "=" is on the name, whatever the value. The other form is on
// the value of the option it names: its "*" can only come after the "=".
func matchPushOption(o *logical.GitPushOption, patterns []string) string {
	for _, p := range patterns {
		name, value, hasValue := strings.Cut(p, "=")
		if hasValue {
			if o.Name == name && matchGlob(o.Value, value) {
				return p
			}
		} else if matchGlob(o.Name, name) {
			return p
		}
	}
	return ""
}
