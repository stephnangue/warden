package core

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/go-secure-stdlib/parseutil"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"

	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/githttp"
)

// A git policy says which refs a git push may create, update or delete, and
// which push options it may carry. It is parsed as strictly as an MCP policy,
// for the same reason: a deny that is misspelled, or that names a ref no push
// can carry, must be refused when it is written, not found out when it doesn't
// apply.

// gitPolicyDoc is the decode shape of a whole git policy document.
type gitPolicyDoc struct {
	Name  string             `hcl:"name,optional"`
	Paths []gitPolicyPathHCL `hcl:"path,block"`
}

// gitPolicyPathHCL is one `path "..." { }` stanza of a git policy. Like an MCP
// policy it has no capabilities: it grants nothing.
type gitPolicyPathHCL struct {
	Path string `hcl:"path,label"`

	Comment    string `hcl:"comment,optional"`
	Expiration string `hcl:"expiration,optional"`

	Branches    []gitRefRuleHCL    `hcl:"branch,block"`
	Tags        []gitRefRuleHCL    `hcl:"tag,block"`
	Refs        []gitRefRuleHCL    `hcl:"ref,block"`
	PushOptions *gitPushOptionsHCL `hcl:"push_options,block"`
}

// gitRefRuleHCL is one `branch`, `tag` or `ref` rule, keyed by its pattern.
type gitRefRuleHCL struct {
	Pattern string `hcl:"pattern,label"`

	// Attributes, so that a null is told from one that is left out
	// (decodeGitAttribute): a null condition would allow more than its author
	// meant, and a null denied list would deny nothing.
	Allowed   *hcl.Attribute `hcl:"allowed,optional"`
	Denied    *hcl.Attribute `hcl:"denied,optional"`
	Condition *hcl.Attribute `hcl:"condition,optional"`
}

type gitPushOptionsHCL struct {
	Allowed *hcl.Attribute `hcl:"allowed,optional"`
	Denied  *hcl.Attribute `hcl:"denied,optional"`
}

// gitRules is what one stanza of a git policy says about a push. Read only once
// its policy is published.
type gitRules struct {
	refs []gitRefRule
	// Push option patterns, as githttp.IsPushOptionPattern describes them.
	allowedOptions, deniedOptions []string
}

// gitRefRule is one rule on refs.
type gitRefRule struct {
	// written is the rule as the policy has it: branch "agent/*".
	written string
	// pattern is what it matches, a full ref name or the start of one followed
	// by "*": refs/heads/agent/*. Case matters.
	pattern         string
	allowed, denied gitActions
	// condition gates allowed. nil on a rule that denies.
	condition *compiledCondition
}

// gitActions is a set of the actions of a push on a ref.
type gitActions uint8

const (
	gitActionCreate gitActions = 1 << iota
	gitActionUpdate
	gitActionDelete
)

// gitActionSet is the set holding a alone, empty for an action that is none of
// the three: no rule lists it.
func gitActionSet(a logical.GitRefAction) gitActions {
	switch a {
	case logical.GitRefActionCreate:
		return gitActionCreate
	case logical.GitRefActionUpdate:
		return gitActionUpdate
	case logical.GitRefActionDelete:
		return gitActionDelete
	}
	return 0
}

// decodeGitAttribute reads a into out, and leaves out as it is when a is not
// written. It refuses a null, which would read as not written.
func decodeGitAttribute(a *hcl.Attribute, out any) error {
	if a == nil {
		return nil
	}
	if v, diags := a.Expr.Value(nil); !diags.HasErrors() && v.IsNull() {
		return fmt.Errorf("%s is null: give it a value, or leave it out", a.Name)
	}
	if diags := gohcl.DecodeExpression(a.Expr, nil, out); diags.HasErrors() {
		return fmt.Errorf("failed to parse policy: %s", diags.Error())
	}
	return nil
}

// parseGitActions reads an allowed or denied list.
func parseGitActions(list string, a *hcl.Attribute) (gitActions, error) {
	var names []string
	if err := decodeGitAttribute(a, &names); err != nil {
		return 0, err
	}
	var set gitActions
	for _, name := range names {
		action := gitActionSet(logical.GitRefAction(name))
		if action == 0 {
			return 0, fmt.Errorf("%s: unknown action %q: use create, update or delete", list, name)
		}
		set |= action
	}
	return set, nil
}

// ParseGitPolicy parses a git policy document into an intermediary Policy.
//
// It is keyed by request path as the other types are, in the <mount>/gateway
// form only. It grants nothing: a push must also be allowed by a capability
// policy.
func ParseGitPolicy(ns *namespace.Namespace, rules string) (*Policy, error) {
	body, err := parsePolicyBody([]byte(rules))
	if err != nil {
		return nil, err
	}

	var doc gitPolicyDoc
	if diags := gohcl.DecodeBody(body, nil, &doc); diags.HasErrors() {
		return nil, fmt.Errorf("failed to parse policy: %s", diags.Error())
	}

	p := &Policy{
		Name:         doc.Name,
		Raw:          rules,
		Type:         PolicyTypeGit,
		namespace:    ns,
		roleSpelling: roleSpellingNever,
	}

	paths := make([]*PathRules, 0, len(doc.Paths))
	for i := range doc.Paths {
		stanza := &doc.Paths[i]

		var expiration time.Time
		if stanza.Expiration != "" {
			expiration, err = parseutil.ParseAbsoluteTime(stanza.Expiration)
			if err != nil {
				return nil, fmt.Errorf("path %q: invalid expiration time: %w", stanza.Path, err)
			}
			// Dropped with everything in it, its denies too: a write warns
			// about a stanza with both (gitPolicyWarnings).
			if time.Now().After(expiration) {
				continue
			}
		}

		normPath, isPrefix, hasSegmentWildcards, segments, err := normalizePathPattern(ns, stanza.Path)
		if err != nil {
			return nil, err
		}
		// One in the role form is refused when it is written, with what to write.
		if !canMatchPush(stanza.Path) && readGatewayPattern(stanza.Path).form != pathFormRole {
			return nil, fmt.Errorf("path %q: no push can match this path: a push is at <mount>/gateway/<repository>.git/git-receive-pack, "+
				"so write <mount>/gateway/<repository>.git/* to cover a repository", stanza.Path)
		}

		rules, err := stanza.rules()
		if err != nil {
			return nil, fmt.Errorf("path %q: %w", stanza.Path, err)
		}

		pc := &PathRules{
			Path:                normPath,
			IsPrefix:            isPrefix,
			HasSegmentWildcards: hasSegmentWildcards,
			segments:            segments,
			Expiration:          expiration,
			Permissions:         &CBPPermissions{},
			git:                 rules,
		}
		var conds []*compiledCondition
		for i := range rules.refs {
			conds = append(conds, rules.refs[i].condition)
		}
		// Never a conditional deny: a deny takes no condition.
		p.noteRoleForm(stanza.Path, pc, false, conds...)
		paths = append(paths, pc)
	}

	p.Paths = paths
	return p, nil
}

// canMatchPush reports whether a push can be at a path that the pattern written
// matches. Only a pattern with no "*" at its end is told: a mount can have several
// segments, so github/acme/* can be a mount or a mistake.
func canMatchPush(written string) bool {
	if strings.HasSuffix(written, "*") {
		return true
	}
	segs := strings.Split(strings.TrimPrefix(written, "/"), "/")
	last := len(segs) - 1
	return last >= 3 &&
		(segs[last] == "+" || segs[last] == "git-receive-pack") &&
		(segs[last-1] == "+" || strings.HasSuffix(segs[last-1], ".git")) &&
		// After a mount, and before the repository.
		slices.ContainsFunc(segs[1:last-1], func(s string) bool { return s == "+" || s == "gateway" })
}

// rules checks and compiles the rules of a stanza.
func (s *gitPolicyPathHCL) rules() (*gitRules, error) {
	r := &gitRules{refs: make([]gitRefRule, 0, len(s.Branches)+len(s.Tags)+len(s.Refs))}
	for _, kind := range []struct {
		name  string
		rules []gitRefRuleHCL
	}{{"branch", s.Branches}, {"tag", s.Tags}, {"ref", s.Refs}} {
		for i := range kind.rules {
			rule, err := kind.rules[i].compile(kind.name)
			if err != nil {
				return nil, fmt.Errorf("%s %q: %w", kind.name, kind.rules[i].Pattern, err)
			}
			r.refs = append(r.refs, rule)
		}
	}

	// Compared as full patterns, once decoded: a JSON document can hold one key
	// several times, and branch "main" is ref "refs/heads/main".
	seen := make(map[string]string, len(r.refs))
	for _, rule := range r.refs {
		first, ok := seen[rule.pattern]
		switch {
		case ok && first == rule.written:
			return nil, fmt.Errorf("%s is written twice: write one rule for each pattern", first)
		case ok:
			return nil, fmt.Errorf("%s and %s are the same refs: write one rule for each pattern", first, rule.written)
		}
		seen[rule.pattern] = rule.written
	}

	if o := s.PushOptions; o != nil {
		for _, list := range []struct {
			name     string
			written  *hcl.Attribute
			patterns *[]string
		}{{"allowed", o.Allowed, &r.allowedOptions}, {"denied", o.Denied, &r.deniedOptions}} {
			if err := decodeGitAttribute(list.written, list.patterns); err != nil {
				return nil, fmt.Errorf("push_options: %w", err)
			}
			for _, pattern := range *list.patterns {
				if err := checkPushOptionPattern(pattern); err != nil {
					return nil, fmt.Errorf("push_options: %s: %w", list.name, err)
				}
			}
		}
		if len(r.allowedOptions) == 0 && len(r.deniedOptions) == 0 {
			return nil, errors.New("push_options: allows and denies nothing: give it an allowed or a denied list")
		}
	}
	return r, nil
}

// compile checks a rule of the given kind and returns it ready to match.
func (h *gitRefRuleHCL) compile(kind string) (gitRefRule, error) {
	rule := gitRefRule{written: fmt.Sprintf("%s %q", kind, h.Pattern)}
	var err error
	if rule.pattern, err = fullRefPattern(kind, h.Pattern); err != nil {
		return gitRefRule{}, err
	}
	if rule.allowed, err = parseGitActions("allowed", h.Allowed); err != nil {
		return gitRefRule{}, err
	}
	if rule.denied, err = parseGitActions("denied", h.Denied); err != nil {
		return gitRefRule{}, err
	}
	if h.Condition != nil {
		if rule.allowed == 0 || rule.denied != 0 {
			return gitRefRule{}, errors.New("a condition gates the allowed list, so it takes a rule with an allowed list and no denied one: " +
				"a git deny is unconditional, so put it in a rule of its own")
		}
		var condition string
		if err = decodeGitAttribute(h.Condition, &condition); err != nil {
			return gitRefRule{}, err
		}
		if rule.condition, err = compileGitCondition(condition); err != nil {
			return gitRefRule{}, fmt.Errorf("condition: %w", err)
		}
	}
	if rule.allowed == 0 && rule.denied == 0 {
		return gitRefRule{}, errors.New("allows and denies nothing: give it an allowed or a denied list")
	}
	return rule, nil
}

// fullRefPattern returns the pattern on full ref names of a rule of the given
// kind. It refuses one that no ref of a push can match, where a deny would do
// nothing.
func fullRefPattern(kind, pattern string) (string, error) {
	prefix := map[string]string{"branch": "refs/heads/", "tag": "refs/tags/"}[kind]
	switch {
	case pattern == "":
		return "", fmt.Errorf("the pattern is empty: use %s \"*\" for every %s", kind, kind)
	case strings.Contains(strings.TrimSuffix(pattern, "*"), "*"):
		return "", errors.New(`"*" is allowed only at the end of a pattern`)
	case strings.HasSuffix(pattern, "/"):
		return "", fmt.Errorf("no %s can match a name ending in \"/\": use %q", kind, pattern+"*")
	case prefix != "" && strings.HasPrefix(pattern, "refs/"):
		return "", fmt.Errorf("%s takes a %s name, not a full ref name: use ref %q", kind, kind, pattern)
	case prefix == "" && pattern != "*" && !strings.HasPrefix(pattern, "refs/"):
		return "", errors.New(`ref takes a full name, starting with "refs/", or "*": use branch or tag for a short name`)
	}
	full := prefix + pattern
	if !githttp.IsRefPattern(full) {
		if prefix == "" && strings.Count(pattern, "/") == 1 {
			return "", fmt.Errorf("a push can't create or update a ref of this name: use %q for the refs under it", pattern+"/*")
		}
		return "", fmt.Errorf("git allows no %s of this name", kind)
	}
	return full, nil
}

// checkPushOptionPattern refuses a pattern that no push option can match.
func checkPushOptionPattern(pattern string) error {
	switch {
	case strings.Contains(strings.TrimSuffix(pattern, "*"), "*"):
		return fmt.Errorf(`%q: "*" is allowed only at the end of a pattern`, pattern)
	case !githttp.IsPushOptionPattern(pattern):
		return fmt.Errorf("no push option can match %q: write its name, or <name>=<value>, with no space around either", pattern)
	}
	for _, alias := range gitlabOptionAliases {
		if rest, ok := strings.CutPrefix(pattern, alias.written); ok {
			return fmt.Errorf("%q is another name of a GitLab push option, and options are matched by their main name: use %q", pattern, alias.main+rest)
		}
	}
	prefix, glob := strings.CutSuffix(pattern, "*")
	if !glob {
		return nil
	}
	// Backward, for "mr*" to be answered with the namespace and not one option.
	for _, alias := range slices.Backward(gitlabOptionAliases) {
		if strings.HasPrefix(alias.written, prefix) && !strings.HasPrefix(alias.main, prefix) {
			return fmt.Errorf("%q would not match what GitLab also reads as %q, and options are matched by their main name: use %q", pattern, alias.written+"*", alias.main+"*")
		}
	}
	return nil
}

// gitlabOptionAliases are the starts of the option names that GitLab takes for
// another one, its main name, with the longer of two that match first. Policy
// sees an option under its main name, so a pattern on another would match
// nothing, which in a denied list goes unnoticed.
var gitlabOptionAliases = []struct{ written, main string }{
	{"mr.merge_when_pipeline_succeeds", "merge_request.auto_merge"},
	{"mr.", "merge_request."},
	{"merge_request.merge_when_pipeline_succeeds", "merge_request.auto_merge"},
	{"secret_detection.", "secret_push_protection."},
}

// gitPolicyNotEnforced tells whoever writes a git policy that it protects
// nothing yet. It goes once pushes are judged on git policies.
const gitPolicyNotEnforced = "this version of Warden checks and stores git policies but does not enforce them: a git push is not judged on this policy"

// gitPolicyWarnings returns the write-time warnings for p, none for a policy of
// another type: that it is not enforced, and the stanzas whose denies lapse with
// them.
func gitPolicyWarnings(p *Policy) []string {
	if p.Type != PolicyTypeGit {
		return nil
	}
	warnings := []string{gitPolicyNotEnforced}
	for _, pc := range p.Paths {
		if pc.Expiration.IsZero() || !pc.git.denies() {
			continue
		}
		warnings = append(warnings, fmt.Sprintf(
			"path %q expires on %s, and what it denies is no longer denied then: put a deny that must stay in a stanza with no expiration",
			policyPathDisplay(p, pc), pc.Expiration.UTC().Format(time.RFC3339)))
	}
	return warnings
}

// denies reports whether r denies anything.
func (r *gitRules) denies() bool {
	for i := range r.refs {
		if r.refs[i].denied != 0 {
			return true
		}
	}
	return len(r.deniedOptions) > 0
}
