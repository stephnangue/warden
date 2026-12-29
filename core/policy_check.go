package core

import (
	"fmt"
	"strings"

	"github.com/stephnangue/warden/internal/namespace"
)

// RoleFormNotice is the sentence every text about the role form carries: what
// is deprecated, what to write instead, and that the URL is not deprecated.
const RoleFormNotice = roleFormNotice

// PolicyNoteKind says what a PolicyNote is about.
type PolicyNoteKind string

const (
	// PolicyNoteRoleForm is a path in the deprecated role form.
	PolicyNoteRoleForm PolicyNoteKind = "role_form"
	// PolicyNoteRoleFormCondition is a condition comparing request.path with
	// a role path.
	PolicyNoteRoleFormCondition PolicyNoteKind = "role_form_condition"
	// PolicyNoteUnclear is a path that may stand for a role path.
	PolicyNoteUnclear PolicyNoteKind = "unclear"
	// PolicyNoteUnclearCondition is a condition of a deny that may tell a role
	// from request.path.
	PolicyNoteUnclearCondition PolicyNoteKind = "unclear_condition"
	// PolicyNoteReachesRoleForm is a path not in the role form that can match
	// a role path all the same.
	PolicyNoteReachesRoleForm PolicyNoteKind = "reaches_role_form"
	// PolicyNoteWide is a path wide enough to cover a gateway path of the same
	// policy.
	PolicyNoteWide PolicyNoteKind = "wide"
	// PolicyNoteDenyCondition is a deny whose condition reads request.path, on
	// a path that can match role paths.
	PolicyNoteDenyCondition PolicyNoteKind = "deny_condition"
)

// PolicyNote is one thing CheckPolicy found in a policy.
type PolicyNote struct {
	Kind PolicyNoteKind
	// Path is the path of the stanza.
	Path string
	// Write is what to write instead: a path, or for a condition the text to
	// compare request.path with. "" when it can't be given.
	Write string
	// Role is the role a role path names, "" for any; with a trailing "*" when
	// only the start of its name is given.
	Role string
	// Message says what was found and what to do, in one line.
	Message string
}

// Deprecated reports whether what was found stops working when the role form is
// removed.
func (n PolicyNote) Deprecated() bool {
	return n.Kind == PolicyNoteRoleForm || n.Kind == PolicyNoteRoleFormCondition
}

// CheckPolicy parses a policy's text as a write does and returns what it holds
// that has to do with role paths, in the order of its stanzas. It needs no
// server and no namespace: paths are read as written.
func CheckPolicy(policyType PolicyType, body string) ([]PolicyNote, error) {
	var p *Policy
	var err error
	switch policyType {
	case PolicyTypeCBP:
		p, err = ParseCBPPolicy(namespace.RootNamespace, body)
	case PolicyTypeMCP:
		p, err = ParseMCPPolicy(namespace.RootNamespace, body)
	case PolicyTypeGit:
		p, err = ParseGitPolicy(namespace.RootNamespace, body)
	default:
		return nil, fmt.Errorf("unknown policy type %d", policyType)
	}
	if err != nil {
		return nil, err
	}

	var notes []PolicyNote
	for _, pc := range p.Paths {
		path, conditions := p.stanzaFindings(pc)
		if path != nil {
			notes = append(notes, p.findingNote(path))
		}
		for _, f := range conditions {
			notes = append(notes, p.findingNote(f))
		}
		if pc.git != nil {
			continue // the rest is on what a role path changes, and a push is judged on none
		}

		written := writtenPath(pc)
		spelling := classifyRoleSpelling(pc, "")
		if path == nil && spelling == roleSpellingAlways {
			notes = append(notes, PolicyNote{Kind: PolicyNoteReachesRoleForm, Path: written, Message: reachesRoleForm(written)})
		}
		if spelling == roleSpellingWide {
			if covered := p.narrowerGatewayPaths(pc); len(covered) > 0 {
				notes = append(notes, PolicyNote{Kind: PolicyNoteWide, Path: written,
					Message: fmt.Sprintf("path %q covers %s of this policy: once the policy is written on v0.24.0 or later, the narrower path decides its requests whatever URL they use", written, strings.Join(covered, ", "))})
			}
		}
		if cond := pc.Permissions.Condition; len(conditions) == 0 && spelling != roleSpellingNever &&
			isDenyStanza(pc) && cond != nil && cond.ReqFields.has("path") {
			notes = append(notes, PolicyNote{Kind: PolicyNoteDenyCondition, Path: written,
				Message: fmt.Sprintf("path %q: its condition denies by request.path: if it looks for a role's name there, read agent.role instead", written)})
		}
	}
	return notes, nil
}

// stanzaFindings returns what the parser found in the path of pc and in its
// conditions, nil for nothing.
func (p *Policy) stanzaFindings(pc *PathRules) (path *roleFormFinding, conditions []*roleFormFinding) {
	for i := range p.roleForm {
		switch f := &p.roleForm[i]; {
		case f.stanza != pc:
		case f.condition:
			conditions = append(conditions, f)
		default:
			path = f
		}
	}
	return path, conditions
}

// findingNote is f as a note, with the paths of p that what to write instead
// would meet.
func (p *Policy) findingNote(f *roleFormFinding) PolicyNote {
	n := PolicyNote{Path: f.path, Write: f.pattern.short, Role: f.pattern.role, Message: f.advice()}
	if f.pattern.rolePrefix {
		n.Role += "*"
	}
	switch role := f.pattern.form == pathFormRole; {
	case role && f.condition:
		n.Kind = PolicyNoteRoleFormCondition
	case role:
		n.Kind = PolicyNoteRoleForm
		n.Message += p.meetings(f)
	case f.pattern.form == pathFormReaches:
		n.Kind = PolicyNoteReachesRoleForm
	case f.condition:
		n.Kind = PolicyNoteUnclearCondition
	default:
		n.Kind = PolicyNoteUnclear
	}
	return n
}

// meetings names the other paths of p that match some of the same requests as
// f's path once both are in the short form, and did not before, or that become
// the same path. A deny is left out: it applies whichever stanza wins.
func (p *Policy) meetings(f *roleFormFinding) string {
	if isDenyStanza(f.stanza) {
		return ""
	}
	rewritten := parsedPath(f.pattern.short)
	same := false
	var met []string
	for _, other := range p.Paths {
		if other == f.stanza || isDenyStanza(other) {
			continue
		}
		pc := p.inShortForm(other)
		up, down := coversPath(rewritten, pc), coversPath(pc, rewritten)
		if up && down {
			same = true
		} else if !up && !down || coversPath(f.stanza, other) || coversPath(other, f.stanza) {
			continue
		}
		met = append(met, fmt.Sprintf("%q", writtenPath(other)))
	}
	switch {
	case len(met) == 0:
		return ""
	case same:
		return fmt.Sprintf("; it meets %s of this policy: write one stanza for each path, and check which one wins", strings.Join(met, ", "))
	default:
		return fmt.Sprintf("; it meets %s of this policy: check which one wins", strings.Join(met, ", "))
	}
}

// inShortForm is the path of pc with what to write instead of its role form, or
// pc itself when it is not in that form. It carries no permissions.
func (p *Policy) inShortForm(pc *PathRules) *PathRules {
	if f, _ := p.stanzaFindings(pc); f != nil && f.pattern.form == pathFormRole {
		return parsedPath(f.pattern.short)
	}
	return pc
}

// narrowerGatewayPaths returns, quoted, the gateway paths of p that the wide
// stanza wide covers once they are in the short form, and that allow less than
// it does.
func (p *Policy) narrowerGatewayPaths(wide *PathRules) []string {
	if isDenyStanza(wide) {
		return nil
	}
	var out []string
	for _, pc := range p.Paths {
		if short := p.inShortForm(pc); pc == wide || isDenyStanza(pc) || !isShortGatewayPath(short) || !coversPath(wide, short) {
			continue
		}
		// MCP lists are not compared: the narrower stanza's replace the wider's.
		if len(pc.Permissions.MCP) == 0 && pc.Permissions.Condition == nil &&
			wide.Permissions.CapabilitiesBitmap&^pc.Permissions.CapabilitiesBitmap == 0 {
			continue
		}
		out = append(out, fmt.Sprintf("%q", writtenPath(pc)))
	}
	return out
}

func isDenyStanza(pc *PathRules) bool {
	return pc.Permissions.CapabilitiesBitmap&DenyCapabilityInt != 0
}

// isShortGatewayPath reports whether pc is a <mount>/gateway path. Under auth/
// and sys/ it is not one.
func isShortGatewayPath(pc *PathRules) bool {
	if classifyRoleSpelling(pc, "") != roleSpellingNever {
		return false
	}
	for i, s := range strings.Split(strings.TrimSuffix(pc.Path, "*"), "/") {
		switch s {
		case "gateway":
			return i > 0
		case "auth", "sys":
			return false
		}
	}
	return false
}

// writtenPath is the path of a stanza parsed in the root namespace, as written
// but for a leading slash.
func writtenPath(pc *PathRules) string {
	if pc.IsPrefix {
		return pc.Path + "*"
	}
	return pc.Path
}

// parsedPath is a path the classifier gives, parsed as a stanza's is. Such a
// path always parses: it is a path that did, less its role.
func parsedPath(path string) *PathRules {
	norm, isPrefix, wildcards, segments, err := normalizePathPattern(namespace.RootNamespace, path)
	if err != nil {
		return &PathRules{Path: path}
	}
	return &PathRules{Path: norm, IsPrefix: isPrefix, HasSegmentWildcards: wildcards, segments: segments}
}

// coversPath reports whether every request inner matches, outer matches too. A
// "+" of inner is covered by a "+" or a trailing "*" only.
func coversPath(outer, inner *PathRules) bool {
	text, glob := strings.CutSuffix(writtenPath(inner), "*")
	if glob && !strings.HasSuffix(writtenPath(outer), "*") {
		return false
	}
	return (&denyRule{stanza: outer}).matches(text)
}
