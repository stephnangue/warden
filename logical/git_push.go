// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package logical

import (
	"io"
	"net/http"
)

// GitPushEnforced is implemented by a streaming backend that carries git pushes.
// Core reads the head of each push before policy is asked, so that git policies
// can judge it.
type GitPushEnforced interface {
	// GitPush reports whether r is a push the backend would forward as one.
	// canonical then maps a push option to the name and value the host reads; nil
	// takes the text around the option's first "=". It is asked of every request
	// to the backend, before authentication, and must not read the body.
	GitPush(r *http.Request) (canonical func(option string) (name, value string, ok bool), push bool)
}

// EncodedBody is a request body that is decoded as it is read. Encoded is what
// is left of it as it was sent, for a reader that only throws it away.
type EncodedBody interface {
	Encoded() io.Reader
}

// GitPushDescriptor is what the head of a git push says: the refs it moves and
// the options it carries. The pack that follows the head is not part of it.
//
// ParseErr non-nil means the head could not be read, and every other field is
// then unspecified. With ParseErr nil, Updates may be empty: git sends a push
// with no update before a large one, to test its credentials.
//
// It is built, judged and read by the goroutine of one request.
type GitPushDescriptor struct {
	// Updates are the ref updates, in the order the push lists them.
	Updates []GitRefUpdate

	// Options are the options of "git push -o", in order. A host that does not
	// take push options ignores them, or refuses the push.
	Options []GitPushOption

	// Signed reports that the updates came in a push certificate. Nothing here
	// checks its signature: that is the host's to do.
	Signed bool

	// ReportStatus reports that the client reads a status report, and SideBand
	// that it reads one wrapped in the side-band-64k framing.
	ReportStatus bool
	SideBand     bool

	// Unsized reports that the client sent the push without its length, as git
	// does for a large one, which it can't send again.
	Unsized bool

	ParseErr *GitPushParseError

	// Decision is what the git policies answered, set each time policy judges the
	// push. Nil for root, when the rest of policy refused the push, and when no git
	// policy is in scope; but a push that could not be read is denied without one.
	Decision *GitDecision
}

// GitRefAction is what a ref update does to its ref.
type GitRefAction string

const (
	GitRefActionCreate GitRefAction = "create"
	GitRefActionUpdate GitRefAction = "update"
	GitRefActionDelete GitRefAction = "delete"
)

// GitRefUpdate is one ref a push moves. Ref is the full name
// ("refs/heads/main"), compared with its case as git does. Old and New are the
// object ids, 40 or 64 lower-case hex digits: Old is all zeros for a create, New
// for a delete.
type GitRefUpdate struct {
	Ref    string
	Old    string
	New    string
	Action GitRefAction
}

// GitPushOption is one push option under the name its host reads it by, so that
// two spellings the host takes for one option are one name here.
//
// Known is false for an option the host would not recognise. Name is then the
// text before its "=", and Value is empty.
//
// Value can hold a secret (a CI variable): never log it, audit it, or return it
// to the client.
type GitPushOption struct {
	Name  string
	Value string
	Known bool
}

// String is the option's name, so that printing one does not print its value.
func (o GitPushOption) String() string { return o.Name }

// GitPushParseError says why the head of a push could not be read. Kind is one
// of the GitPushParseKind* constants. Msg is a fixed text: it never holds bytes
// of the push.
type GitPushParseError struct {
	Kind string
	Msg  string
}

func (e *GitPushParseError) Error() string { return e.Msg }

const (
	// GitPushParseKindMalformed is a head stock git does not send.
	GitPushParseKindMalformed = "malformed_push"

	// GitPushParseKindTooLarge is a head over the size Warden reads.
	GitPushParseKindTooLarge = "push_head_too_large"

	// GitPushParseKindEncoded is a push whose body has a Content-Encoding that is
	// not decoded here: the host may decode it, and would then run another push
	// than the one read here. gzip, which JGit uses, is decoded.
	GitPushParseKindEncoded = "encoded_body"
)

// GitDecision is what git policies answered to a push. One refused update or
// option refuses the whole push, and the decision then names the refusal that
// says the most. On an allow it names the rule that allowed the first update.
type GitDecision struct {
	// Decision is "allow" or "deny".
	Decision string `json:"decision"`

	// RuleType says what decided: a GitPushParseKind*, or one of the git rule
	// types of the policy engine.
	RuleType string `json:"rule_type"`

	// PolicyName is the policy that decided. For an update or an option that no
	// rule allows it is the first of the policies that could have. Empty when
	// none could, for a head that could not be read, and for a push that moves
	// nothing.
	PolicyName string `json:"policy_name,omitempty"`

	// MatchedRule is the rule that decided, as the policy writes it:
	// branch "agent/*", or the pattern of a push option. Empty when no rule
	// matched.
	MatchedRule string `json:"matched_rule,omitempty"`

	// Ref and Action are the update that decided. Empty when a push option did,
	// or the push has no update.
	Ref    string       `json:"ref,omitempty"`
	Action GitRefAction `json:"action,omitempty"`

	// PushOption is the name of the option that decided, never its value.
	PushOption string `json:"push_option,omitempty"`

	// Condition is the outcome of the condition of the rule that decided, nil
	// when it has none.
	Condition *ConditionResult `json:"condition,omitempty"`

	// Updates says what was decided for each update of the push, in its order.
	// Nil for a head that could not be read. An update allowed here did not
	// happen if the push was refused.
	Updates []GitRefDecision `json:"-"`

	// RefusedOption is the push option that was refused, the one PushOption names
	// when an option decided. It is set when an update decided too: every update
	// would be refused again with that option.
	RefusedOption GitOptionRefusal `json:"-"`
}

// GitOptionRefusal names a push option that git policies refused, and says why
// as GitDecision does. Zero for none.
type GitOptionRefusal struct {
	Name     string
	RuleType string
}

// GitRefDecision is what git policies answered to one update of a push. Its
// fields read as those of GitDecision, but PolicyName is empty when no rule
// matched.
type GitRefDecision struct {
	Decision    string
	RuleType    string
	PolicyName  string
	MatchedRule string
}
