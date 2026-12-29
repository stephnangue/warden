package githttp

import (
	"errors"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

const (
	// maxReasonSize is the most of a reason that is sent, in bytes.
	maxReasonSize = 1000

	reasonPrefix       = "Warden: "
	policyReasonPrefix = "Warden git policy: "

	// notApplied begins the reason of an update the policies allow, in a push they
	// refuse for another. The first refusal ends it: some clients print the reason
	// of one ref only. A push can repeat it for thousands of refs, so it is cut
	// shorter, to maxOtherReasonSize.
	notApplied         = "not applied because "
	maxOtherReasonSize = 300

	// askFirst ends the reason of a push that needs a credential and that git
	// can't send again with one (needsCredential).
	askFirst = ": git can't ask for a credential on a push this large, so run it with -c http.proactiveAuth=basic"
)

// RenderGatewayError answers a push that Warden refuses in the form git shows to
// its user: git drops the body of an error to a push, and prints its status
// alone. It is the httpproxy.ProviderSpec hook of that name.
//
// A push is up to three requests, and each has its own answer:
//
//   - info/refs keeps its status, with the reason as plain text;
//   - the push with no update, sent before a large one, gets an empty 200: git
//     then sends the real one, which is judged again from the start;
//   - the push gets a 200 whose status report refuses every ref, each with its
//     reason.
//
// nil keeps Warden's own answer. That is for a request that is no push, for a
// failure that is not a refusal, for a 401 to a push that git can send again,
// since its challenge is what makes git ask for a credential, and for a push that
// can't be answered by a report: its head could not be read, its client reads no
// report, or a ref is too long for one.
func RenderGatewayError(r *http.Request, f *logical.GatewayFailure) *logical.Response {
	push := httpproxy.GitPushOf(r)
	if push == nil {
		if (f.Class != logical.GatewayFailureDenied && f.Class != logical.GatewayFailureAuth) || !isPushDiscovery(r) {
			return nil
		}
		return &logical.Response{
			StatusCode: f.Status,
			Headers:    http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
			Body:       []byte(refusalReason(f, "") + "\n"),
		}
	}

	if (f.Class != logical.GatewayFailureDenied && !needsCredential(push, f)) || push.ParseErr != nil {
		return nil
	}
	body := []byte{}
	if len(push.Updates) > 0 {
		var ok bool
		if body, ok = PushStatusReport(push, refusalReasons(push, f)); !ok {
			return nil
		}
	}
	return &logical.Response{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":  {"application/x-git-receive-pack-result"},
			"Cache-Control": {"no-cache"},
		},
		Body: body,
	}
}

// needsCredential reports whether f is a 401 that git can do nothing about: the
// caller is known and a credential is still missing, a user's, for a push git
// sent without its length. git reads such a push as it sends it, so it can't send
// it again. It asks for a credential on the push with no update it sent before,
// which names no ref a policy could ask one for.
func needsCredential(push *logical.GitPushDescriptor, f *logical.GatewayFailure) bool {
	return f.Class == logical.GatewayFailureAuth && f.Authenticated && push.Unsized && len(push.Updates) > 0
}

// isPushDiscovery reports whether r is the request a push begins with, which asks
// for the refs of the repository.
func isPushDiscovery(r *http.Request) bool {
	return r.Method == http.MethodGet &&
		strings.HasSuffix(r.URL.Path, ".git/info/refs") &&
		IsSmartHTTPPath(pathAfterGateway(r.URL.Path)) &&
		r.URL.Query().Get("service") == "git-receive-pack"
}

// refusalReasons is the reason of each update of push, which f refuses whole.
func refusalReasons(push *logical.GitPushDescriptor, f *logical.GatewayFailure) []string {
	reasons := make([]string, len(push.Updates))
	var refusal logical.GitPushRefusal
	if !errors.As(f.Err, &refusal) {
		advice := ""
		if f.Class == logical.GatewayFailureAuth {
			advice = askFirst
		}
		reason := refusalReason(f, advice)
		for i := range reasons {
			reasons[i] = reason
		}
		return reasons
	}

	first := ""
	for i := range push.Updates {
		if d := refusal.GitRefDenyDescription(i, &push.Updates[i]); d != "" {
			reasons[i] = reasonLine(policyReasonPrefix+d, maxReasonSize)
			if first == "" {
				first = d
			}
		}
	}
	others := notApplied + first
	if first == "" {
		others = refusal.GitDenyDescription() // a push option was refused
	}
	others = reasonLine(policyReasonPrefix+others, maxOtherReasonSize)
	for i := range reasons {
		if reasons[i] == "" {
			reasons[i] = others
		}
	}
	return reasons
}

// refusalReason is the text of Warden's own answer for f, on one line, with what
// it leaves out, then advice.
func refusalReason(f *logical.GatewayFailure, advice string) string {
	denied := ": this role's policies don't allow this push"
	if !f.Authenticated {
		denied = ": Warden did not accept this credential"
	}
	messages := logical.ErrorMessages(f.Err)
	for i, m := range messages {
		if m == sdklogical.ErrPermissionDenied.Error() {
			messages[i] += denied
		}
	}
	return reasonLine(reasonPrefix+strings.Join(messages, "; ")+advice, maxReasonSize)
}

// reasonLine is s as one line that a terminal can print, cut to size bytes.
// strings.Map makes it valid UTF-8 too.
func reasonLine(s string, size int) string {
	s = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return ' '
		}
		return c
	}, s)
	if len(s) <= size {
		return s
	}
	const more = "..."
	end := size - len(more)
	for !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + more
}
