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

	// notApplied is the reason of an update the policies allow, in a push they
	// refuse for another.
	notApplied = "not applied: another ref in this push was refused"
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
// failure that is not a refusal, for a 401 to a push, whose challenge is what
// makes git ask for a credential, and for a push that can't be answered by a
// report: its head could not be read, its client reads no report, or a ref is
// too long for one.
func RenderGatewayError(r *http.Request, f *logical.GatewayFailure) *logical.Response {
	push := httpproxy.GitPushOf(r)
	if push == nil {
		if (f.Class != logical.GatewayFailureDenied && f.Class != logical.GatewayFailureAuth) || !isPushDiscovery(r) {
			return nil
		}
		return &logical.Response{
			StatusCode: f.Status,
			Headers:    http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
			Body:       []byte(refusalReason(f.Err) + "\n"),
		}
	}

	if f.Class != logical.GatewayFailureDenied || push.ParseErr != nil {
		return nil
	}
	body := []byte{}
	if len(push.Updates) > 0 {
		var ok bool
		if body, ok = PushStatusReport(push, refusalReasons(push, f.Err)); !ok {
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

// isPushDiscovery reports whether r is the request a push begins with, which asks
// for the refs of the repository.
func isPushDiscovery(r *http.Request) bool {
	return r.Method == http.MethodGet &&
		strings.HasSuffix(r.URL.Path, ".git/info/refs") &&
		IsSmartHTTPPath(pathAfterGateway(r.URL.Path)) &&
		r.URL.Query().Get("service") == "git-receive-pack"
}

// refusalReasons is the reason of each update of push, which err refuses whole.
func refusalReasons(push *logical.GitPushDescriptor, err error) []string {
	reasons := make([]string, len(push.Updates))
	var refusal logical.GitPushRefusal
	if !errors.As(err, &refusal) {
		reason := refusalReason(err)
		for i := range reasons {
			reasons[i] = reason
		}
		return reasons
	}

	refused := false
	for i := range push.Updates {
		if d := refusal.GitRefDenyDescription(i, &push.Updates[i]); d != "" {
			reasons[i] = reasonLine(policyReasonPrefix + d)
			refused = true
		}
	}
	others := notApplied
	if !refused {
		others = refusal.GitDenyDescription() // a push option was refused
	}
	others = reasonLine(policyReasonPrefix + others)
	for i := range reasons {
		if reasons[i] == "" {
			reasons[i] = others
		}
	}
	return reasons
}

// refusalReason is the text of Warden's own answer for err, on one line.
func refusalReason(err error) string {
	messages := logical.ErrorMessages(err)
	for i, m := range messages {
		if m == sdklogical.ErrPermissionDenied.Error() {
			messages[i] += ": this role's policies don't allow this push"
		}
	}
	return reasonLine(reasonPrefix + strings.Join(messages, "; "))
}

// reasonLine is s as one line that a terminal can print, cut to maxReasonSize.
// strings.Map makes it valid UTF-8 too.
func reasonLine(s string) string {
	s = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return ' '
		}
		return c
	}, s)
	if len(s) <= maxReasonSize {
		return s
	}
	const more = "..."
	end := maxReasonSize - len(more)
	for !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + more
}
