package gitlab

import (
	"errors"
	"net/http"
	"strings"

	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

var (
	errMethodField   = errors.New("a form may not carry a _method field: send the request with the method itself")
	errUnlabeledBody = errors.New("a POST with a body needs a Content-Type")
)

// refuseMethodField refuses a POST GitLab would not read as policy did.
//
//   - A form's _method field names the method GitLab runs in place of POST.
//     The header that does the same is stripped
//     (logical.WardenRequestHeaders).
//   - A body with no Content-Type is JSON to core and a form to GitLab.
//
// It reads req.Data, which core filled from a form before policy. A _method in
// the URL or in a JSON body is an ordinary field to GitLab. Core does not parse
// a multipart body: checkForm refuses a _method there.
func refuseMethodField(req *logical.Request) (int, error) {
	r := req.HTTPRequest
	if r.Method != http.MethodPost {
		return 0, nil
	}
	label := r.Header.Get("Content-Type")
	if label == "" {
		if r.ContentLength != 0 {
			return http.StatusUnsupportedMediaType, errUnlabeledBody
		}
		return 0, nil
	}
	if logical.BodyMediaType(label) != "application/x-www-form-urlencoded" {
		return 0, nil
	}
	for k := range req.Data {
		if isMethodFieldName(k) {
			return http.StatusBadRequest, errMethodField
		}
	}
	return 0, nil
}

// checkForm refuses a multipart POST that carries a _method field, which GitLab
// reads there as in any other form, and, on a mount that blocks them, a form that
// carries a quick action (checkQuickActionPart). A file part named _method is
// refused too: no client sends one.
func checkForm(req *logical.Request, form *httpproxy.Form, state map[string]any) (int, error) {
	post := req.HTTPRequest.Method == http.MethodPost
	quickActions := blockQuickActions(state)
	if quickActions {
		// A PyPI upload sends the package's description as a part.
		api, _ := httpproxy.PathAfterGateway(req.HTTPRequest.URL.Path)
		quickActions = !storesContent(forwardedPath(req, api, state))
	}
	for _, part := range form.Parts {
		if post && isMethodFieldName(part.Name) {
			return http.StatusBadRequest, errMethodField
		}
		if quickActions {
			if status, err := checkQuickActionPart(part); err != nil {
				return status, err
			}
		}
	}
	return 0, nil
}

// isMethodFieldName reports whether GitLab reads a form field of this name as
// _method: it drops spaces before a field name and brackets around it.
func isMethodFieldName(name string) bool {
	return strings.Trim(name, " []") == "_method"
}
