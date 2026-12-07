package gitlab

import (
	"errors"
	"net/http"
	"strings"

	"github.com/stephnangue/warden/logical"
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
// the URL or in a JSON body is an ordinary field to GitLab. A multipart body is
// not parsed by core and not checked here.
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
		// GitLab drops spaces before a field name and brackets around it.
		if strings.Trim(k, " []") == "_method" {
			return http.StatusBadRequest, errMethodField
		}
	}
	return 0, nil
}
