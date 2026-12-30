package forgejo

import (
	"bytes"
	"io"
	"net/http"
	"strconv"

	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

const (
	// maxUnauthorizedBody is the most of a 401's body that is read, in bytes.
	maxUnauthorizedBody = 64 << 10

	// removedCredential stands where the credential was.
	removedCredential = "[removed by Warden]"

	// unreadUnauthorized replaces the body of a 401 that could not be checked.
	unreadUnauthorized = `{"message":"Forgejo refused the credential. Its answer could not be read, and is left out: see Forgejo's log."}` + "\n"
)

// sendsCredential reports whether r, as it goes to Forgejo, carries a
// credential. The first request of Git does not.
func sendsCredential(r *http.Request, _ map[string]any) bool {
	return r.Header.Get("Authorization") != ""
}

// removeCredential takes the credential Warden sent out of the body of a 401.
// Forgejo's API repeats the one it refuses in its message, and a JWT refused for
// a clock a second behind is accepted the next. The rest of the message is kept:
// it says which claim did not match.
//
// A body that can't be checked is replaced: one that is compressed, is too long
// or breaks off. Every other answer passes untouched and unread.
func removeCredential(resp *http.Response, _ httpproxy.RewriteContext) error {
	if resp.StatusCode != http.StatusUnauthorized || resp.Request.Method == http.MethodHead {
		return nil
	}
	secret := logical.StripBearer(resp.Request.Header.Get("Authorization"))
	if secret == "" {
		_, secret, _ = resp.Request.BasicAuth()
	}
	if secret == "" {
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUnauthorizedBody+1))
	_ = resp.Body.Close()
	if err != nil || len(body) > maxUnauthorizedBody || resp.Header.Get("Content-Encoding") != "" {
		body = []byte(unreadUnauthorized)
		resp.Header.Del("Content-Encoding")
		resp.Header.Set("Content-Type", "application/json")
	} else {
		body = bytes.ReplaceAll(body, []byte(secret), []byte(removedCredential))
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.TransferEncoding = nil
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}
