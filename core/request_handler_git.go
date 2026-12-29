package core

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"

	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/githttp"
)

// extractGitPush reads the head of a git push into req.GitPush, before policy is
// asked. Three things can come of it:
//
//   - nil: the backend carries no pushes, or this request is not one;
//   - a ParseErr: the push could not be read, and is refused whatever the
//     policies say;
//   - updates, or none for the push git sends before a large one.
//
// The body is put back whole, without its gzip if it had one. Only the head is
// held in memory, with what was parsed from it: the pack is neither read nor
// copied here. The head is githttp.MaxPushHeadSize at most.
//
// An error means that the client stopped sending, was too slow
// (streamBodyBufferTimeout), or sent a gzip that can't be read. The request must
// then end: it can't be judged.
func extractGitPush(req *logical.Request, backend logical.Backend) error {
	enforced, ok := backend.(logical.GitPushEnforced)
	if !ok || req.HTTPRequest == nil {
		return nil
	}
	canonical, push := enforced.GitPush(req.HTTPRequest)
	if !push {
		return nil
	}

	r := req.HTTPRequest
	encoding := r.Header["Content-Encoding"]
	if len(encoding) > 1 || len(encoding) == 1 && !strings.EqualFold(encoding[0], "gzip") {
		req.GitPush = refusedGitPush(logical.GitPushParseKindEncoded, "the push has a Content-Encoding other than gzip")
		return nil
	}
	if r.Body == nil {
		req.GitPush = refusedGitPush(logical.GitPushParseKindMalformed, "the push has no body")
		return nil
	}
	unsized := r.ContentLength < 0
	if len(encoding) == 1 {
		gunzipPush(r)
	}
	head, desc, err := githttp.ParsePushHead(r.Body, githttp.MaxPushHeadSize, canonical)
	if err != nil {
		return logical.ErrBadRequest("the push could not be read")
	}
	desc.Unsized = unsized
	req.GitPush = desc
	r.Body = &pushBody{head: head, rest: r.Body}
	return nil
}

// gzipAhead is how many bytes of a gzipped push may be read beyond two for each
// byte they held. gzip makes nothing twice as large, but one that holds next to
// nothing can be endless. A limit on the bytes held is then one on those sent.
const gzipAhead = 64 << 10

// gunzipPush makes the body of r the push that its gzip holds, and the request
// one that was never encoded: what policy judges is then what the host is sent.
// JGit gzips a push that fits in its buffer; git does not.
func gunzipPush(r *http.Request) {
	r.Body = &gzippedBody{sent: boundedReader{r: r.Body, left: gzipAhead}, body: r.Body}
	r.ContentLength = -1
	delete(r.Header, "Content-Encoding")
	delete(r.Header, "Content-Length")
}

// gzippedBody reads what a gzipped body holds.
type gzippedBody struct {
	sent boundedReader // the body as it was sent
	zip  *gzip.Reader  // nil until the first Read
	err  error         // of opening zip
	body io.ReadCloser
}

func (b *gzippedBody) Read(p []byte) (int, error) {
	if b.zip == nil && b.err == nil {
		b.zip, b.err = gzip.NewReader(&b.sent)
	}
	if b.err != nil {
		return 0, b.err
	}
	n, err := b.zip.Read(p)
	b.sent.left += 2 * int64(n)
	return n, err
}

func (b *gzippedBody) Close() error { return b.body.Close() }

// Encoded implements logical.EncodedBody.
func (b *gzippedBody) Encoded() io.Reader { return b.body }

// boundedReader reads at most left bytes of r, then says that the push is too
// large.
type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, &logical.GitPushParseError{Kind: logical.GitPushParseKindTooLarge, Msg: "the push is too large for what it holds"}
	}
	n, err := b.r.Read(p[:min(int64(len(p)), b.left)])
	b.left -= int64(n)
	return n, err
}

func refusedGitPush(kind, msg string) *logical.GitPushDescriptor {
	return &logical.GitPushDescriptor{ParseErr: &logical.GitPushParseError{Kind: kind, Msg: msg}}
}

// gitPushMovesRefs reports whether req is a push that policy must judge: one with
// an update, or one that could not be read. The push git sends before a large one
// has neither.
func gitPushMovesRefs(req *logical.Request) bool {
	return req.GitPush != nil && (req.GitPush.ParseErr != nil || len(req.GitPush.Updates) > 0)
}

// pushBody is the body of a push whose head was read: the head, then the rest.
type pushBody struct {
	head []byte
	rest io.ReadCloser
}

func (b *pushBody) Read(p []byte) (int, error) {
	if len(b.head) == 0 {
		return b.rest.Read(p)
	}
	n := copy(p, b.head)
	if b.head = b.head[n:]; len(b.head) == 0 {
		b.head = nil // the pack can take minutes: don't hold the head for it
	}
	return n, nil
}

func (b *pushBody) Close() error { return b.rest.Close() }

// Encoded implements logical.EncodedBody. A push that was not gzipped is its own
// encoded form.
func (b *pushBody) Encoded() io.Reader {
	if e, ok := b.rest.(logical.EncodedBody); ok {
		return e.Encoded()
	}
	return b
}
