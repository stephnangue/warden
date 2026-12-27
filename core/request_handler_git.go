package core

import (
	"io"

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
// The body is put back whole. Only the head is held in memory, with what was
// parsed from it: the pack is neither read nor copied here. The head is
// githttp.MaxPushHeadSize at most.
//
// An error means that the client stopped sending, or was too slow
// (streamBodyBufferTimeout). The request must then end: it can't be judged.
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
	if len(r.Header["Content-Encoding"]) > 0 {
		req.GitPush = refusedGitPush(logical.GitPushParseKindEncoded, "the push has a Content-Encoding")
		return nil
	}
	if r.Body == nil {
		req.GitPush = refusedGitPush(logical.GitPushParseKindMalformed, "the push has no body")
		return nil
	}
	head, desc, err := githttp.ParsePushHead(r.Body, githttp.MaxPushHeadSize, canonical)
	if err != nil {
		return logical.ErrBadRequest("the push could not be read")
	}
	req.GitPush = desc
	r.Body = &pushBody{head: head, rest: r.Body}
	return nil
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
