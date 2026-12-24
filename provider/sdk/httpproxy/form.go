package httpproxy

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stephnangue/warden/logical"
)

// Form is a multipart/form-data request body as the gateway read it: its parts,
// in order. The body the gateway forwards is written from the parts when they
// are read, so the upstream reads what the gateway read and nothing else.
type Form struct {
	Parts []FormPart

	// boundary, segs and size are the forwarded form: its boundary, its bytes
	// (each part's header block, then its content, then the closing boundary)
	// and their length.
	boundary string
	segs     [][]byte
	size     int64
}

// FormPart is one part of a Form.
type FormPart struct {
	// Name is the field name.
	Name string
	// FileName is the file name of a part that carries one; IsFile says
	// whether it does, as a browser sends an empty one for an unset file input.
	FileName string
	IsFile   bool
	// ContentType is the part's media type, with its charset when it gave
	// one, or "" when the part had no Content-Type.
	ContentType string
	// Content is the part's bytes, a slice of the buffered request body: read
	// it, never write it.
	Content []byte
}

const (
	// maxFormParts bounds the parts of one form.
	maxFormParts = 1000
	// maxFormPartHead bounds the header block of one part.
	maxFormPartHead = 8 << 10
	// formReadWindow bounds how long a client may take to send a form on a
	// mount without a timeout.
	formReadWindow = 60 * time.Second
)

// The refusals of a multipart body. Each says what the gateway takes.
var (
	errFormType     = errors.New("a multipart body must be multipart/form-data")
	errFormLabel    = errors.New("a multipart/form-data body needs one Content-Type with one boundary")
	errFormEncoding = errors.New("a multipart/form-data body may not carry a Content-Encoding")
	errFormTooLarge = errors.New("request body exceeds the gateway's maximum size")
	errFormSlow     = errors.New("request body was not received in time")
	errFormRead     = errors.New("request body could not be read")
	errFormFraming  = errors.New("request body is not multipart/form-data: it starts with its boundary line, parts are separated by CRLF and the boundary, and it ends with the closing boundary")
	errFormParts    = errors.New("a multipart/form-data body carries at most 1000 parts")
	errFormHead     = errors.New("a part's headers are one per line, unfolded, within 8 KiB")
	errFormDisp     = errors.New("a part needs one Content-Disposition: form-data with a name, and no parameter besides name and filename")
	errFormName     = errors.New("a field name is printable ASCII, not empty, with no quote, backslash, semicolon or part header")
	errFormFileName = errors.New("a file name is UTF-8, with no path, control character, percent escape such as %20, parameter or part header")
	errFormPartType = errors.New("a part's Content-Type is one media type, with a charset at most")
	errFormTransfer = errors.New("a part's Content-Transfer-Encoding may only be 7bit, 8bit or binary")
)

// bodyHeaders are the request headers that describe the bytes the client sent,
// which are not those forwarded: length, trailers and digests, in canonical form.
var bodyHeaders = []string{"Content-Length", "Trailer", "Content-Md5", "Digest", "Content-Digest", "Repr-Digest"}

// readForm reads the multipart body of req into a Form and, when the spec's
// CheckForm lets it through, puts the form written anew in its place: body,
// length and Content-Type. The status is the refusal's when err is not nil.
func (b *proxyBackend) readForm(req *logical.Request, state map[string]any, maxBody int64) (int, error) {
	r := req.HTTPRequest
	if r.ContentLength == 0 {
		return 0, nil
	}
	// Core cleared the connection's read deadline. A body not read yet gets the
	// request's own, the mount's timeout, before the first refusal: net/http
	// reads on what is left of a refused body before it sends the answer. A body
	// read whole clears it, or it would end a response that outlives it.
	_, buffered := req.BufferedBody()
	if !buffered {
		deadline, ok := r.Context().Deadline()
		if !ok {
			deadline = time.Now().Add(formReadWindow)
		}
		_ = logical.SetStreamReadDeadline(req.ResponseWriter, deadline)
	}
	boundary, status, err := formBoundary(r)
	if err != nil {
		return status, err
	}
	body, status, err := readFormBody(req, maxBody)
	if err != nil {
		return status, err
	}
	if !buffered {
		_ = logical.SetStreamReadDeadline(req.ResponseWriter, time.Time{})
	}
	if len(body) == 0 {
		r.Body, r.ContentLength, r.TransferEncoding = http.NoBody, 0, nil
		return 0, nil
	}
	form, err := parseForm(body, boundary, rand.Text())
	if err != nil {
		return http.StatusBadRequest, err
	}
	if status, err := b.spec.CheckForm(req, form, state); err != nil {
		return status, err
	}
	r.Body = io.NopCloser(form.body())
	r.ContentLength = form.size
	r.TransferEncoding = nil
	r.Trailer = nil
	for _, name := range bodyHeaders {
		delete(r.Header, name)
	}
	r.Header.Set("Content-Type", form.contentType())
	return 0, nil
}

// hasMultipartLabel reports whether any Content-Type value names a multipart
// type. Allocates nothing: it runs on every request of a spec that reads forms.
func hasMultipartLabel(h http.Header) bool {
	const prefix = "multipart/"
	for _, label := range h["Content-Type"] {
		label = strings.TrimLeft(label, " \t")
		if len(label) >= len(prefix) && strings.EqualFold(label[:len(prefix)], prefix) {
			return true
		}
	}
	return false
}

// formBoundary returns the boundary of a multipart/form-data request. The
// status is the refusal's when err is not nil.
func formBoundary(r *http.Request) (boundary string, status int, err error) {
	labels := r.Header["Content-Type"]
	if len(labels) != 1 || !logical.IsMediaTypeLabel(labels[0]) {
		return "", http.StatusBadRequest, errFormLabel
	}
	if logical.BodyMediaType(labels[0]) != "multipart/form-data" {
		return "", http.StatusUnsupportedMediaType, errFormType
	}
	if len(r.Header["Content-Encoding"]) != 0 {
		return "", http.StatusUnsupportedMediaType, errFormEncoding
	}
	_, params, perr := mime.ParseMediaType(labels[0])
	if perr != nil || params["boundary"] == "" {
		return "", http.StatusBadRequest, errFormLabel
	}
	return params["boundary"], 0, nil
}

// readFormBody returns the whole request body: the one core buffered, else
// read now under the gateway's cap, which the caller has put on r.Body.
func readFormBody(req *logical.Request, maxBody int64) ([]byte, int, error) {
	r := req.HTTPRequest
	if body, ok := req.BufferedBody(); ok {
		// Core buffers under its own cap, which may be above the gateway's.
		if int64(len(body)) > maxBody {
			return nil, http.StatusRequestEntityTooLarge, errFormTooLarge
		}
		return body, 0, nil
	}
	if r.Body == nil || r.Body == http.NoBody {
		return nil, 0, nil
	}
	if r.ContentLength > maxBody {
		return nil, http.StatusRequestEntityTooLarge, errFormTooLarge
	}
	var body []byte
	var err error
	if r.ContentLength > 0 {
		body = make([]byte, r.ContentLength) // one allocation, of the declared length
		_, err = io.ReadFull(r.Body, body)
	} else {
		body, err = io.ReadAll(r.Body) // pieces, joined once
	}
	var tooLarge *http.MaxBytesError
	switch {
	case err == nil:
		_ = r.Body.Close()
		return body, 0, nil
	case errors.As(err, &tooLarge):
		return nil, http.StatusRequestEntityTooLarge, errFormTooLarge
	case errors.Is(err, os.ErrDeadlineExceeded):
		return nil, http.StatusRequestTimeout, errFormSlow
	}
	return nil, http.StatusBadRequest, errFormRead
}

// parseForm reads body as multipart/form-data delimited by boundary, and writes
// the form to forward, delimited by fresh. It reads one framing only: the body
// starts with the boundary line, lines end in CRLF, and nothing but one CRLF
// follows the closing boundary. Part contents are slices of body.
func parseForm(body []byte, boundary, fresh string) (*Form, error) {
	delim := []byte("\r\n--" + boundary)
	if !bytes.HasPrefix(body, delim[2:]) {
		return nil, errFormFraming
	}
	f := &Form{boundary: fresh}
	rest := body[len(delim)-2:]
	for {
		if tail, closed := bytes.CutPrefix(rest, []byte("--")); closed {
			if len(tail) != 0 && !bytes.Equal(tail, []byte("\r\n")) {
				return nil, errFormFraming
			}
			break
		}
		if !bytes.HasPrefix(rest, []byte("\r\n")) {
			return nil, errFormFraming
		}
		if len(f.Parts) == maxFormParts {
			return nil, errFormParts
		}
		rest = rest[2:]
		// The header block ends at its first empty line; a part with no header
		// at all starts with it.
		headEnd := 0
		if !bytes.HasPrefix(rest, []byte("\r\n")) {
			i := bytes.Index(rest[:min(len(rest), maxFormPartHead)], []byte("\r\n\r\n"))
			if i < 0 {
				return nil, errFormHead
			}
			headEnd = i + 2
		}
		var part FormPart
		if err := part.readHead(string(rest[:headEnd])); err != nil {
			return nil, err
		}
		rest = rest[headEnd+2:]
		end := bytes.Index(rest, delim)
		// A boundary right after the blank line ends the part for some readers,
		// and is content for others.
		if end < 0 || bytes.HasPrefix(rest, delim[2:]) {
			return nil, errFormFraming
		}
		part.Content = rest[:end:end]
		rest = rest[end+len(delim):]

		f.write(part.head(fresh, len(f.Parts) == 0), part.Content)
		f.Parts = append(f.Parts, part)
	}
	closing := "--" + fresh + "--\r\n"
	if len(f.Parts) > 0 {
		closing = "\r\n" + closing
	}
	f.write([]byte(closing))
	return f, nil
}

// readHead reads a part's header block, each line ending in CRLF. It keeps
// Content-Disposition and Content-Type, takes an identity
// Content-Transfer-Encoding, and reads no other header: none is forwarded.
func (p *FormPart) readHead(head string) error {
	var disposition, partType string
	var hasDisposition, hasType, hasTransfer bool
	for head != "" {
		var line string
		line, head, _ = strings.Cut(head, "\r\n")
		name, value, ok := strings.Cut(line, ":")
		// No line holds a bare CR, a bare LF or a NUL, which readers of headers
		// end a line at. A name is visible ASCII, so no line is empty or folds
		// onto the one before, and names compare by ASCII case alone.
		if !ok || name == "" || strings.ContainsAny(line, "\r\n\x00") {
			return errFormHead
		}
		for i := 0; i < len(name); i++ {
			if name[i] <= ' ' || name[i] >= 0x7f {
				return errFormHead
			}
		}
		value = strings.Trim(value, " \t")
		switch {
		case strings.EqualFold(name, "Content-Disposition"):
			if hasDisposition {
				return errFormDisp
			}
			disposition, hasDisposition = value, true
		case strings.EqualFold(name, "Content-Type"):
			if hasType {
				return errFormPartType
			}
			partType, hasType = value, true
		case strings.EqualFold(name, "Content-Transfer-Encoding"):
			if hasTransfer {
				return errFormTransfer
			}
			hasTransfer = true
			switch strings.ToLower(value) {
			case "7bit", "8bit", "binary":
			default:
				return errFormTransfer
			}
		}
	}
	kind, params, err := mime.ParseMediaType(disposition)
	if err != nil || kind != "form-data" {
		return errFormDisp
	}
	for k := range params {
		if k != "name" && k != "filename" {
			return errFormDisp
		}
	}
	p.Name = params["name"]
	p.FileName, p.IsFile = params["filename"]
	// A file name in a charset Go does not decode is left out of params
	// without an error: the part would be forwarded as a field.
	if !p.IsFile && strings.Contains(strings.ToLower(disposition), "filename*") {
		return errFormDisp
	}
	if !fieldNameOK(p.Name) {
		return errFormName
	}
	if !fileNameOK(p.FileName) {
		return errFormFileName
	}
	if !hasType {
		return nil
	}
	mediaType, typeParams, err := mime.ParseMediaType(partType)
	if err != nil || !logical.IsMediaTypeLabel(partType) {
		return errFormPartType
	}
	p.ContentType = mediaType
	for k, v := range typeParams {
		if k != "charset" || !isToken(v) {
			return errFormPartType
		}
		p.ContentType += "; charset=" + v
	}
	return nil
}

// head returns the part's header block as forwarded: the delimiter line of
// boundary, Content-Disposition with the name first and the file name after,
// Content-Type when the part had one, and the blank line.
func (p *FormPart) head(boundary string, first bool) []byte {
	b := make([]byte, 0, len(boundary)+len(p.Name)+len(p.FileName)+len(p.ContentType)+96)
	if !first {
		b = append(b, "\r\n"...)
	}
	b = append(b, "--"...)
	b = append(b, boundary...)
	b = append(b, "\r\nContent-Disposition: form-data; name=\""...)
	b = append(b, p.Name...)
	b = append(b, '"')
	if p.IsFile {
		b = append(b, "; filename=\""...)
		// A quote is the one character of a file name written escaped:
		// fileNameOK takes no backslash.
		for i := 0; i < len(p.FileName); i++ {
			c := p.FileName[i]
			if c == '"' {
				b = append(b, '\\')
			}
			b = append(b, c)
		}
		b = append(b, '"')
	}
	if p.ContentType != "" {
		b = append(b, "\r\nContent-Type: "...)
		b = append(b, p.ContentType...)
	}
	return append(b, "\r\n\r\n"...)
}

// write appends segments to the forwarded form.
func (f *Form) write(segs ...[]byte) {
	for _, s := range segs {
		f.segs = append(f.segs, s)
		f.size += int64(len(s))
	}
}

// contentType returns the Content-Type of the forwarded form.
func (f *Form) contentType() string {
	return "multipart/form-data; boundary=" + f.boundary
}

// body returns a reader of the forwarded form, which reads part contents from
// the buffered request body without a copy.
func (f *Form) body() io.Reader {
	// Reading consumes the slice of segments, so it gets its own.
	segs := net.Buffers(slices.Clone(f.segs))
	return &segs
}

// fieldNameOK reports whether a field name is written between quotes as it
// is: not empty, printable ASCII, and free of what a reader of the header
// could end it at. A name outside ASCII has more than one spelling in a
// header, and readers do not agree on them.
func fieldNameOK(name string) bool {
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < ' ' || c >= 0x7f || c == '"' || c == '\\' || c == ';' {
			return false
		}
	}
	return name != "" && !holdsPartHeader(name)
}

// fileNameOK reports whether every reader takes a file name for the one the
// hook sees: UTF-8, free of control characters, of a slash or a backslash, as
// some readers keep only what follows the last one and unescape a backslash by
// their own rules, of a percent escape, which some decode, of a part header,
// and of a ";" followed by "name=", which a reader that does not honour the
// quotes would take for the field's name.
func fileNameOK(name string) bool {
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c < ' ' || c == 0x7f || c == '/' || c == '\\':
			return false
		case c == '%':
			if i+2 < len(name) && isHex(name[i+1]) && isHex(name[i+2]) {
				return false
			}
		case c == ';':
			rest := strings.TrimLeft(name[i+1:], " ")
			if len(rest) >= 5 && strings.EqualFold(rest[:5], "name=") {
				return false
			}
		}
	}
	return utf8.ValidString(name) && !holdsPartHeader(name)
}

// holdsPartHeader reports whether a name holds the text of a part header the
// gateway writes, such as "Content-Type:". Some readers look for a header
// anywhere in a part's header block, and would find it in the name.
func holdsPartHeader(name string) bool {
	if strings.IndexByte(name, ':') < 0 {
		return false
	}
	name = strings.ToLower(name)
	return strings.Contains(name, "content-type:") || strings.Contains(name, "content-disposition:")
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'f'
}

func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f || isTSpecial(c) {
			return false
		}
	}
	return s != ""
}

// isTSpecial reports whether c is one of RFC 2045's tspecials, the bytes a
// token may not hold.
func isTSpecial(c byte) bool {
	return strings.IndexByte(`()<>@,;:\"/[]?=`, c) >= 0
}
