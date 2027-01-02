// Package sigv4 provides reusable AWS Signature Version 4 utilities for
// providers that proxy S3-compatible storage APIs (AWS, Scaleway, Cloudflare R2, OVH).
package sigv4

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/go-chi/chi/middleware"
	"github.com/stephnangue/warden/helper/copybuf"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/provider/sdk/upstream"
)

var (
	// AuthRegex parses the SigV4 Authorization header into access_key_id, date, region, service.
	// The region and service are the client's, and gateways build the
	// upstream host from them, so they are held to letters, digits and
	// hyphens: anything else ('.', '#', '@', ':', '?') could move the
	// request to a host of the client's choosing. Every AWS region and
	// signing name fits (IoTSecuredTunneling is the one with capitals), as
	// do the regions of the S3-compatible stores.
	AuthRegex = regexp.MustCompile(`AWS4-HMAC-SHA256 Credential=([^/]+)/([^/]+)/([A-Za-z0-9-]+)/([A-Za-z0-9-]+)/aws4_request`)

	// SignRegex extracts the hex signature value.
	SignRegex = regexp.MustCompile(`Signature=([a-f0-9]+)`)

	// SignedHeadersRegex extracts the semicolon-delimited signed headers list.
	SignedHeadersRegex = regexp.MustCompile(`SignedHeaders=([^,]+)`)
)

// IsSigV4Request returns true if the request carries an AWS SigV4 Authorization header.
func IsSigV4Request(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256")
}

// ExtractFromAuthHeader parses service, region, and access key from a SigV4 Authorization header.
func ExtractFromAuthHeader(authHeader string) (service, region, accessKeyID string, err error) {
	if authHeader == "" {
		return "", "", "", fmt.Errorf("empty authorization header")
	}
	matches := AuthRegex.FindStringSubmatch(authHeader)
	if len(matches) != 5 {
		return "", "", "", fmt.Errorf("invalid authorization header format")
	}
	return matches[4], matches[3], matches[1], nil
}

// ExtractAccessKeyID extracts the Access Key ID from a SigV4 Authorization header.
func ExtractAccessKeyID(authHeader string) string {
	const prefix = "Credential="
	idx := strings.Index(authHeader, prefix)
	if idx == -1 {
		return ""
	}
	start := idx + len(prefix)
	if start >= len(authHeader) {
		return ""
	}
	end := strings.IndexByte(authHeader[start:], '/')
	if end == -1 {
		return ""
	}
	return authHeader[start : start+end]
}

// ComputePayloadHash computes the SHA256 hash of the payload.
func ComputePayloadHash(body []byte) string {
	h := sha256.New()
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// ParseAWSDate parses the AWS date format (YYYYMMDDTHHMMSSZ).
func ParseAWSDate(dateStr string) (time.Time, error) {
	return time.Parse("20060102T150405Z", dateStr)
}

// ReadRequestBody reads and buffers the request body, enforcing maxSize.
func ReadRequestBody(r *http.Request, maxSize int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	reader := io.Reader(r.Body)
	if maxSize > 0 {
		reader = io.LimitReader(r.Body, maxSize)
	}
	bodyBytes, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	r.Body.Close()
	if maxSize > 0 && int64(len(bodyBytes)) >= maxSize {
		return nil, fmt.Errorf("request body exceeds maximum size of %d bytes", maxSize)
	}
	return bodyBytes, nil
}

// RestoreRequestBody sets the request body back to the given bytes.
func RestoreRequestBody(r *http.Request, bodyBytes []byte) {
	if len(bodyBytes) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		r.ContentLength = int64(len(bodyBytes))
	} else {
		r.Body = nil
		r.ContentLength = 0
	}
}

// NormalizeRequest prepares a request for re-signing by decoding aws-chunked
// bodies, stripping trailer-related headers, and removing hop-by-hop/proxy
// headers that would break the signature. It returns the body to forward, which
// shares bodyBytes' memory.
//
// It fails when the body is declared aws-chunked and does not decode. The
// request and bodyBytes are then as they arrived, the reason is logged, and the
// caller answers 400 without forwarding: the encoding's framing would otherwise
// be taken for data.
func NormalizeRequest(log *logger.GatedLogger, r *http.Request, bodyBytes []byte) ([]byte, error) {
	// Decode aws-chunked body
	if IsAWSChunked(r) {
		decoded, err := DecodeAWSChunkedBody(bodyBytes, r.Header.Get("X-Amz-Decoded-Content-Length"))
		if err != nil {
			log.Warn("refused an aws-chunked body that does not decode",
				logger.Err(err),
				logger.Int("body_bytes", len(bodyBytes)),
				logger.String("request_id", middleware.GetReqID(r.Context())),
			)
			return nil, fmt.Errorf("aws-chunked body does not decode: %w", err)
		}
		bodyBytes = decoded
		RemoveAWSChunkedEncoding(r)
		r.Header.Del("X-Amz-Decoded-Content-Length")
		r.Header.Del("X-Amz-Content-Sha256")
		r.Header.Del("Accept-Encoding")
		r.Header.Del("Content-Length")
		r.Header.Del("Expect")
	}

	// Strip trailing-checksum headers when X-Amz-Trailer is present.
	if r.Header.Get("X-Amz-Trailer") != "" {
		r.Header.Del("X-Amz-Trailer")
		r.Header.Del("X-Amz-Sdk-Checksum-Algorithm")
		r.Header.Del("X-Amz-Checksum-Algorithm")
		for key := range r.Header {
			if strings.HasPrefix(strings.ToLower(key), "x-amz-checksum-") {
				r.Header.Del(key)
			}
		}
	}

	// The hop-by-hop headers, and every header a Connection line names.
	upstream.StripHopByHop(r.Header)

	// Remove proxy-specific headers
	removedHeaders := []string{}
	for _, h := range []string{
		"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
		"X-Forwarded-Port", "X-Real-Ip", "Forwarded",
	} {
		if r.Header.Get(h) != "" {
			removedHeaders = append(removedHeaders, h)
			r.Header.Del(h)
		}
	}

	if len(removedHeaders) > 0 {
		log.Trace("headers removed during normalization",
			logger.Any("removed_headers", removedHeaders),
			logger.String("request_id", middleware.GetReqID(r.Context())),
		)
	}

	return bodyBytes, nil
}

// ResignRequest re-signs the request with the given credentials.
// The request must already be normalized via NormalizeRequest.
func ResignRequest(
	ctx context.Context,
	signer *v4.Signer,
	r *http.Request,
	creds aws.Credentials,
	service, region string,
	bodyBytes []byte,
) error {
	payloadHash := ComputePayloadHash(bodyBytes)
	r.Header.Set("X-Amz-Content-Sha256", payloadHash)

	signingTime := time.Now()
	if amzDate := r.Header.Get("X-Amz-Date"); amzDate != "" {
		if t, err := ParseAWSDate(amzDate); err == nil {
			signingTime = t
		}
	}

	r.Header.Del("Authorization")
	RestoreRequestBody(r, bodyBytes)

	if err := signer.SignHTTP(ctx, creds, r, payloadHash, service, region, signingTime); err != nil {
		return fmt.Errorf("failed to sign request: %w", err)
	}
	return nil
}

// VerifyIncomingSignature verifies the AWS Signature V4 of the incoming request.
// It accepts signer options rather than a signer instance because the v4.Signer
// caches derived signing keys — reusing a signer across different credentials
// produces incorrect results. A fresh signer is created per verification call.
func VerifyIncomingSignature(
	log *logger.GatedLogger,
	signerOpts []func(*v4.SignerOptions),
	r *http.Request,
	bodyBytes []byte,
	creds aws.Credentials,
	service, region string,
) (bool, error) {
	// Extract the provided signature
	authHeader := r.Header.Get("Authorization")
	signMatches := SignRegex.FindStringSubmatch(authHeader)
	if len(signMatches) != 2 {
		return false, fmt.Errorf("signature not found in authorization header")
	}
	providedSignature := signMatches[1]

	// Extract the signed headers list
	signedHeadersMatches := SignedHeadersRegex.FindStringSubmatch(authHeader)
	if len(signedHeadersMatches) != 2 {
		return false, fmt.Errorf("signed headers not found in authorization header")
	}
	signedHeadersList := strings.Split(signedHeadersMatches[1], ";")

	// Get the signing time
	amzDate := r.Header.Get("X-Amz-Date")
	if amzDate == "" {
		amzDate = r.Header.Get("Date")
	}
	if amzDate == "" {
		return false, fmt.Errorf("no date header found")
	}
	signingTime, err := ParseAWSDate(amzDate)
	if err != nil {
		return false, fmt.Errorf("invalid date format: %w", err)
	}

	// Replay protection
	if time.Since(signingTime) > 15*time.Minute {
		return false, fmt.Errorf("signature expired: signed at %s", signingTime.Format(time.RFC3339))
	}

	// Clone the request for verification
	testReq := r.Clone(r.Context())

	log.Trace("Signature Verification Debug",
		logger.String("method", testReq.Method),
		logger.String("url", testReq.URL.String()),
		logger.String("host", testReq.Host),
		logger.String("path", testReq.URL.Path),
		logger.String("rawPath", testReq.URL.RawPath),
		logger.String("escapedPath", testReq.URL.EscapedPath()),
		logger.String("rawQuery", testReq.URL.RawQuery),
		logger.String("signingTime", signingTime.Format(time.RFC3339)),
		logger.String("service", service),
		logger.String("region", region),
		logger.Any("signedHeaders", signedHeadersList),
		logger.String("request_id", middleware.GetReqID(r.Context())),
	)

	// Build a new header map containing only the headers the client signed.
	newHeaders := make(http.Header)
	contentLengthSigned := false
	for _, signedHeader := range signedHeadersList {
		signedHeaderLower := strings.ToLower(strings.TrimSpace(signedHeader))

		if signedHeaderLower == "authorization" {
			continue
		}
		if signedHeaderLower == "content-length" {
			contentLengthSigned = true
		}
		if signedHeaderLower == "host" {
			testReq.Host = r.Host
			testReq.URL.Host = r.Host
			continue
		}

		for originalHeaderKey, originalHeaderValues := range r.Header {
			if strings.ToLower(originalHeaderKey) == signedHeaderLower {
				canonicalKey := http.CanonicalHeaderKey(signedHeader)
				newHeaders[canonicalKey] = originalHeaderValues
				break
			}
		}

		if newHeaders.Get(signedHeader) == "" && signedHeaderLower != "host" {
			log.Warn("signed header not found in request",
				logger.String("header", signedHeader),
				logger.String("request_id", middleware.GetReqID(r.Context())),
			)
		}
	}
	testReq.Header = newHeaders

	// Restore body in the cloned request
	if len(bodyBytes) > 0 {
		testReq.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	}

	if contentLengthSigned {
		testReq.ContentLength = int64(len(bodyBytes))
	} else {
		testReq.ContentLength = -1
	}

	// Determine payload hash for signature verification
	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		payloadHash = ComputePayloadHash(bodyBytes)
	}

	// Create a fresh signer to avoid key caching from prior calls with
	// different credentials. v4.NewSigner is cheap (struct allocation only).
	verifySigner := v4.NewSigner(signerOpts...)
	err = verifySigner.SignHTTP(r.Context(), creds, testReq, payloadHash, service, region, signingTime)
	if err != nil {
		return false, fmt.Errorf("failed to sign request for signature verification: %w", err)
	}

	// Extract calculated signature
	calculatedAuth := testReq.Header.Get("Authorization")
	calculatedMatches := SignRegex.FindStringSubmatch(calculatedAuth)
	if len(calculatedMatches) != 2 {
		return false, fmt.Errorf("failed to extract calculated signature")
	}
	calculatedSignature := calculatedMatches[1]

	// Constant-time comparison
	match := subtle.ConstantTimeCompare([]byte(providedSignature), []byte(calculatedSignature)) == 1

	log.Trace("Signature comparison",
		logger.String("provided", providedSignature),
		logger.String("calculated", calculatedSignature),
		logger.String("originalAuth", authHeader),
		logger.String("calculatedAuth", calculatedAuth),
		logger.String("request_id", middleware.GetReqID(r.Context())),
	)

	if !match {
		log.Warn("signature mismatch",
			logger.String("provided", providedSignature),
			logger.String("calculated", calculatedSignature),
			logger.String("request_id", middleware.GetReqID(r.Context())),
		)
	}

	return match, nil
}

// IsAWSChunked reports whether the request body is aws-chunked: Content-Encoding
// names it, on any of its lines and in any case, or X-Amz-Content-Sha256
// declares a chunked payload, which some clients send without the encoding. A
// signed event stream (STREAMING-AWS4-HMAC-SHA256-EVENTS) has another framing
// and is not one.
func IsAWSChunked(r *http.Request) bool {
	for _, line := range r.Header.Values("Content-Encoding") {
		for _, encoding := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(encoding), "aws-chunked") {
				return true
			}
		}
	}
	payload := r.Header.Get("X-Amz-Content-Sha256")
	return strings.HasPrefix(payload, "STREAMING-") && strings.Contains(payload, "-PAYLOAD")
}

// DecodeAWSChunkedBody decodes an aws-chunked body in place: the result shares
// data's memory, and data must not be used afterwards.
//
// All of data must be the encoding: chunks, the zero-size chunk that ends them,
// and the trailer. declaredLength is the request's X-Amz-Decoded-Content-Length;
// unless empty, it must be the length of the result. Anything else is an error,
// and data is then unchanged. An empty body decodes to an empty one.
func DecodeAWSChunkedBody(data []byte, declaredLength string) ([]byte, error) {
	// The first pass only checks, so that a refused body is left as it was.
	n, err := walkAWSChunked(data, false)
	if err != nil {
		return nil, err
	}
	if declaredLength != "" {
		if declared, err := strconv.ParseInt(declaredLength, 10, 64); err != nil || declared != int64(n) {
			return nil, fmt.Errorf("decodes to %d bytes, X-Amz-Decoded-Content-Length is %.20q", n, declaredLength)
		}
	}
	if _, err := walkAWSChunked(data, true); err != nil {
		return nil, err
	}
	return data[:n], nil
}

// walkAWSChunked checks that data is an aws-chunked body and returns its decoded
// length. With compact set, it also moves the chunks' data together at the start
// of data. A chunk has no size limit of its own: some clients send the whole
// body as one. It has to fit in what is left of data.
func walkAWSChunked(data []byte, compact bool) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	pos, decoded := 0, 0
	for {
		eol := bytes.Index(data[pos:], crlf)
		if eol < 0 {
			return 0, errors.New("the body ends before the zero-size chunk")
		}
		// A signature may follow the size: "<size>;chunk-signature=<hex>".
		field, _, _ := bytes.Cut(data[pos:pos+eol], []byte{';'})
		size, ok := parseChunkSize(field)
		if !ok {
			return 0, fmt.Errorf("invalid chunk size %.20q", field)
		}
		pos += eol + len(crlf)
		if size == 0 {
			return decoded, checkAWSChunkedTrailer(data[pos:])
		}
		if size > int64(len(data)-pos-len(crlf)) {
			return 0, fmt.Errorf("a chunk of %d bytes does not fit in the %d left", size, len(data)-pos)
		}
		end := pos + int(size)
		if !bytes.HasPrefix(data[end:], crlf) {
			return 0, errors.New("a chunk's data is not followed by CRLF")
		}
		if compact {
			copy(data[decoded:], data[pos:end])
		}
		decoded += int(size)
		pos = end + len(crlf)
	}
}

var crlf = []byte("\r\n")

// parseChunkSize reads a chunk size: hex digits only, few enough not to
// overflow.
func parseChunkSize(field []byte) (int64, bool) {
	if len(field) == 0 || len(field) > 15 {
		return 0, false
	}
	var size int64
	for _, c := range field {
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c -= 'a' - 10
		case c >= 'A' && c <= 'F':
			c -= 'A' - 10
		default:
			return 0, false
		}
		size = size<<4 | int64(c)
	}
	return size, true
}

// checkAWSChunkedTrailer checks what follows the zero-size chunk: "name:value"
// lines closed by an empty line, or nothing. Clients differ here. Some end the
// lines with a bare LF and add empty ones, and some send no closing line when
// they have no trailer.
func checkAWSChunkedTrailer(rest []byte) error {
	closed := true
	for len(rest) > 0 {
		line, after, ended := bytes.Cut(rest, []byte{'\n'})
		if !ended {
			return errors.New("the body ends inside a trailer line")
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		closed = len(line) == 0
		if !closed && bytes.IndexByte(line, ':') < 1 {
			return errors.New("malformed trailer line")
		}
		rest = after
	}
	if !closed {
		return errors.New("the trailer is not closed by an empty line")
	}
	return nil
}

// RemoveAWSChunkedEncoding removes "aws-chunked" from the Content-Encoding
// header and keeps the other encodings, on whichever lines they came.
func RemoveAWSChunkedEncoding(r *http.Request) {
	ce := strings.Join(r.Header.Values("Content-Encoding"), ",")
	if ce == "" {
		return
	}
	var remaining []string
	for _, part := range strings.Split(ce, ",") {
		trimmed := strings.TrimSpace(part)
		if !strings.EqualFold(trimmed, "aws-chunked") {
			remaining = append(remaining, trimmed)
		}
	}
	if len(remaining) == 0 {
		r.Header.Del("Content-Encoding")
	} else {
		r.Header.Set("Content-Encoding", strings.Join(remaining, ", "))
	}
}

// ForwardDirect sends a signed request directly using the given transport,
// bypassing httputil.ReverseProxy which modifies headers and breaks SigV4
// signatures. The response streams back verbatim.
func ForwardDirect(log *logger.GatedLogger, w http.ResponseWriter, r *http.Request, body []byte, transport http.RoundTripper) {
	ForwardDirectOpts(log, w, r, body, transport, ForwardOptions{})
}

// ForwardDirectFiltered is ForwardDirect with an optional response modifier.
// When modify is nil the response streams back verbatim (identical to
// ForwardDirect). When modify is non-nil and the upstream returns a successful
// (2xx) response, the whole body is buffered (capped at maxBody; maxBody <= 0
// disables the cap), passed through modify, and written with a corrected
// Content-Length. It fails closed with 502 — rather than stream an
// unmodified body — when the body exceeds the cap or modify errors, so a
// response the caller couldn't transform is never leaked. Non-success
// responses stream through untouched.
func ForwardDirectFiltered(log *logger.GatedLogger, w http.ResponseWriter, r *http.Request, body []byte, transport http.RoundTripper, maxBody int64, modify func(contentType string, body []byte) ([]byte, error)) {
	ForwardDirectOpts(log, w, r, body, transport, ForwardOptions{MaxBody: maxBody, Modify: modify})
}

// ForwardOptions tunes ForwardDirectOpts. The zero value is ForwardDirect.
type ForwardOptions struct {
	// Modify and MaxBody are ForwardDirectFiltered's modify and maxBody.
	Modify  func(contentType string, body []byte) ([]byte, error)
	MaxBody int64
	// OnError, when set, answers a failure the forward raised itself — the
	// request could not be built, the upstream could not be reached or did not
	// answer in time, or a filtered body could not be transformed — in place of
	// the plain-text http.Error, so a provider can answer in its clients' own
	// wire format. status and text are what http.Error would have sent.
	OnError func(w http.ResponseWriter, status int, text string)
}

// fail answers a failure the forward raised itself.
func (o *ForwardOptions) fail(w http.ResponseWriter, status int, text string) {
	if o.OnError != nil {
		o.OnError(w, status, text)
		return
	}
	http.Error(w, text, status)
}

// ForwardDirectOpts is ForwardDirect with the options ForwardOptions describes.
func ForwardDirectOpts(log *logger.GatedLogger, w http.ResponseWriter, r *http.Request, body []byte, transport http.RoundTripper, opts ForwardOptions) {
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), bytes.NewReader(body))
	if err != nil {
		log.Error("failed to create direct request", logger.Err(err))
		opts.fail(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	outReq.Header = r.Header.Clone()
	outReq.Host = r.Host
	outReq.ContentLength = int64(len(body))

	if transport == nil {
		transport = http.DefaultTransport
	}

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		// The request's own deadline — a mount's timeout — passed before the
		// upstream answered. The client is still waiting: written nothing, it
		// would read an empty 200.
		if errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			log.Error("direct forward timed out",
				logger.Err(err),
				logger.String("request_id", middleware.GetReqID(r.Context())),
			)
			opts.fail(w, http.StatusGatewayTimeout, "Gateway Timeout")
			return
		}
		// Client-side cancellation (the inbound r.Context was canceled
		// before the upstream answered) is not a Warden error. Common
		// shapes: MCP Streamable HTTP's GET notification stream that
		// the client opens then disconnects, or a tool-call the user
		// cancelled mid-flight. Log at Debug and don't write 502 —
		// the connection is gone, no one's reading the response.
		if errors.Is(err, context.Canceled) || r.Context().Err() != nil {
			log.Debug("forward aborted: client closed connection",
				logger.Err(err),
				logger.String("request_id", middleware.GetReqID(r.Context())),
			)
			return
		}
		log.Error("direct forward failed", logger.Err(err))
		opts.fail(w, http.StatusBadGateway, "Bad Gateway")
		return
	}
	defer resp.Body.Close()

	// Filtered path: buffer a successful response, transform it, and write it
	// with a corrected length. Fails closed rather than stream a body it
	// could not transform.
	if opts.Modify != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		writeFilteredResponse(log, w, resp, &opts)
		return
	}

	for k, vv := range resp.Header {
		for _, val := range vv {
			w.Header().Add(k, val)
		}
	}
	w.WriteHeader(resp.StatusCode)

	_, _ = copybuf.CopyResponse(w, resp.Body)
}

// writeFilteredResponse buffers resp's body (capped at opts.MaxBody), runs it
// through opts.Modify, and writes the result with a corrected Content-Length.
// It fails closed with 502 on a read error, an over-cap body, or a modify
// error. An empty body is written as-is without invoking Modify.
func writeFilteredResponse(log *logger.GatedLogger, w http.ResponseWriter, resp *http.Response, opts *ForwardOptions) {
	var reader io.Reader = resp.Body
	if opts.MaxBody > 0 {
		reader = io.LimitReader(resp.Body, opts.MaxBody+1)
	}
	buf, err := io.ReadAll(reader)
	if err != nil {
		log.Error("filtered forward: read upstream body", logger.Err(err))
		opts.fail(w, http.StatusBadGateway, "Bad Gateway")
		return
	}
	if opts.MaxBody > 0 && int64(len(buf)) > opts.MaxBody {
		log.Error("filtered forward: response exceeds max body size")
		opts.fail(w, http.StatusBadGateway, "Bad Gateway")
		return
	}

	out := buf
	if len(buf) > 0 {
		out, err = opts.Modify(resp.Header.Get("Content-Type"), buf)
		if err != nil {
			log.Error("filtered forward: modify failed", logger.Err(err))
			opts.fail(w, http.StatusBadGateway, "Bad Gateway")
			return
		}
	}

	// The body is fully buffered and possibly resized; drop framing/encoding
	// headers so the client reads exactly len(out) plain bytes.
	resp.Header.Del("Content-Length")
	resp.Header.Del("Transfer-Encoding")
	resp.Header.Del("Content-Encoding")
	for k, vv := range resp.Header {
		for _, val := range vv {
			w.Header().Add(k, val)
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(out)
}
