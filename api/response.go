package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Response is a raw response that wraps an HTTP response.
type Response struct {
	*http.Response
}

// DecodeJSON will decode the response body to a JSON structure. This
// will consume the response body, but will not close it. Close must
// still be called.
func (r *Response) DecodeJSON(out interface{}) error {
	dec := json.NewDecoder(r.Body)
	dec.UseNumber()
	return dec.Decode(out)
}

// Error returns an error response if there is one. If there is an error,
// this will fully consume the response body, but will not close it. The
// body must still be closed manually.
func (r *Response) Error() error {
	// 200 to 299 are okay status codes. 429/501/503 are legitimate operational
	// states for /v1/sys/health (standby / uninitialized / sealed) and carry
	// a JSON body the caller wants to decode — treat them as non-errors so the
	// Health() method can return a populated *HealthResponse.
	if (r.StatusCode >= 200 && r.StatusCode < 300) ||
		(r.Request.URL.Path == "/v1/sys/health" &&
			(r.StatusCode == 429 || r.StatusCode == 501 || r.StatusCode == 503)) {
		return nil
	}

	// The client never follows a redirect, so one that comes back is a
	// request that was not served: a standby that can't forward it names the
	// active node instead. Its body is left unread.
	if r.StatusCode >= 300 && r.StatusCode < 400 {
		return &RedirectError{
			HTTPMethod: r.Request.Method,
			URL:        r.Request.URL.String(),
			StatusCode: r.StatusCode,
			Location:   r.Header.Get("Location"),
		}
	}

	// We have an error. Let's copy the body into our own buffer first,
	// so that if we can't decode JSON, we can at least copy it raw.
	bodyBuf := &bytes.Buffer{}
	if _, err := io.Copy(bodyBuf, r.Body); err != nil {
		return err
	}

	r.Body.Close()
	r.Body = io.NopCloser(bodyBuf)

	// Build up the error object
	respErr := &ResponseError{
		HTTPMethod: r.Request.Method,
		URL:        r.Request.URL.String(),
		StatusCode: r.StatusCode,
		Header:     r.Header,
	}

	// Decode the error response if we can. Note that we wrap the bodyBuf
	// in a bytes.Reader here so that the JSON decoder doesn't move the
	// read pointer for the original buffer.
	var resp ErrorResponse
	dec := json.NewDecoder(bytes.NewReader(bodyBuf.Bytes()))
	dec.UseNumber()
	if err := dec.Decode(&resp); err != nil {
		// Store the fact that we couldn't decode the errors
		respErr.RawError = true
		respErr.Errors = []string{bodyBuf.String()}
	} else {
		// Handle both legacy format (errors array) and Huma format (detail field)
		if len(resp.Errors) > 0 {
			respErr.Errors = resp.Errors
		} else if resp.Detail != "" {
			// Huma format - use detail as the error message
			msg := resp.Detail
			if resp.Title != "" {
				msg = resp.Title + ": " + resp.Detail
			}
			respErr.Errors = []string{msg}
		} else {
			// No recognizable error format, use raw body
			respErr.RawError = true
			respErr.Errors = []string{bodyBuf.String()}
		}
	}

	return respErr
}

// ErrorResponse is the raw structure of errors when they're returned by the
// HTTP API. Supports both legacy format (Errors array) and Huma format (detail field).
type ErrorResponse struct {
	Errors []string `json:"errors,omitempty"`
	Detail string   `json:"detail,omitempty"` // Huma error format
	Title  string   `json:"title,omitempty"`  // Huma error format
}

// ResponseError is the error returned when Warden responds with an error or
// non-success HTTP status code. If a request to Warden fails because of a
// network error a different error message will be returned. ResponseError gives
// access to the underlying errors and status code.
type ResponseError struct {
	// HTTPMethod is the HTTP method for the request (PUT, GET, etc).
	HTTPMethod string

	// URL is the URL of the request.
	URL string

	// StatusCode is the HTTP status code.
	StatusCode int

	// Header is the response's headers: a refusal's WWW-Authenticate
	// challenge, the server's Date.
	Header http.Header

	// RawError marks that the underlying error messages returned by Warden were
	// not parsable. The Errors slice will contain the raw response body as the
	// first and only error string if this value is set to true.
	RawError bool

	// Errors are the underlying errors returned by Warden.
	Errors []string
}

// Error returns a human-readable error string for the response error.
func (r *ResponseError) Error() string {
	errString := "Errors"
	if r.RawError {
		errString = "Raw Message"
	}

	var errBody bytes.Buffer
	errBody.WriteString(fmt.Sprintf(
		"Error making API request.\n\n"+
			"URL: %s %s\n"+
			"Code: %d. %s:\n\n",
		r.HTTPMethod, r.URL, r.StatusCode, errString))

	if r.RawError && len(r.Errors) == 1 {
		errBody.WriteString(r.Errors[0])
	} else {
		for _, err := range r.Errors {
			errBody.WriteString(fmt.Sprintf("* %s", err))
		}
	}

	return errBody.String()
}

// RedirectError is returned when Warden answers a request with a redirect.
// The client never follows one, since it would carry the request's
// credentials to the address it names; a standby that can't forward a
// request answers so, naming the active node.
type RedirectError struct {
	// HTTPMethod is the HTTP method for the request (PUT, GET, etc).
	HTTPMethod string

	// URL is the URL of the request.
	URL string

	// StatusCode is the HTTP status code, 3xx.
	StatusCode int

	// Location is the address the response points to, "" when it names none.
	Location string
}

// Error returns a human-readable error string for the redirect.
func (r *RedirectError) Error() string {
	if r.Location == "" {
		return fmt.Sprintf("%s %s: the server answered %d, a redirect this client does not follow",
			r.HTTPMethod, r.URL, r.StatusCode)
	}
	return fmt.Sprintf("%s %s: the server answered %d, redirecting to %s, which this client does not follow; "+
		"send the request there", r.HTTPMethod, r.URL, r.StatusCode, r.Location)
}

// ProofError is returned when the client's RequestSigner could not sign an
// attempt of a request. That attempt is not sent; an earlier attempt, before
// a retry, may have been.
type ProofError struct {
	Err error
}

// Error returns a human-readable error string for the signing failure.
func (e *ProofError) Error() string {
	return "an attempt of the request could not be signed, and was not sent: " + e.Err.Error()
}

// Unwrap returns the signer's error.
func (e *ProofError) Unwrap() error { return e.Err }
