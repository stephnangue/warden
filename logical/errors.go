// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package logical

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/hashicorp/go-multierror"
	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/credential"
)

// CodedError is an error that carries an HTTP status code.
// This allows backends to return errors with appropriate status codes
// without relying on string matching.
type CodedError struct {
	Status  int
	Message string
	Err     error
}

// Error implements the error interface.
func (e *CodedError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	}
	return e.Message
}

// Unwrap returns the underlying error.
func (e *CodedError) Unwrap() error {
	return e.Err
}

// Code returns the HTTP status code.
func (e *CodedError) Code() int {
	return e.Status
}

// ErrBadRequest creates a 400 Bad Request error.
func ErrBadRequest(message string) *CodedError {
	return &CodedError{Status: http.StatusBadRequest, Message: message}
}

// ErrBadRequestf creates a formatted 400 Bad Request error.
func ErrBadRequestf(format string, args ...any) *CodedError {
	return &CodedError{Status: http.StatusBadRequest, Message: fmt.Sprintf(format, args...)}
}

// ErrNotFound creates a 404 Not Found error.
func ErrNotFound(message string) *CodedError {
	return &CodedError{Status: http.StatusNotFound, Message: message}
}

// ErrNotFoundf creates a formatted 404 Not Found error.
func ErrNotFoundf(format string, args ...any) *CodedError {
	return &CodedError{Status: http.StatusNotFound, Message: fmt.Sprintf(format, args...)}
}

// ErrRequestEntityTooLargef creates a formatted 413 Request Entity Too Large error.
func ErrRequestEntityTooLargef(format string, args ...any) *CodedError {
	return &CodedError{Status: http.StatusRequestEntityTooLarge, Message: fmt.Sprintf(format, args...)}
}

// ErrGone creates a 410 Gone error: the path named something that was removed.
func ErrGone(message string) *CodedError {
	return &CodedError{Status: http.StatusGone, Message: message}
}

// ErrConflict creates a 409 Conflict error.
func ErrConflict(message string) *CodedError {
	return &CodedError{Status: http.StatusConflict, Message: message}
}

// ErrConflictf creates a formatted 409 Conflict error.
func ErrConflictf(format string, args ...any) *CodedError {
	return &CodedError{Status: http.StatusConflict, Message: fmt.Sprintf(format, args...)}
}

// ErrUnauthorized creates a 401 Unauthorized error.
func ErrUnauthorized(message string) *CodedError {
	return &CodedError{Status: http.StatusUnauthorized, Message: message}
}

// ErrUnauthorizedf creates a formatted 401 Unauthorized error.
func ErrUnauthorizedf(format string, args ...any) *CodedError {
	return &CodedError{Status: http.StatusUnauthorized, Message: fmt.Sprintf(format, args...)}
}

// ErrForbidden creates a 403 Forbidden error.
func ErrForbidden(message string) *CodedError {
	return &CodedError{Status: http.StatusForbidden, Message: message}
}

// ErrForbiddenf creates a formatted 403 Forbidden error.
func ErrForbiddenf(format string, args ...any) *CodedError {
	return &CodedError{Status: http.StatusForbidden, Message: fmt.Sprintf(format, args...)}
}

// ErrInternal creates a 500 Internal Server Error.
func ErrInternal(message string) *CodedError {
	return &CodedError{Status: http.StatusInternalServerError, Message: message}
}

// ErrInternalf creates a formatted 500 Internal Server Error.
func ErrInternalf(format string, args ...any) *CodedError {
	return &CodedError{Status: http.StatusInternalServerError, Message: fmt.Sprintf(format, args...)}
}

// ErrServiceUnavailable creates a 503 Service Unavailable error.
func ErrServiceUnavailable(message string) *CodedError {
	return &CodedError{Status: http.StatusServiceUnavailable, Message: message}
}

// ErrServiceUnavailablef creates a formatted 503 Service Unavailable error.
func ErrServiceUnavailablef(format string, args ...any) *CodedError {
	return &CodedError{Status: http.StatusServiceUnavailable, Message: fmt.Sprintf(format, args...)}
}

// WrapWithCode wraps an existing error with an HTTP status code.
func WrapWithCode(status int, err error) *CodedError {
	return &CodedError{Status: status, Message: err.Error(), Err: err}
}

// GetErrorCode extracts the HTTP status code from an error.
// If the error is a CodedError, it returns the status code.
// Otherwise, it returns 500 Internal Server Error.
func GetErrorCode(err error) int {
	if err == nil {
		return http.StatusOK
	}
	if coded, ok := err.(*CodedError); ok {
		return coded.Status
	}
	// Recognise the SDK sentinel errors so their HTTP status survives being
	// wrapped in an ErrorResponse — otherwise a permission denial (or any
	// sentinel) recorded in the audit log falls through to 500 even though the
	// wire response is correct. This is the single mapping: http's
	// errorToStatusCode calls straight through to it, so the audit status and the
	// wire status cannot drift. errors.Is traverses wrapping, including
	// multierror, so a wrapped or appended sentinel still matches.
	switch {
	case errors.Is(err, sdklogical.ErrPermissionDenied):
		return http.StatusForbidden
	case errors.Is(err, sdklogical.ErrUnsupportedOperation):
		return http.StatusMethodNotAllowed
	case errors.Is(err, sdklogical.ErrUnsupportedPath):
		return http.StatusNotFound
	case errors.Is(err, sdklogical.ErrInvalidRequest):
		return http.StatusBadRequest
	// A spec that needs a user principal and got none. The credential package
	// cannot construct a CodedError (logical imports credential, so the reverse
	// would cycle), so the status is attached here. 401 is what lets a client
	// acquire a user identity and retry; core pairs it with a WWW-Authenticate
	// challenge naming where to go.
	case errors.Is(err, credential.ErrUserRequired):
		return http.StatusUnauthorized
	// A verified principal the spec refuses for what it is: a user carrying an
	// agent's subject prefix, or a caller with no governed entity presenting a
	// warden_entity slot. Presenting it again cannot succeed. Mapped here, not only
	// where the request's own spec resolves its inputs, because a chained
	// secret_spec resolves them inside the credential manager and its failure
	// reaches the client through this function alone.
	case errors.Is(err, credential.ErrReservedPrincipal), errors.Is(err, credential.ErrEntityRequired):
		return http.StatusForbidden
	// The upstream refused to act for the user until the user re-authenticates
	// (a claims challenge, an expired or wrong-audience user token). Checked
	// before the credential-issue rule below, which would make the upstream's
	// 400 a 403 that no client acts on; core pairs this with the challenge.
	case errors.Is(err, credential.ErrUserChallenge):
		return http.StatusUnauthorized
	// A verified user the spec may not act for. Checked before the
	// credential-issue rule below so a refusal decided locally, which carries
	// no upstream status, is the 403 it is rather than a 500.
	case errors.Is(err, credential.ErrUserNotAllowed):
		return http.StatusForbidden
	// Over by the time the client reads it: a status clients retry.
	case errors.Is(err, credential.ErrUserClaimsChanged):
		return http.StatusServiceUnavailable
	}
	// A credential that could not be issued answers with the status its
	// cause calls for: a refusal by the upstream is not the server error it
	// would otherwise fall through to.
	var issue *CredentialIssueError
	if errors.As(err, &issue) {
		if status := issue.Status(); status != 0 {
			return status
		}
	}
	// Check if the error wraps a CodedError. Only recurse when there is an inner
	// error: an error that implements Unwrap() but returns nil (e.g. a token
	// endpoint error carrying only a parsed OAuth code) is still a real failure
	// and must not fall through to GetErrorCode(nil) == 200.
	if unwrapped, ok := err.(interface{ Unwrap() error }); ok {
		if inner := unwrapped.Unwrap(); inner != nil {
			return GetErrorCode(inner)
		}
	}
	return http.StatusInternalServerError
}

// IsNotFound returns true if the error is a 404 Not Found CodedError.
func IsNotFound(err error) bool {
	return GetErrorCode(err) == http.StatusNotFound
}

// ErrorMessages is err as the messages a response carries, one per error.
//
// Request handling gathers some failures in a multierror, whose own text is a
// bulleted list ("1 error occurred:\n\t* permission denied\n\n") meant for a
// log line, not a client. Each gathered error is kept as a message of its own,
// so none is lost and a single one reads as itself. Only err itself is
// unpacked: an error that wraps a multierror keeps its full text, context and
// all. Returns nil for a nil err.
func ErrorMessages(err error) []string {
	if err == nil {
		return nil
	}
	merr, ok := err.(*multierror.Error)
	if !ok || len(merr.Errors) == 0 {
		return []string{err.Error()}
	}
	msgs := make([]string, 0, len(merr.Errors))
	for _, e := range merr.Errors {
		if e != nil {
			msgs = append(msgs, ErrorMessages(e)...)
		}
	}
	if len(msgs) == 0 {
		return []string{err.Error()}
	}
	return msgs
}

// ErrorResponse creates a Response from a CodedError.
func ErrorResponse(err error) *Response {
	code := GetErrorCode(err)
	return &Response{
		StatusCode: code,
		Err:        err,
	}
}
