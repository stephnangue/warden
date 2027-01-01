package http

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/middleware"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/core"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// handleLogical returns an HTTP handler for logical backend operations.
// It processes requests to both /v1/sys/ (system backend) and /v1/ (provider and auth backends).
//
// The handler:
//  1. Builds a logical request from the HTTP request
//  2. Sends the logical request to core.HandleRequest for processing
//  3. Writes the logical.Response back to the HTTP response
func handleLogical(c *core.Core, log *logger.GatedLogger, forwarder *standbyForwarder) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject unsupported HTTP methods
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions,
			http.MethodPost, http.MethodPut, http.MethodPatch,
			http.MethodDelete, "LIST":
			// allowed
		default:
			respondError(w, http.StatusMethodNotAllowed, "method "+r.Method+" not allowed")
			return
		}

		// Build the logical request from the HTTP request
		req := buildLogicalRequest(w, r)

		// Send the logical request to the core for processing
		resp, err := c.HandleRequest(r.Context(), req)
		abortIfInterrupted(req)
		if err != nil {
			// Standby race: node transitioned to standby mid-request.
			// Forward to the active node via the same reverse proxy used
			// by the generic handler, falling back to a 307 redirect.
			if errors.Is(err, core.ErrStandby) {
				forwardToActive(c, forwarder, w, r)
				return
			}

			statusCode := errorToStatusCode(err)

			// MCP-flavoured policy denials carry the structured
			// MCPDecision via a typed error wrapper from
			// core/request_handler.go. Render the OAuth-shaped 403
			// body and the WWW-Authenticate header. Non-MCP denials
			// (and every other error category) fall through to the
			// generic Warden error body unchanged. The typed error
			// Unwraps to sdklogical.ErrPermissionDenied so the status
			// code is still 403 from errorToStatusCode above.
			// Branched ahead of the policy-denial case below: a header
			// mismatch is a protocol fault, not an authorization decision,
			// and answering it with the 403 would tell a dual-era client to
			// downgrade rather than to fix its headers. It gets a real
			// JSON-RPC error and a 400, overriding the 403 that
			// errorToStatusCode derives from the shared ErrPermissionDenied
			// unwrap.
			var mcpHeaderErr *core.ErrMCPHeaderMismatch
			if errors.As(err, &mcpHeaderErr) {
				respondMCPHeaderMismatch(w, mcpHeaderErr.RawID, mcpHeaderErr.IDPresent)
				return
			}

			var mcpErr *core.ErrMCPPolicyDenied
			if errors.As(err, &mcpErr) {
				respondMCPDeny(w, statusCode, mcpErr.Decision)
				return
			}

			var gitErr *core.ErrGitPolicyDenied
			if errors.As(err, &gitErr) {
				respondGitDeny(w, statusCode, gitErr)
				return
			}

			respondErr(w, statusCode, err)
			return
		}

		// Write the logical response back to the HTTP response
		writeLogicalResponse(w, resp)
	})
}

// abortIfInterrupted ends the response core marked as interrupted: the server
// closes the connection, or resets the HTTP/2 stream, and the client does not
// take a short body for a whole one.
//
// What was written is flushed first. The server drops what it still buffers when
// a handler aborts, the status included, and a client that gets no answer at all
// may send its request again. With no status written there is nothing to flush,
// and flushing would send a 200.
func abortIfInterrupted(req *logical.Request) {
	if !req.Interrupted {
		return
	}
	if w, ok := req.ResponseWriter.(*logical.StatusRecordingWriter); ok && w.StatusCode() != 0 {
		_ = http.NewResponseController(w).Flush()
	}
	panic(http.ErrAbortHandler)
}

// buildLogicalRequest creates a logical.Request from an HTTP request.
// It does not parse the body - that is left to the backend handlers.
func buildLogicalRequest(w http.ResponseWriter, r *http.Request) *logical.Request {
	// Determine the operation type from HTTP method
	op := operationFromHTTPMethod(r)

	// Get the path (strip /v1/ prefix)
	path := strings.TrimPrefix(r.URL.Path, "/v1/")

	// Extract client IP
	clientIP := extractClientIP(r)

	// Wrap ResponseWriter to capture status code for streaming requests.
	// This enables accurate audit logging of the real HTTP status code.
	srw := logical.NewStatusRecordingWriter(w)

	// Build the logical request
	return &logical.Request{
		Operation:      op,
		Path:           path,
		HTTPRequest:    r,
		ResponseWriter: srw,
		ClientIP:       clientIP,
		RequestID:      middleware.GetReqID(r.Context()),
		ReceivedAt:     time.Now(),
	}
}

// operationFromHTTPMethod maps HTTP methods to logical operations.
func operationFromHTTPMethod(r *http.Request) logical.Operation {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		// HEAD and OPTIONS are read-like operations (metadata, CORS preflight).
		// Check for HELP operation via query parameter (namespaced to avoid upstream conflicts).
		if r.URL.Query().Get("warden-help") == "1" || r.URL.Query().Get("warden-help") == "true" {
			return logical.HelpOperation
		}
		// Check for LIST operation via query parameter or header.
		if r.URL.Query().Get("warden-list") == "true" || r.Header.Get(api.RequestHeaderName) == "LIST" {
			return logical.ListOperation
		}
		return logical.ReadOperation
	case http.MethodPost:
		return logical.CreateOperation
	case http.MethodPut:
		return logical.UpdateOperation
	case http.MethodPatch:
		return logical.PatchOperation
	case http.MethodDelete:
		return logical.DeleteOperation
	case "LIST":
		return logical.ListOperation
	default:
		return logical.ReadOperation
	}
}

// extractClientIP is the client's address, as the listener resolved it into
// r.RemoteAddr. X-Real-IP and X-Forwarded-For are not read here: the listener
// honours them only from a trusted proxy or a forwarding node.
func extractClientIP(r *http.Request) string {
	return listener.ClientIP(r)
}

// errorToStatusCode maps errors to appropriate HTTP status codes.
//
// It defers to logical.GetErrorCode rather than keeping its own switch. The two
// used to be maintained as mirrors, and had drifted: the audit side honours an
// error carrying its own status, this side did not, so a handler that returned
// one as its error was recorded with the status it asked for and answered 500 on
// the wire. Sharing the mapping is what stops that recurring.
func errorToStatusCode(err error) int {
	return logical.GetErrorCode(err)
}

// writeLogicalResponse writes the logical.Response to the HTTP response.
// It copies headers, status code, and body from the logical response: its
// Body as is, else its error, else {"data", "warnings"} with each key only
// when it has a value.
func writeLogicalResponse(w http.ResponseWriter, resp *logical.Response) {
	if resp == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// If the response was streamed, the backend already wrote to the response writer
	if resp.Streamed {
		return
	}

	// Copy headers from the logical response
	for key, values := range resp.Headers {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}

	// Determine the body to write
	var body []byte
	status := resp.StatusCode
	if status <= 0 {
		status = http.StatusOK
	}
	if resp.Body != nil && len(resp.Body) > 0 {
		body = resp.Body
	} else if resp.Err != nil && resp.Body == nil {
		// Serialize error to JSON. A body that is empty but not nil is an answer
		// with nothing in it: the error is then for the audit alone.
		w.Header().Set("Content-Type", "application/json")
		jsonBody, err := json.Marshal(map[string]any{"errors": logical.ErrorMessages(resp.Err)})
		if err == nil {
			body = jsonBody
		}
	} else if resp.Data != nil || len(resp.Warnings) > 0 {
		// The data, and the warnings the request raised (a parameter the
		// endpoint ignored, a value it replaced), each only when present.
		w.Header().Set("Content-Type", "application/json")
		payload := make(map[string]any, 2)
		if resp.Data != nil {
			payload["data"] = resp.Data
		}
		if len(resp.Warnings) > 0 {
			payload["warnings"] = resp.Warnings
		}
		jsonBody, err := json.Marshal(payload)
		if err == nil {
			body = jsonBody
		}
		// A 204 carries no body, so a handler that answered 204 with warnings
		// to report answers 200: the warnings are what the caller must see.
		if status == http.StatusNoContent {
			status = http.StatusOK
		}
	}

	w.WriteHeader(status)

	// Write body
	if len(body) > 0 {
		w.Write(body)
	}
}
