package gitlab

import (
	"errors"
	"net/http"
	"strings"

	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/githttp"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

const (
	graphQLPath = "/api/graphql"
	// glqlPath takes the same documents as graphQLPath, mutations included. It
	// serves GitLab's own pages; through the gateway there is one endpoint.
	glqlPath = "/api/glql"
)

var (
	errGraphQLPath   = errors.New("GraphQL is served at /api/graphql only")
	errGraphQLMethod = errors.New("GraphQL requests are POST")
	errGraphQLType   = errors.New("GraphQL requests are JSON")
	errGraphQLURL    = errors.New("a GraphQL request carries its fields in its body, not its URL")
	errGraphQLQuery  = errors.New("a GraphQL request is a JSON object with a string query")
	errGraphQLField  = errors.New("a GraphQL request carries query, variables, operationName, extensions and remove_deprecated only")
)

// graphQLFields are the request fields a GraphQL request may carry.
var graphQLFields = map[string]struct{}{
	"query":             {},
	"variables":         {},
	"operationName":     {},
	"extensions":        {},
	"remove_deprecated": {},
}

// refuseRequest refuses what the gateway does not forward: a push that is not
// sent as one (githttp.CheckPushPath), a POST to a Git path that is not a Git
// request (githttp.CheckRequestType), a POST GitLab would not
// read as policy did (refuseMethodField), a GraphQL request of another shape
// than refuseGraphQL's, a request that manages the credentials of the injected
// token's user (managesOwnCredentials), and, on a mount that blocks them, a
// write that carries a quick action (refuseQuickActions).
func refuseRequest(req *logical.Request, _ string, state map[string]any) (int, error) {
	if status, err := githttp.CheckPushPath(req.HTTPRequest); err != nil {
		return status, err
	}
	if status, err := githttp.CheckRequestType(req.HTTPRequest); err != nil {
		return status, err
	}
	if status, err := refuseMethodField(req); err != nil {
		return status, err
	}
	api, ok := httpproxy.PathAfterGateway(req.HTTPRequest.URL.Path)
	if !ok {
		return 0, nil
	}
	if strings.HasPrefix(api, graphQLPath) || strings.HasPrefix(api, glqlPath) {
		return refuseGraphQL(req, api)
	}
	if managesOwnCredentials(req, api, state) {
		return http.StatusForbidden, errOwnCredentials
	}
	return refuseQuickActions(req, api, state)
}

// refuseGraphQL gives requests to GitLab's GraphQL endpoint one shape: a POST
// with no query string, of a JSON object with a string query and known fields
// only. Which documents a role may send is then a policy condition on
// request.data.query, except those that manage the injected token's user's
// credentials, which none may.
//
// It reads req.Data, which core filled from the body before policy, and never
// the body itself; it allocates nothing.
func refuseGraphQL(req *logical.Request, api string) (int, error) {
	if api != graphQLPath {
		return http.StatusBadRequest, errGraphQLPath
	}
	if req.HTTPRequest.Method != http.MethodPost {
		return http.StatusMethodNotAllowed, errGraphQLMethod
	}
	if !logical.IsJSONMediaType(logical.BodyMediaType(req.HTTPRequest.Header.Get("Content-Type"))) {
		return http.StatusUnsupportedMediaType, errGraphQLType
	}
	// GitLab reads a URL's query string by its own rules, and a field there
	// overrides the body's: the fields come from the body alone.
	if req.HTTPRequest.URL.RawQuery != "" {
		return http.StatusBadRequest, errGraphQLURL
	}
	// A JSON array body (a batch) puts nothing in req.Data, so it has no query.
	query, ok := req.Data["query"].(string)
	if !ok {
		return http.StatusBadRequest, errGraphQLQuery
	}
	// A _json field is the other way to send a batch.
	for k := range req.Data {
		if _, ok := graphQLFields[k]; !ok {
			return http.StatusBadRequest, errGraphQLField
		}
	}
	if mutatesOwnCredentials(query) {
		return http.StatusForbidden, errOwnCredentials
	}
	return 0, nil
}
