// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

// Copied from github.com/openbao/openbao/sdk/v2/framework and customized for warden

package framework

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/openbao/openbao/sdk/v2/helper/errutil"
	sdklogical "github.com/openbao/openbao/sdk/v2/logical"

	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// regexSingletonCache is used to reduce memory usage for multiple backends
// using similar patterns.
var regexSingletonCache sync.Map

// Backend is an implementation of logical.Backend that allows
// the implementer to code a backend using a programmer-friendly framework.
type Backend struct {
	// Help is the help text shown when a help request is made on the root.
	Help string

	// Paths are the various routes that the backend responds to.
	Paths []*Path

	// PathsSpecial is the list of path patterns that require special privileges.
	PathsSpecial *logical.Paths

	// InitializeFunc is the callback invoked after a plugin has been mounted.
	InitializeFunc InitializeFunc

	// Clean is called on unload to clean up connections or file handles.
	Clean CleanupFunc

	// BackendClass is the warden-specific backend class (Provider, Auth, System)
	BackendClass logical.BackendClass

	// BackendType is a string identifier for the backend type (e.g., "jwt", "aws")
	BackendType string

	// TokenExtractor is the warden-specific two-principal extraction function.
	// Nil means the default rule (logical.ExtractTokensDefault).
	TokenExtractor func(r *http.Request, userLeg bool) (agent, user string)

	// config stores the backend configuration
	config  map[string]any
	once    sync.Once
	pathsRe []*regexp.Regexp
	logger  logger.GatedLogger
}

// Ensure Backend implements logical.Backend
var _ logical.Backend = (*Backend)(nil)

// OperationFunc is the callback called for an operation on a path.
type OperationFunc func(context.Context, *logical.Request, *FieldData) (*logical.Response, error)

// ExistenceFunc is the callback called for an existence check on a path.
type ExistenceFunc func(context.Context, *logical.Request, *FieldData) (bool, error)

// CleanupFunc is the callback for backend unload.
type CleanupFunc func(context.Context)

// InitializeFunc is the callback invoked after a backend has been mounted.
type InitializeFunc func(context.Context) error

// Initialize is the logical.Backend implementation.
func (b *Backend) Initialize(ctx context.Context) error {
	if b.InitializeFunc != nil {
		return b.InitializeFunc(ctx)
	}
	return nil
}

// HandleExistenceCheck is the logical.Backend implementation.
func (b *Backend) HandleExistenceCheck(ctx context.Context, req *logical.Request) (checkFound bool, exists bool, err error) {
	b.once.Do(b.init)

	switch req.Operation {
	case logical.CreateOperation:
	case logical.UpdateOperation:
	default:
		return false, false, fmt.Errorf("incorrect operation type %v for an existence check", req.Operation)
	}

	path, captures := b.route(req.Path)
	if path == nil {
		return false, false, sdklogical.ErrUnsupportedPath
	}

	if path.ExistenceCheck == nil {
		return false, false, nil
	}

	checkFound = true

	raw := make(map[string]interface{}, len(path.Fields))
	for k, v := range req.Data {
		raw[k] = v
	}
	for k, v := range captures {
		raw[k] = v
	}

	fd := FieldData{
		Raw:    raw,
		Schema: path.Fields,
	}

	err = fd.Validate()
	if err != nil {
		return false, false, errutil.UserError{Err: err.Error()}
	}

	exists, err = path.ExistenceCheck(ctx, req, &fd)
	return checkFound, exists, err
}

// HandleRequest is the logical.Backend implementation.
func (b *Backend) HandleRequest(ctx context.Context, req *logical.Request) (*logical.Response, error) {
	b.once.Do(b.init)

	// If the path is empty and it is a help operation, handle that.
	if req.Path == "" && req.Operation == logical.HelpOperation {
		return b.handleRootHelp(req)
	}

	// Find the matching route
	path, captures := b.route(req.Path)
	if path == nil {
		return nil, sdklogical.ErrUnsupportedPath
	}

	// Build up the data for the route
	raw := make(map[string]interface{}, len(path.Fields))
	var ignored []string
	for k, v := range req.Data {
		raw[k] = v
		if !path.TakesArbitraryInput && path.Fields[k] == nil && !req.IsControlParameter(k) {
			ignored = append(ignored, k)
		}
	}

	var replaced []string
	for k, v := range captures {
		// A body that repeats the path's value replaces nothing.
		if old := raw[k]; old != nil {
			if s, ok := old.(string); !ok || s != v {
				replaced = append(replaced, k)
			}
		}
		raw[k] = v
	}

	// Look up the callback for this operation.
	// POST (Create) and PUT (Update) are interchangeable: if the exact
	// operation isn't registered, fall back to the other write operation.
	var callback OperationFunc

	if path.Operations != nil {
		if op, ok := path.Operations[req.Operation]; ok {
			callback = op.Handler()
		} else if req.Operation == logical.CreateOperation {
			if op, ok := path.Operations[logical.UpdateOperation]; ok {
				callback = op.Handler()
			}
		} else if req.Operation == logical.UpdateOperation {
			if op, ok := path.Operations[logical.CreateOperation]; ok {
				callback = op.Handler()
			}
		}
	} else {
		callback = path.Callbacks[req.Operation]
		if callback == nil && req.Operation == logical.CreateOperation {
			callback = path.Callbacks[logical.UpdateOperation]
		} else if callback == nil && req.Operation == logical.UpdateOperation {
			callback = path.Callbacks[logical.CreateOperation]
		}
	}
	ok := callback != nil

	if !ok {
		if req.Operation == logical.HelpOperation {
			callback = path.helpCallback(b)
			ok = true
		}
	}
	if !ok {
		return nil, sdklogical.ErrUnsupportedOperation
	}

	fd := FieldData{
		Raw:    raw,
		Schema: path.Fields,
	}

	if req.Operation != logical.HelpOperation {
		err := fd.Validate()
		if err != nil {
			return logical.ErrorResponse(logical.ErrBadRequestf("field validation failed: %s", err.Error())), nil
		}
	}

	resp, err := callback(ctx, req, &fd)
	if err != nil {
		return resp, err
	}

	// A handler that answers nothing still reports what the request sent in
	// vain: without a response to carry it, a misspelled parameter would go
	// unnoticed.
	if resp == nil && (len(ignored) != 0 || len(replaced) != 0) {
		resp = &logical.Response{}
	}
	if resp != nil {
		if len(ignored) != 0 {
			sort.Strings(ignored)
			resp.AddWarning(fmt.Sprintf("Endpoint ignored these unrecognized parameters: %v", ignored))
		}
		if len(replaced) != 0 {
			sort.Strings(replaced)
			resp.AddWarning(fmt.Sprintf("Endpoint replaced the value of these parameters with the values captured from the endpoint's path: %v", replaced))
		}
	}

	return resp, nil
}

// SpecialPaths is the logical.Backend implementation.
func (b *Backend) SpecialPaths() *logical.Paths {
	return b.PathsSpecial
}

// Cleanup is used to release resources and prepare to stop the backend
func (b *Backend) Cleanup(ctx context.Context) {
	if b.Clean != nil {
		b.Clean(ctx)
	}
}

// Setup is used to initialize the backend with the initial backend configuration
func (b *Backend) Setup(ctx context.Context, config *logical.BackendConfig) error {
	b.config = config.Config
	b.logger = *config.Logger
	return nil
}

// Config returns the backend configuration
func (b *Backend) Config() map[string]any {
	return b.config
}

// Type returns the backend type string
func (b *Backend) Type() string {
	return b.BackendType
}

// Class returns the warden backend class
func (b *Backend) Class() logical.BackendClass {
	return b.BackendClass
}

// ExtractTokens extracts the agent and user principals from an HTTP request
// using the configured extractor, falling back to the default rule.
func (b *Backend) ExtractTokens(r *http.Request, userLeg bool) (agent, user string) {
	if b.TokenExtractor != nil {
		return b.TokenExtractor(r, userLeg)
	}
	return DefaultTokenExtractor(r, userLeg)
}

// DefaultTokenExtractor is the default two-principal extraction function. See
// logical.ExtractTokensDefault for the rule it implements.
func DefaultTokenExtractor(r *http.Request, userLeg bool) (agent, user string) {
	return logical.ExtractTokensDefault(r, userLeg)
}

// Route looks up the path that would be used for a given path string.
func (b *Backend) Route(path string) *Path {
	result, _ := b.route(path)
	return result
}

// PathDeclaresField reports whether the path that would serve path, matched
// as Route matches it, declares the field name. Unlike Route it captures
// nothing, so it allocates nothing: a request's authentication may ask it.
func (b *Backend) PathDeclaresField(path, name string) bool {
	b.once.Do(b.init)
	for i, re := range b.pathsRe {
		if re.MatchString(path) {
			_, ok := b.Paths[i].Fields[name]
			return ok
		}
	}
	return false
}

func (b *Backend) init() {
	b.pathsRe = make([]*regexp.Regexp, len(b.Paths))
	for i, p := range b.Paths {
		if len(p.Pattern) == 0 {
			panic("Routing pattern cannot be blank")
		}
		// Automatically anchor the pattern
		if p.Pattern[0] != '^' {
			p.Pattern = "^" + p.Pattern
		}
		if p.Pattern[len(p.Pattern)-1] != '$' {
			p.Pattern = p.Pattern + "$"
		}
		regexRaw, ok := regexSingletonCache.Load(p.Pattern)
		if !ok {
			regexRaw = regexp.MustCompile(p.Pattern)
			regexSingletonCache.Store(p.Pattern, regexRaw)
		}
		b.pathsRe[i] = regexRaw.(*regexp.Regexp)
	}
}

func (b *Backend) route(path string) (*Path, map[string]string) {
	b.once.Do(b.init)

	for i, re := range b.pathsRe {
		matches := re.FindStringSubmatch(path)
		if matches == nil {
			continue
		}

		var captures map[string]string
		path := b.Paths[i]
		if captureNames := re.SubexpNames(); len(captureNames) > 1 {
			captures = make(map[string]string, len(captureNames))
			for i, name := range captureNames {
				if name != "" {
					captures[name] = matches[i]
				}
			}
		}

		return path, captures
	}

	return nil, nil
}

func (b *Backend) handleRootHelp(req *logical.Request) (*logical.Response, error) {
	pathsMap := make(map[string]*Path)
	paths := make([]string, 0, len(b.Paths))
	for i, p := range b.pathsRe {
		paths = append(paths, p.String())
		pathsMap[p.String()] = b.Paths[i]
	}
	sort.Strings(paths)

	pathData := make([]rootHelpTemplatePath, 0, len(paths))
	for _, route := range paths {
		p := pathsMap[route]
		pathData = append(pathData, rootHelpTemplatePath{
			Path: route,
			Help: strings.TrimSpace(p.HelpSynopsis),
		})
	}

	help, err := executeTemplate(rootHelpTemplate, &rootHelpTemplateData{
		Help:  strings.TrimSpace(b.Help),
		Paths: pathData,
	})
	if err != nil {
		return nil, err
	}

	data := map[string]interface{}{
		"help": help,
	}

	// Bundle the OpenAPI document for this backend so an agent can fetch the
	// schema with `?warden-help=1`. Generation failure is logged but does not
	// fail the request — the partial doc plus the human help text is still
	// useful on its own. handleRootHelp only runs after Setup, so b.logger is
	// always initialized here.
	doc := NewOASDocument("")
	if err := DocumentPaths(b, "", doc); err != nil {
		b.logger.Warn("error generating OpenAPI document for help response", logger.Err(err))
	}
	data["openapi"] = doc

	return &logical.Response{
		Data: data,
	}, nil
}

type rootHelpTemplateData struct {
	Help  string
	Paths []rootHelpTemplatePath
}

type rootHelpTemplatePath struct {
	Path string
	Help string
}

const rootHelpTemplate = `
## DESCRIPTION

{{.Help}}

## PATHS

The following paths are supported by this backend. To view help for
any of the paths below, use the help command with any route matching
the path pattern.

{{range .Paths}}{{indent 4 .Path}}
{{indent 8 .Help}}

{{end}}
`
