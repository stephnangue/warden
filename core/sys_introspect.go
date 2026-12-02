// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// discoveryAdmitConcurrency caps the goroutines one discovery call runs, so a
// namespace whose roles target many auth mounts cannot spawn unbounded work on
// a single call.
const discoveryAdmitConcurrency = 10

// pathIntrospectRoles exposes GET /v1/sys/introspect/roles: the roles of the
// caller's namespace that the presented credential is granted, each at the
// auth mount a request for it would be admitted through (see
// discoverFromAdmissions). An agent discovers which roles it may assume
// without having role names distributed out of band.
func (b *SystemBackend) pathIntrospectRoles() []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "introspect/roles",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.handleIntrospectRoles,
					Summary:  "Discover roles the presented identity can assume",
					Description: "Returns {roles, warnings}. roles[] holds the roles a group grants " +
						"the presented credential at the auth mount a request for each role is " +
						"admitted through; each entry is {name, description, skill, provider_path}. " +
						"warnings[] holds one message per auth mount that could not decide. Both " +
						"arrays are sorted and may be empty.",
					Responses: map[int][]framework.Response{
						http.StatusOK: {{
							Description: "Roles the presented identity can assume.",
							MediaType:   "application/json",
							Fields: map[string]*framework.FieldSchema{
								"roles": {
									Type:        framework.TypeSlice,
									Description: "Roles the identity can assume, sorted by name. Each item: {name, description, skill, provider_path}.",
								},
								"warnings": {
									Type:        framework.TypeStringSlice,
									Description: "One entry per auth mount that could not decide (unconfigured, no trust anchors, its verifier unreachable). Format: `mount \"<auth-path>\": <error>`. A mount that does not admit the credential is silent.",
								},
							},
						}},
						http.StatusUnauthorized: {{
							Description: "No JWT bearer token or TLS client certificate was presented.",
						}},
					},
				},
			},
			HelpSynopsis: "Discover roles the presented identity can assume",
			HelpDescription: "Admits the presented credential once at each auth mount a role of the " +
				"current namespace is reached through (its provider's auto_auth_path, or the " +
				"namespace's auto_auth_path for a role without a usable provider) and returns " +
				"the roles a group grants it there. The output names roles only, never a " +
				"group, a fact or an auth mount.",
		},
	}
}

// handleIntrospectRoles is the sys/introspect/roles handler: {roles, warnings},
// each role {name, description, skill, provider_path}, sorted by name. No
// credential is a 401.
//
// Through the request path, the discovery is the one the role-less leg
// already made for this request (requestDiscovery), so the credential is
// admitted once per target mount, not twice.
func (b *SystemBackend) handleIntrospectRoles(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	var d *admissionDiscovery
	var err error
	if discoveryRequestFromContext(ctx) != nil {
		if !hasDiscoveryCredential(req) {
			err = errDiscoveryNoCredential
		} else {
			d, err = b.core.requestDiscovery(ctx)
		}
	} else {
		d, err = b.core.discoverFromAdmissions(ctx, req)
	}
	if errors.Is(err, errDiscoveryNoCredential) || errors.Is(err, errDiscoveryTicket) {
		return &logical.Response{StatusCode: http.StatusUnauthorized, Err: err}, nil
	}
	if err == nil && d == nil {
		err = errDiscoveryFailed
	}
	if err != nil {
		return logical.ErrorResponse(logical.ErrInternal(err.Error())), nil
	}
	roles := make([]admittedRole, len(d.granted))
	for i, r := range d.granted {
		roles[i] = admittedRole{
			Name:         r.Name,
			Description:  r.Description,
			Skill:        r.Skill,
			ProviderPath: r.ProviderPath,
		}
	}
	return b.respondSuccess(map[string]any{
		"roles":    roles,
		"warnings": d.warnings,
	}), nil
}

// introspectSelfPath is sys/introspect/self, as the system backend sees it.
const introspectSelfPath = "introspect/self"

// pathIntrospectSelf exposes GET /v1/sys/introspect/self: who the presented
// credential is, as Warden sees it. A client checks with it that it acts as
// whom it means to before acting, with the role it means to use.
func (b *SystemBackend) pathIntrospectSelf() []*framework.Path {
	return []*framework.Path{
		{
			Pattern: introspectSelfPath,
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.handleIntrospectSelf,
					Summary:  "Tell the presented identity who it is",
					Description: "Returns the presented credential as Warden admits it: its type, the namespace it " +
						"belongs to, its principal and native identity, whether it is a human or an agent, and the " +
						"entity that claims it. With X-Warden-Role, says whether that role is granted. For a ticket, " +
						"when it expires and whether it is bound to a key. Names no group, fact or auth mount.",
					Responses: map[int][]framework.Response{
						http.StatusOK: {{
							Description: "The presented identity.",
							MediaType:   "application/json",
							Fields: map[string]*framework.FieldSchema{
								"credential":      {Type: framework.TypeString, Description: `"ticket", "jwt" or "certificate".`},
								"namespace":       {Type: framework.TypeString, Description: `The namespace the credential belongs to, "" for the root: where its roles are granted.`},
								"principal":       {Type: framework.TypeString, Description: "The principal a login with the credential is issued for."},
								"native_identity": {Type: framework.TypeString, Description: "The native identity an entity claims; absent when the auth mount names no alias source."},
								"kind":            {Type: framework.TypeString, Description: `"human" or "agent".`},
								"entity":          {Type: framework.TypeMap, Description: "The entity that claims the native identity, {name, id, state, governed}; null when none does."},
								"role":            {Type: framework.TypeMap, Description: "With X-Warden-Role, {name, granted}: whether the credential is granted that role; undecided is true when it is not granted while an auth mount could not decide."},
								"expires_at":      {Type: framework.TypeString, Description: "A ticket's expiry, RFC 3339."},
								"key_bound":       {Type: framework.TypeBool, Description: "Whether a ticket is bound to a key, so every request presenting it must prove that key."},
							},
						}},
						http.StatusUnauthorized: {{
							Description: "No credential was presented, or none of the namespace's auth mounts admits it.",
						}},
					},
				},
			},
			HelpSynopsis: "Tell the presented identity who it is",
			HelpDescription: "Admits the presented credential as sys/introspect/roles does and answers who it " +
				"is. The output names no group, fact or auth mount.",
		},
	}
}

// handleIntrospectSelf is the sys/introspect/self handler. Its discovery is the
// role-less leg's (requestDiscovery), so the credential is admitted once.
//
// The role-less leg ignores a role selection, so a role the header names is
// judged here, against the roles the discovery granted.
func (b *SystemBackend) handleIntrospectSelf(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	if discoveryRequestFromContext(ctx) == nil || !hasDiscoveryCredential(req) {
		return &logical.Response{StatusCode: http.StatusUnauthorized, Err: errDiscoveryNoCredential}, nil
	}
	d, err := b.core.requestDiscovery(ctx)
	if err != nil {
		return logical.ErrorResponse(logical.ErrInternal(err.Error())), nil
	}
	// The role-less leg refuses a credential nothing admitted before this
	// runs; this guards a call that came another way.
	if len(d.admitted) == 0 {
		return &logical.Response{StatusCode: http.StatusUnauthorized, Err: errRolelessNotAdmitted}, nil
	}
	first := d.admitted[0]

	ticket := req.TokenEntry() != nil && req.TokenEntry().Type == logical.TokenTypeTicket
	credential := "ticket"
	if !ticket {
		// The admitting mount's format says which credential it took, since a
		// request may present both a bearer and a certificate. The leg put
		// its identity token ID in req.ClientToken, so the bearer is read
		// from the request as presented, as discovery reads it.
		presented := &logical.Request{
			HTTPRequest: req.HTTPRequest,
			ClientToken: logical.StripBearer(req.HTTPRequest.Header.Get("Authorization")),
		}
		tc, _, err := b.core.transparentCredentialAt(namespace.ContextWithNamespace(ctx, d.ns), presented, first.mount)
		if err != nil {
			// The error names the mount: it goes to the log, and the caller
			// gets what the role-less leg answers for the same failure.
			b.core.logger.Error("introspect self: no credential at the admitting mount", logger.Err(err), logger.String("mount", first.mount))
			return logical.ErrorResponse(logical.ErrInternal("discovery failed")), nil
		}
		credential = "jwt"
		if tc.cert {
			credential = "certificate"
		}
	}

	kind := logical.EntityKindAgent
	if n := first.adm.Mount.Load(); n != nil && n.Kind != "" {
		kind = n.Kind
	}
	out := map[string]any{
		"credential": credential,
		"namespace":  d.ns.Path,
		"principal":  first.adm.PrincipalID,
		"kind":       kind,
		"entity":     nil,
	}
	if first.adm.AliasName != "" {
		out["native_identity"] = first.adm.AliasName
	}
	if e := first.membership.Entity; e != nil {
		out["entity"] = map[string]any{
			"name":     e.Name,
			"id":       e.ID,
			"state":    string(e.State),
			"governed": e.GovernedBy() != "",
		}
	}
	if name := req.HTTPRequest.Header.Get(api.RoleHeaderName); name != "" {
		granted := slices.ContainsFunc(d.granted, func(r *logical.Role) bool { return r.Name == name })
		role := map[string]any{"name": name, "granted": granted}
		// A mount that could not decide may be the one granting it: not
		// granted is then not an answer. Which mount stays unsaid.
		if !granted && d.failed > 0 {
			role["undecided"] = true
		}
		out["role"] = role
	}
	if ticket {
		out["expires_at"] = req.TokenEntry().ExpireAt.UTC().Format(time.RFC3339)
		out["key_bound"] = first.adm.Binding != nil
	}
	return b.respondSuccess(out), nil
}
