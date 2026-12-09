// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"net/http"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logical"
)

// pathRootToken exposes GET sys/root-token, whether a root token exists, and
// PUT/POST sys/root-token/revoke, which revokes it. Both are root paths
// (sudo) and unavailable in namespaces (restrictedSysAPIs).
func (b *SystemBackend) pathRootToken() []*framework.Path {
	revoke := &framework.PathOperation{
		Callback: b.handleRootTokenRevoke,
		Summary:  "Revoke the root token",
		Description: "Revokes every root token storage holds. The caller must hold warden-admin " +
			"or warden-root on this request, so the root token can't revoke itself: whoever " +
			"drops it has shown that another way in works. Answers 200 whether or not a root " +
			"token existed, with how many were revoked.",
		Responses: map[int][]framework.Response{
			http.StatusOK:       {{Description: "Revoked, or there was no root token."}},
			http.StatusConflict: {{Description: "The caller does not hold warden-admin or warden-root."}},
		},
	}
	return []*framework.Path{
		{
			Pattern: "root-token$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.handleRootTokenRead,
					Summary:  "Read whether a root token exists",
				},
			},
			HelpSynopsis: "Read whether a root token exists",
			HelpDescription: "Answers exists: true while a root token minted by a manual init is still " +
				"valid. Requires sudo, in the root namespace.",
		},
		{
			Pattern: "root-token/revoke$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: revoke,
				logical.CreateOperation: revoke,
			},
			HelpSynopsis: "Revoke the root token",
			HelpDescription: "Revokes every root token storage holds. It takes no body. Only a caller " +
				"granted warden-admin or warden-root may call it; anyone else, the root token " +
				"included, is refused with 409. Safe to run twice. Requires sudo, in the root namespace.",
		},
	}
}

// handleRootTokenRead handles GET sys/root-token.
func (b *SystemBackend) handleRootTokenRead(_ context.Context, _ *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	exists := b.core.tokenStore != nil && b.core.tokenStore.rootTokenManager.Has()
	return b.respondSuccess(map[string]any{"exists": exists}), nil
}

// handleRootTokenRevoke handles PUT sys/root-token/revoke. The role check is
// the handler's: the path's sudo lets the root token and any role with sudo
// here through, and only the two built-ins that administer everything may
// drop it. A role is on the request's own copy of the token entry; the root
// token carries none.
func (b *SystemBackend) handleRootTokenRevoke(_ context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	te := req.TokenEntry()
	if te == nil || (te.RoleName != "warden-admin" && te.RoleName != builtinRootRole) {
		return logical.ErrorResponse(logical.ErrConflict(
			"revoke the root token signed in with warden-admin or warden-root, which proves another way in works")), nil
	}
	if b.core.tokenStore == nil {
		return b.respondSuccess(map[string]any{"revoked": 0, "message": "no root token exists"}), nil
	}
	n, err := b.core.tokenStore.RevokeRootToken()
	if err != nil {
		return nil, err
	}
	data := map[string]any{"revoked": n}
	if n == 0 {
		data["message"] = "no root token exists"
	}
	return b.respondSuccess(data), nil
}
