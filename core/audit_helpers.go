package core

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
)

// buildAuditRequest converts logical.Request to audit.Request. The request's
// headers and body are never copied: they carry the caller's credentials and,
// once a provider has prepared the upstream call, the minted ones.
func buildAuditRequest(req *logical.Request, ns *namespace.Namespace) *audit.Request {
	if req == nil {
		return nil
	}

	auditPath := req.AuditPath
	if auditPath == "" {
		auditPath = req.Path
	}

	// Strip namespace path from mount point for audit logging.
	// The namespace is already recorded separately in namespace_id and namespace_path,
	// so mount_point should be the namespace-relative path (e.g., "aws/" not "PROD/DEV/aws/").
	mountPoint := req.MountPoint
	if ns != nil && ns.Path != "" {
		mountPoint = strings.TrimPrefix(req.MountPoint, ns.Path)
	}

	auditReq := &audit.Request{
		ID:              req.RequestID,
		Operation:       string(req.Operation),
		Path:            auditPath,
		MountPoint:      mountPoint,
		MountType:       req.MountType,
		MountClass:      req.MountClass,
		ClientIP:        req.ClientIP,
		Unauthenticated: req.Unauthenticated,
		Streamed:        req.Streamed,
		Transparent:     req.Transparent,
	}

	if req.HTTPRequest != nil {
		auditReq.Method = req.HTTPRequest.Method
	}

	if ns != nil {
		auditReq.NamespaceID = ns.ID
		auditReq.NamespacePath = ns.Path
	}

	return auditReq
}

// buildAuditResponse converts logical.Response to audit.Response. Its headers
// and body are never copied, as for the request: a login's body holds the token
// it issued. The issued credential is recorded on its own, salted by the format.
func buildAuditResponse(resp *logical.Response, req *logical.Request, cred *credential.Credential) *audit.Response {
	if resp == nil {
		return nil
	}

	// Use the status code directly from the response.
	// For streaming responses, StatusRecordingWriter captures the real status code.
	// For non-streaming responses, backends set StatusCode explicitly.
	auditResp := &audit.Response{
		StatusCode: resp.StatusCode,
		MountClass: resp.MountClass,
		Streamed:   resp.Streamed,
		Warnings:   resp.Warnings,
	}

	if cred != nil {
		auditResp.Credential = buildAuditCredential(cred)
	}

	if resp.Auth != nil {
		auditResp.AuthResult = buildAuditAuthResult(resp.Auth)
	}

	// Copy upstream URL for streaming requests (for audit tracing)
	if req != nil && req.UpstreamURL != "" {
		auditResp.UpstreamURL = req.UpstreamURL
	}

	return auditResp
}

// buildAuditAuth converts logical.Auth and logical.TokenEntry to audit.Auth
func buildAuditAuth(auth *logical.Auth, te *logical.TokenEntry) *audit.Auth {
	if auth == nil && te == nil {
		return nil
	}

	auditAuth := &audit.Auth{}

	// Populate from TokenEntry (preferred source - more complete)
	if te != nil {
		auditAuth.TokenID = te.ID
		auditAuth.TokenAccessor = te.Accessor
		auditAuth.TokenType = te.Type
		auditAuth.PrincipalID = te.PrincipalID
		auditAuth.RoleName = te.RoleName
		auditAuth.Policies = te.Policies
		auditAuth.NamespaceID = te.NamespaceID
		auditAuth.NamespacePath = te.NamespacePath
		auditAuth.CreatedByIP = te.CreatedByIP
		auditAuth.MountAccessor = te.MountAccessor
		if adm := te.Admission; adm != nil {
			auditAuth.AliasName = adm.AliasName
			if n := adm.Mount.Load(); n != nil {
				auditAuth.EntityKind = n.Kind
			}
			if !adm.AuthTime.IsZero() {
				auditAuth.AuthTime = adm.AuthTime.Unix()
			}
			if adm.Binding != nil {
				auditAuth.DPoPJKT = adm.Binding.JKT
			}
			// A ticket on an identity path names no mount, so it takes no
			// role; the mount that admitted it is still the issuing one.
			if auditAuth.MountAccessor == "" && te.Type == logical.TokenTypeTicket {
				auditAuth.MountAccessor = adm.MountAccessor
			}
		}
		if e := te.Entity; e != nil {
			auditAuth.EntityID, auditAuth.EntityName, auditAuth.GovernedBy = e.ID, e.Name, e.GovernedBy()
		}

		if !te.ExpireAt.IsZero() {
			auditAuth.ExpiresAt = te.ExpireAt.Unix()
			auditAuth.TokenTTL = int64(time.Until(te.ExpireAt).Seconds())
		}
	}

	// Override/supplement from Auth if available
	if auth != nil {
		if auth.TokenAccessor != "" {
			auditAuth.TokenAccessor = auth.TokenAccessor
		}
		if auth.TokenType != "" {
			auditAuth.TokenType = auth.TokenType
		}
		if auth.PrincipalID != "" {
			auditAuth.PrincipalID = auth.PrincipalID
		}
		if len(auth.Policies) > 0 {
			auditAuth.Policies = auth.Policies
		}

		// Policy results
		if auth.PolicyResults != nil {
			auditAuth.PolicyResults = &audit.PolicyResults{
				Allowed: auth.PolicyResults.Allowed,
			}
			if len(auth.PolicyResults.GrantingPolicies) > 0 {
				policies := make([]string, len(auth.PolicyResults.GrantingPolicies))
				for i, gp := range auth.PolicyResults.GrantingPolicies {
					policies[i] = gp.Name
				}
				auditAuth.PolicyResults.GrantingPolicies = policies
			}
			// Surface the MCP decision into the audit record. The audit's
			// PolicyResults owns the wire shape; the in-memory MCPDecision
			// flows in from logical.Auth.MCPDecision via the request handler.
			if auth.MCPDecision != nil {
				auditAuth.PolicyResults.MCPDecision = auth.MCPDecision
			}
			auditAuth.PolicyResults.GitDecision = auth.GitDecision
			// Surface the path-level CEL condition decision (non-MCP paths)
			// so denials carry their reason. Already Sanitized at evaluation.
			// The condition's referenced inputs (incl. any agent.metadata.*
			// it read) ride ConditionResult.Inputs.
			if auth.Condition != nil {
				auditAuth.PolicyResults.Condition = auth.Condition
			}
			auditAuth.PolicyResults.DenyingPolicy = auth.DenyingPolicy
			if auth.PolicyRoleForm {
				auditAuth.PolicyResults.PolicyPathForm = audit.PolicyPathFormRole
			}
		}
	}

	// The verified RFC 8693 "act" chain flows in on the token entry (persisted
	// from the JWT "act" claim at login). auth.Actors is never populated at
	// request time, so te.Actors is the sole source.
	if te != nil && len(te.Actors) > 0 {
		auditAuth.Actors = toAuditActors(te.Actors)
	}

	return auditAuth
}

// toAuditActors translates the RFC 8693 "act" delegation chain from the logical
// layer into its audit-layer shape, issuer included where the inbound layer had
// one. It builds a fresh slice, so the entry never aliases the token entry's chain,
// which the token cache shares across requests.
func toAuditActors(actors []logical.ActorRef) []audit.ActorRef {
	if len(actors) == 0 {
		return nil
	}
	out := make([]audit.ActorRef, len(actors))
	for i, a := range actors {
		out[i] = audit.ActorRef{Subject: a.Subject, Issuer: a.Issuer}
	}
	return out
}

// buildAuditAuthResult converts logical.Auth (from login response) to
// audit.AuthResult. A login is an admission: it carries no role, no credential
// spec and no metadata, so the entry records none.
func buildAuditAuthResult(auth *logical.Auth) *audit.AuthResult {
	if auth == nil {
		return nil
	}

	return &audit.AuthResult{
		TokenType:   auth.TokenType,
		PrincipalID: auth.PrincipalID,
		Policies:    auth.Policies,
		TokenTTL:    int64(auth.TokenTTL.Seconds()),
	}
}

// buildAuditCredential converts credential.Credential to audit.Credential
// NOTE: credential.Data included raw - format layer HMAC salts via "response.credential.data"
func buildAuditCredential(cred *credential.Credential) *audit.Credential {
	if cred == nil {
		return nil
	}

	auditCred := &audit.Credential{
		CredentialID: cred.CredentialID,
		Type:         cred.Type,
		Category:     cred.Category,
		LeaseTTL:     int64(cred.LeaseTTL.Seconds()),
		LeaseID:      cred.LeaseID,
		TokenID:      cred.TokenID,
		SourceName:   cred.SourceName,
		SourceType:   cred.SourceType,
		SpecName:     cred.SpecName,
		Revocable:    cred.Revocable,
		// Shared, not copied: a credential's ids are never written once it is
		// published, so the entry of every request it serves reads them as they are.
		AssertionIDs: cred.AssertionIDs,
	}

	// Include credential data raw - format layer will HMAC salt it
	if cred.Data != nil {
		auditCred.Data = make(map[string]string, len(cred.Data))
		for k, v := range cred.Data {
			auditCred.Data[k] = v
		}
	}

	// Non-secret metadata (e.g. subject) — logged in clear unless an operator
	// opts a key into salt_fields.
	if cred.Metadata != nil {
		auditCred.Metadata = make(map[string]string, len(cred.Metadata))
		for k, v := range cred.Metadata {
			auditCred.Metadata[k] = v
		}
	}

	return auditCred
}

// buildRequestAuditEntry creates an audit.LogEntry for a request
func (c *Core) buildRequestAuditEntry(
	ctx context.Context,
	req *logical.Request,
	auth *logical.Auth,
	te *logical.TokenEntry,
	outerErr error,
) *audit.LogEntry {
	ns, _ := namespace.FromContext(ctx)

	entry := &audit.LogEntry{
		Type:      string(audit.EntryTypeRequest),
		Timestamp: time.Now().UTC(),
		Request:   buildAuditRequest(req, ns),
		Auth:      buildAuditAuth(auth, te),
	}
	stampRoleGrant(entry, req)
	stampDiscovery(entry, req)
	stampProof(entry, req)
	stampUserAttribution(entry, req)
	stampMCPClient(entry, req)
	stampGitPush(entry, req)

	if outerErr != nil {
		entry.Error = auditErrorText(outerErr)
	}

	return entry
}

// stampProof records the DPoP proof a bound ticket's request carried. A no-op
// for every other request.
func stampProof(entry *audit.LogEntry, req *logical.Request) {
	if entry == nil || req == nil || req.ProofID == "" {
		return
	}
	if entry.Auth == nil {
		entry.Auth = &audit.Auth{}
	}
	entry.Auth.ProofID = req.ProofID
}

// stampRoleGrant records how the request's role was decided when its token
// takes its role per request: the granting group, or why none granted it, and
// the caller's groups. A no-op for every other request, whose entry reads as
// before. The groups are copied: the slice is shared with the cached
// membership.
func stampRoleGrant(entry *audit.LogEntry, req *logical.Request) {
	rg := req.RoleGrant()
	if entry == nil || rg == nil {
		return
	}
	if entry.Auth == nil {
		entry.Auth = &audit.Auth{}
	}
	if rg.Granted() {
		entry.Auth.RoleGrantedBy = rg.GrantedBy
		entry.Auth.RoleGroupType = string(rg.GroupType)
	} else {
		entry.Auth.RoleDeniedReason = rg.DeniedReason
	}
	entry.Auth.IdentityStatus = rg.IdentityStatus
	if len(rg.Groups) > 0 {
		entry.Auth.Groups = slices.Clone(rg.Groups)
	}
}

// stampSponsored records the sponsor group a request on a sponsor path acted
// through. A no-op for every other request.
func stampSponsored(entry *audit.LogEntry, req *logical.Request) {
	if entry == nil || req == nil || req.SponsoredBy == "" {
		return
	}
	if entry.Auth == nil {
		entry.Auth = &audit.Auth{}
	}
	entry.Auth.SponsoredBy = req.SponsoredBy
}

// stampDiscovery records how a request on an identity path was admitted
// without a service token: the mounts that admitted its credential, with the
// principal each admitted, and how many roles were granted there; or that it
// ran anonymously. A no-op for every other request. The caller is never told
// any of it.
func stampDiscovery(entry *audit.LogEntry, req *logical.Request) {
	d := req.Discovery
	if entry == nil || d == nil {
		return
	}
	if entry.Auth == nil {
		entry.Auth = &audit.Auth{}
	}
	da := &audit.DiscoveryAuth{
		RolesGranted:         d.RolesGranted,
		Anonymous:            d.Anonymous,
		CredentialUnverified: d.CredentialUnverified,
	}
	if len(d.AdmittedBy) > 0 {
		da.AdmittedBy = make([]audit.AdmittedMount, len(d.AdmittedBy))
		for i, m := range d.AdmittedBy {
			da.AdmittedBy[i] = audit.AdmittedMount{Mount: m.Mount, PrincipalID: m.PrincipalID, AliasName: m.AliasName, EntityID: m.EntityID}
		}
	}
	entry.Auth.Discovery = da
}

// stampUserAttribution records the secondary (user) principal onto an audit
// entry's Auth block for per-user attribution — so a mint performed for a user is
// traceable to that user, with the auth mount that verified them, and the
// namespace and verified act chain a delegation assertion asserts for them. It is
// a no-op when the request carried no user principal. Identity only: the raw user
// credential is never logged.
func stampUserAttribution(entry *audit.LogEntry, req *logical.Request) {
	if entry == nil || req == nil || req.User == nil || req.User.TokenEntry == nil {
		return
	}
	if entry.Auth == nil {
		entry.Auth = &audit.Auth{}
	}
	ute := req.User.TokenEntry
	entry.Auth.User = &audit.UserAttribution{
		Subject:       ute.PrincipalID,
		MountAccessor: ute.MountAccessor,
		TokenID:       ute.ID,
		NamespaceID:   ute.NamespaceID,
		NamespacePath: ute.NamespacePath,
		Actors:        toAuditActors(ute.Actors),
	}
}

// stampMCPClient records the client's self-description on the audit entry.
//
// It rides the request descriptor rather than the authorization result
// because it took no part in one: the value is unverified, unauthenticated,
// and set by the caller. It is here so an operator reading a denial can tell
// which agent build produced it, and for nothing else.
//
// Stamped even when the request was refused — the client that sent a body
// Warden rejected is exactly the one an operator wants named.
func stampMCPClient(entry *audit.LogEntry, req *logical.Request) {
	if entry == nil || req == nil || req.MCPDescriptor == nil {
		return
	}
	desc := req.MCPDescriptor
	if desc.ClientInfoName == "" && desc.ClientInfoVersion == "" {
		return
	}
	if entry.Auth == nil {
		entry.Auth = &audit.Auth{}
	}
	// PolicyResults is allocated only when policy evaluation produced
	// results, and a request refused before that — which is exactly a
	// request worth attributing — has none.
	if entry.Auth.PolicyResults == nil {
		entry.Auth.PolicyResults = &audit.PolicyResults{}
	}
	entry.Auth.PolicyResults.MCPClient = &audit.MCPClientInfo{
		Name:    desc.ClientInfoName,
		Version: desc.ClientInfoVersion,
	}
}

// stampGitPush records what a git push asked for, with the answer of the
// entry's own git decision to each update. A no-op for every other request, for a
// push that could not be read, and for one with no update.
//
// Stamped even when the request was refused before policy was asked: a refused
// push is one an operator wants to see whole. A push with an update never goes
// through without policy, so the results made for it here rightly say that it
// was not allowed; one with no update can, which is why it is left out.
//
// The entry holds the first maxAuditedNames updates and options, each name cut
// as cutName does, and no value of an option: one can hold a secret.
func stampGitPush(entry *audit.LogEntry, req *logical.Request) {
	if entry == nil || req == nil || req.GitPush == nil {
		return
	}
	push := req.GitPush
	if push.ParseErr != nil || len(push.Updates) == 0 {
		return
	}
	if entry.Auth == nil {
		entry.Auth = &audit.Auth{}
	}
	if entry.Auth.PolicyResults == nil {
		entry.Auth.PolicyResults = &audit.PolicyResults{}
	}
	var verdicts []logical.GitRefDecision
	if d := entry.Auth.PolicyResults.GitDecision; d != nil {
		verdicts = d.Updates
	}

	g := &audit.GitPush{Signed: push.Signed}
	updates := push.Updates
	if len(updates) > maxAuditedNames {
		g.UpdatesTotal = len(updates)
		updates = updates[:maxAuditedNames]
	}
	g.Updates = make([]audit.GitRefUpdate, len(updates))
	for i := range updates {
		u := &updates[i]
		g.Updates[i] = audit.GitRefUpdate{
			Ref: cutName(stripCTL(u.Ref)), Action: string(u.Action), Old: u.Old, New: u.New,
		}
		if i < len(verdicts) {
			v := &verdicts[i]
			g.Updates[i].Decision, g.Updates[i].PolicyName = v.Decision, v.PolicyName
			g.Updates[i].MatchedRule = stripCTL(v.MatchedRule)
		}
	}

	options := push.Options
	if len(options) > maxAuditedNames {
		g.PushOptionsTotal = len(options)
		options = options[:maxAuditedNames]
	}
	if len(options) > 0 {
		g.PushOptions = make([]string, len(options))
	}
	for i := range options {
		g.PushOptions[i] = cutName(stripCTL(options[i].Name))
	}
	entry.Auth.PolicyResults.GitPush = g
}

// buildResponseAuditEntry creates an audit.LogEntry for a response
func (c *Core) buildResponseAuditEntry(
	ctx context.Context,
	req *logical.Request,
	resp *logical.Response,
	auth *logical.Auth,
	te *logical.TokenEntry,
	outerErr error,
) *audit.LogEntry {
	ns, _ := namespace.FromContext(ctx)

	var cred *credential.Credential
	if req != nil {
		cred = req.Credential
	}

	entry := &audit.LogEntry{
		Type:      string(audit.EntryTypeResponse),
		Timestamp: time.Now().UTC(),
		Request:   buildAuditRequest(req, ns),
		Auth:      buildAuditAuth(auth, te),
		Response:  buildAuditResponse(resp, req, cred),
	}
	stampRoleGrant(entry, req)
	stampSponsored(entry, req)
	stampDiscovery(entry, req)
	stampProof(entry, req)
	stampUserAttribution(entry, req)
	stampMCPClient(entry, req)
	stampGitPush(entry, req)

	// Capture error from multiple sources:
	// 1. outerErr - errors from request processing (e.g., routing errors)
	// 2. resp.Err - errors from backend handlers (e.g., validation errors)
	if outerErr != nil {
		entry.Error = auditErrorText(outerErr)
	} else if resp != nil && resp.Err != nil {
		entry.Error = auditErrorText(resp.Err)
	}

	return entry
}

// auditErrorText is err as an audit entry records it: one message per error
// a multierror gathers, joined with "; ", never its bulleted text. A single
// error reads as itself, as the client's response does.
func auditErrorText(err error) string {
	return strings.Join(logical.ErrorMessages(err), "; ")
}
