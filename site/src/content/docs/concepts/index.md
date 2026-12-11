---
title: "Warden Concepts"
---

A guided tour of how Warden works. The pages are ordered for a first read — top to
bottom takes you from running a server, through the identity and authorization
model, into how it brokers access and the agent-facing features, and out to
multi-tenancy and production operations. Every page is cross-linked, so you can
also jump straight to a topic.

## Getting started

- [Dev Server](/concepts/dev-server/) — spin up an in-memory Warden in one command to
  follow along.
- [CLI Reference](/cli/) — the `warden` command: connecting to a
  server, global flags, output formats, and a page per command.

## Identity and policy

How a caller proves who it is and what that lets it do. Start with the
[Identity & policy](/identity/) section: it follows a request through
authentication, the roles groups grant it, and authorization.

- [Authentication](/identity/authentication/) — the credentials Warden accepts, implicit
  authentication, and the facts an auth mount records.
- [Auth Methods](/auth-methods/) — per-method setup guides for the
  certificate, JWT, OIDC, Kubernetes, and SPIFFE backends.
- [Tokens](/identity/tokens/) — what authentication produces: identity tokens, service
  tokens and tickets, and the root token.
- [Groups](/identity/groups/) and [Roles](/identity/roles/) — how a caller comes to hold
  a role on each request, and what the role names.
- [Entities](/identity/entities/) and [Sponsors](/identity/sponsors/) — registering an
  agent, and the people who answer for it.
- [Policies](/identity/policies/) — capability-based authorization, path matching, and
  request-content rules.
- [CEL Condition Cookbook](/identity/cel-conditions/) — worked recipes for the `condition`
  expression, grouped by whether they gate on the agent alone or on the user it acts for.

## Brokering access

What Warden actually does: mint or fetch the upstream credential and inject a scoped one
into each proxied request, so the workload reaches the upstream without ever holding a
credential of its own. Warden need not hold a secret to do it — it can federate with the
upstream, or chain the secret from your own store per request.

- [Credentials](/concepts/credentials/) — sources, specs, drivers, lifetime, and
  rotation.
- [Credential drivers](/credential-drivers/) — a reference page per
  driver: config keys, mint methods, credential types, and rotation behaviour.
- [Providers](/concepts/providers/) — the gateway mounts that authenticate, authorize,
  inject a credential, and proxy to an upstream.
- [Model Context Protocol](/concepts/mcp/) — fronting MCP servers and authorizing
  individual tool calls.

## Federation and keyless identity

Letting an upstream trust *who the caller is* instead of *what secret Warden holds* — so
Warden can broker access while storing nothing.

- [Warden as an OIDC issuer](/federation/oidc-issuer/) — mint short-lived, signed
  identity assertions, sign them with a key that can live in an external KMS, and publish
  the verification keys to internet-facing upstreams.
- [Keyless credential sources](/federation/keyless-credentials/) — federate an assertion
  for a short-lived cloud credential, holding no stored secret.
- [Assertion claims](/federation/assertion-claims/) — how the assertion is scoped:
  audience, resource, metadata, and per-user.
- [Credential chaining](/federation/credential-chaining/) — source a standing secret from
  a keyless-federated vault per request, storing nothing at Warden.

## For AI agents

- [An agent that holds no credential](/identity/authentication/#an-agent-that-holds-no-credential) —
  how Agent Substrate presents an agent's identity to Warden on its behalf.
- [Discovery and Skills](/concepts/discovery-and-skills/) — how an agent learns, at
  runtime, what it may do and how.
- [Delegation](/concepts/delegation/) — carrying the on-behalf-of chain into the audit
  trail.

## Multi-tenancy and audit

- [Namespaces](/concepts/namespaces/) — the hard isolation boundary for every mount,
  policy, and token.
- [Audit](/concepts/audit/) — the forensic record of every request, with secrets hashed.
- [Audit Devices](/audit-devices/) — setup guides for enabling and
  configuring the sinks that receive the audit log.

## Running in production

- [Seal and Unseal](/concepts/seal-unseal/) — the barrier, auto-unseal, and the seal
  types.
- [Storage](/concepts/storage/) — the encrypted-at-rest backend.
- [High Availability](/concepts/high-availability/) — active/standby clustering over the
  shared storage backend.

---

For how these pieces fit together at a glance, see the
[Architecture](/architecture/) overview.
