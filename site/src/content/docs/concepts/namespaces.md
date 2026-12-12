---
title: "Namespaces"
updated: v0.23
---

A **namespace** is Warden's isolation boundary — its unit of multi-tenancy.
Every [provider](/concepts/providers/) mount, [auth method](/auth-methods/),
[role](/identity/roles/), [policy](/identity/policies/), [credential](/concepts/credentials/) source and
spec, and [token](/identity/tokens/) belongs to exactly one namespace, and the boundary
between namespaces is hard: configuration in one is invisible to another, and a
policy in one cannot grant access in, or even name, another.

Namespaces let a single Warden serve many independent tenants — teams, products,
environments — each with its own mounts, identities, and policies, on shared
infrastructure.

## The Root Namespace

Every server has a **root namespace**. It is the top of the tree, its path is the
empty string `""`, and it is addressed with no namespace prefix at all
(`/v1/sys/...`, `/v1/<mount>/...`). The root namespace always exists, cannot be
deleted, and is where server-wide operations live (see
[Root-only operations](#root-only-operations)).

## Hierarchy

Namespaces are **hierarchical**. A namespace has a path like `team-a/` or
`team-a/service-b/`, and a child can only be created beneath a parent that
already exists. Paths are canonicalized to always end in `/`. A path with an
empty, `.` or `..` segment (`team-a//b/`, `team-a/../b/`) is refused with 400. So
is a new path with a segment named `auth`, `sys`, `role` or `gateway`, which
Warden uses in its own URLs.

```
""                       ← root
├── team-a/
│   └── team-a/service-b/
└── team-c/
```

There is no fixed depth limit. Each namespace is identified three ways:

- **Path** — the addressable, hierarchical name (`team-a/service-b/`).
- **ID** — a short, stable, human-friendly accessor.
- **UUID** — the internal identifier used to prefix the namespace's storage,
  giving each namespace a fully separate slice of the backend.

A namespace's own record (its path, metadata and settings) is kept with its
parent, not inside the namespace. That is why only the parent writes it: see
[Managing namespaces](#managing-namespaces).

## What Is Isolated

Everything operational is scoped to a namespace and stored under that namespace's
own storage prefix:

- provider mounts and auth-method mounts,
- roles and policies,
- the identity store: entities and groups,
- credential sources and specs,
- tokens, and their rotation and expiration state.

Creating a mount, writing a policy, or issuing a token happens *in* a namespace
and is visible only there. Deleting a namespace tears all of it down together
(see [Lifecycle](#managing-namespaces)).

### The one cross-namespace rule

The boundary is one-directional along the hierarchy: a [token](/identity/tokens/) issued
in a **parent** namespace is valid in that namespace **and all of its
descendants**, but never in a sibling or an ancestor. This is the *only* way
identity crosses a namespace line — a child's token cannot reach up to its
parent, and unrelated namespaces are completely sealed from one another.

A pipeline that presents its own JWT or certificate can do the same: it says in
`WARDEN_AUTH_NAMESPACE` which namespace above admits it. See
[A credential from a namespace above](/identity/authentication/#a-credential-from-a-namespace-above).

### People are administered centrally

The same rule applies to a person's [ticket](/identity/human-operators/). A
ticket issued by an `oidc` mount in a parent acts in that namespace and every
namespace below it, and its role is always granted by the **parent's** groups
and roles, whichever namespace the request goes to. Enable one `oidc` mount in
root and write the groups there: people sign in once and are administered
from one place. A child's own groups never grant a role to a parent's ticket.
A tenant that runs its own sign-in enables an `oidc` mount in its namespace
instead. See [Human operators](/identity/human-operators/#namespaces).

## Addressing a Namespace

A request carries its namespace the same two ways the
[provider routing](/concepts/providers/#namespace-in-the-request) examples show — and
they are equivalent because Warden prepends the header to the path and resolves
the longest matching namespace prefix:

- **In the path**, right after the API prefix: `/v1/team-a/<mount>/...`.
- **In the `X-Warden-Namespace` header**, leaving it out of the URL. The CLI sets
  this from `WARDEN_NAMESPACE`.

The two even combine: a header naming a parent plus a path under a child resolves
to the child. The root namespace needs neither. A mount's agent-facing URL is
always reported with its namespace baked in (`/v1/team-a/<mount>/...`).

## Root-only Operations

Namespace-scoped management works in **any** namespace: mounts, auth methods,
policies, roles, tokens, credentials, and nested `namespaces` are all created and
managed inside whichever namespace the request resolves to.

Server-wide and operational endpoints, however, are restricted to the **root
namespace**. Attempting one in a child namespace returns *"operation unavailable
in namespaces."* These include the seal/unseal and `init` lifecycle, key
rotation and rekey, audit and CORS configuration, raw storage access, metrics
and health, and the other `sys/` endpoints that act on the server as a whole
rather than on a tenant's resources.

The principle: a namespace governs its own tenants' mounts and identities; it
does not touch the server everyone shares.

## Implicit Auth per Namespace

A namespace can name one auth mount that checks the JWTs and certificates sent to
Warden's own API there: its **`auto_auth_path`**. With it, a pipeline presents its
own credential and needs no Warden token. A [provider](/concepts/providers/) has
an `auto_auth_path` of its own, for gateway requests.

Set it from inside the namespace, once the mount is enabled:

```bash
warden -n team-a auth enable jwt -path=ci
warden -n team-a identity config write -auto-auth-path=auth/ci/
```

It is part of the namespace's identity configuration, not of its
`custom_metadata`, where v0.22.0 kept it: a write that puts it there is refused
with 400. See
[Implicit authentication](/identity/authentication/#implicit-authentication).

## Built-in Roles per Namespace

The [built-in operator roles](/identity/built-in-roles/) (`warden-admin`,
`warden-provider-admin`, `warden-security-admin`, `warden-viewer`) exist in
a namespace only when it has them:

- **Root always has them.**
- **Any other namespace has them when its parent sets `enable_builtin_roles`**
  on the namespace's record. A namespace cannot turn them on for itself,
  since only its parent writes its record.
- **Not inherited.** `acme/dev/` does not have them because `acme/` does.
  Whoever writes `acme/dev/`'s record decides for it.
- **Turning it off is refused** while a group of the namespace still grants
  one of them. The refusal names each group, its type and the role.

A fifth role, [`warden-root`](/identity/built-in-roles/#warden-root), is for
emergencies and exists in root only.

```bash
warden namespace create acme -enable-builtin-roles
warden namespace update acme -enable-builtin-roles=false
```

## Managing Namespaces

Namespaces are created, read, listed, updated, and deleted from the CLI. The
path is positional; `custom_metadata` is set with repeatable `-metadata` flags:

```bash
warden namespace create team-a
warden namespace create team-a/service-b -metadata=env=prod -metadata=owner=platform

warden namespace read   team-a            # id, uuid, path, custom_metadata, enable_builtin_roles, locked, tainted
warden namespace list                     # -recursive / -R to descend; -include-parent
warden namespace update team-a -metadata=env=staging
warden namespace delete team-a            # prompts; -f to skip
```

Namespaces live under `sys/namespaces/<path>`. The path is relative to the
namespace the request runs in. A few lifecycle rules:

- **The parent writes the record.** A namespace is created and updated from
  its parent or an ancestor. A write from inside a namespace to itself is
  refused with 400 (`refusing to modify a namespace from inside it; write it
  from its parent`), so a tenant cannot change its own metadata or settings.
- **Creating and updating are two permissions.** Creating takes the `create`
  capability on `sys/namespaces/<path>`, and updating takes `update`. Creating
  one that exists is refused with 409, and updating one that doesn't with 404.
- **Deletion cascades.** Removing a namespace revokes its tokens and clears its
  mounts, policies, and credential configuration in one operation; large
  deletions run asynchronously.
- **No deleting a non-empty parent.** A namespace that still has child namespaces
  cannot be deleted — remove the children first.
- **Root is permanent.** The root namespace cannot be deleted.

The `read` output also reports two status fields: `tainted` (the namespace is
mid-creation or mid-deletion and should be treated as transient) and `locked`.

## See Also

- [Authentication](/identity/authentication/) — identity is established within a namespace.
- [Tokens](/identity/tokens/) — the parent→descendant validity rule in detail.
- [Built-in roles](/identity/built-in-roles/) — what `enable_builtin_roles` turns on.
- [Human operators](/identity/human-operators/) — central and tenant sign-in.
- [Policies](/identity/policies/) — per-namespace, isolated authorization.
- [Providers](/concepts/providers/) — namespace addressing on gateway requests.
- [Credentials](/concepts/credentials/) — sources and specs are namespace-scoped.
