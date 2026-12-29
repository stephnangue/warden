---
name: troubleshooting
description: "Common agent failures on Warden: what each error means, what to retry, and what means 'ask the operator'."
category: shared
requires: []
---

# Troubleshooting

You reach Warden two ways: the **discovery** MCP server (`/v1/sys/mcp`,
tools `list_roles` and `read_skill`) and the **gateways** that do the work
(an MCP gateway pre-attached to your MCP client, or a non-MCP gateway you
call over HTTP). Errors surface as MCP tool errors or HTTP status codes —
branch on those, not on prose.

## Discovery errors (`list_roles` / `read_skill`)

| Symptom | Meaning | Action |
|---|---|---|
| `list_roles` errors: *"requires a JWT bearer token or TLS client certificate"* | no identity reached the endpoint | the identity is configured on the MCP client connection (the `Authorization` header set at attach time); it is missing or the JWT expired — refresh/re-attach |
| `list_roles` returns an empty list | no group in this namespace grants your identity a role | ask the operator to grant you one (a group rule or membership); don't guess role names |
| a role has no `url` or no `skill` (and `warnings` says why) | the operator has not wired that role to a provider, or its skill is missing | don't use that role or construct a URL for it — pick another role or ask the operator |
| a role's warning says *"built-in operator role"* | the role administers Warden itself; it is not reached through a provider | don't use it to do the work — pick a provider role |
| `read_skill` returns *skill "&lt;uri&gt;" not found* | the skill was removed after `list_roles` ran | call `list_roles` again; if the role still names it, ask the operator — don't fabricate an endpoint |

Discovery authorizes on identity alone (no role), under the namespace's
built-in policies, and every call is audited. A failure here is almost
always the presented credential, not a policy.

## Gateway errors (doing the work)

Whether you drive an MCP gateway (via the tools your client already exposes)
or a non-MCP gateway over HTTP, the authorization model is the same — the
role's policy decides. Branch on the status:

| Status | Meaning | Retry? |
|---|---|---|
| **400** *"no role selected"* | the request names no role | yes, with the role's `url` from `list_roles` — the role is its `role/<name>/` segment |
| **400** *"request body repeats a key"* or *"carries the same field in its URL and its body"* | Warden can't tell which of the two values the upstream would use | yes, once each field is sent a single time, in one place |
| **400** *"field name Warden can't read for certain"* or *"the same field as name and as name[key]"* | a query or form field's name starts with a space or has brackets that don't pair up, or the field is sent both plain and with brackets | yes, once every field is written one way: `name`, `name[key]` or `name[]` |
| **400** *"request body is JSON but its Content-Type is a form"* | the JSON body was sent without `Content-Type: application/json`: `curl -d` labels a body a form | yes, with `-H "Content-Type: application/json"` |
| **401** with `WWW-Authenticate: DPoP` | you presented a person's sign-in ticket (`wdt.…`), which works only with the key `warden login` keeps | no — present your own identity; if a person gave you the ticket on purpose, ask the operator for a mount that issues unbound ones |
| **401** (or MCP *"unauthorized"*) | identity missing or **JWT expired** (typical TTL 5–60 min; agents that hold a token for hours WILL hit this) | yes, after refreshing the token / re-attaching |
| **403** *"role … is not assumable"* or *"requires governed membership"* | no group grants you that role | only with a role `list_roles` lists for you; otherwise ask the operator |
| **403** *"requires proof of key possession"* | the role is granted only to a credential that proves its key, which a bearer JWT can't do; `list_roles` doesn't list it for you | only with a client certificate presented to Warden directly, not through a proxy; otherwise pick a listed role or ask the operator |
| **403** naming your *native identity* — *"is unclaimed"*, *"not governed"*, *"suspended"*, *"retired"* | the namespace requires every agent to be registered and sponsored, and you are not (or no longer) | no — ask the operator; no role works until they fix your registration |
| **403** with `WWW-Authenticate: Bearer` and an `error_description` naming a tool/method | the role's policy doesn't allow that call | only after switching to a role whose description matches the operation; if none fits, ask the operator — don't escalate |
| **404** | wrong gateway URL, mount, or namespace | no — re-read the role's `url` from `list_roles` (non-MCP) or the client config (MCP) before retrying |
| **409** *"namespace … is being created or deleted"* | the namespace isn't ready, or is going away | a few times with backoff; if it lasts, ask the operator |
| **5xx** | Warden or the upstream failed; the body often carries the upstream's text verbatim | bounded retry with backoff on transient upstream errors; a genuine Warden 500 is a bug to report |

**`git push`:** a refused push never changes the repository. Read what git
prints, not its last line:

| git prints | Meaning | Retry? |
|---|---|---|
| `[remote rejected] … (Warden git policy: …)` | the role doesn't allow that branch, tag or push option | only with a change: a branch name the role allows, or without the option. *"no git policy covers this path"* means the role can't push there at all: ask the operator |
| `[remote rejected] … (Warden: …)` or `remote: Warden: …` | the role can't push, you don't hold it, or your JWT expired | see the **401** and **403** rows above |
| `[remote rejected] … run it with -c http.proactiveAuth=basic)` | the push needs a signed-in user, and git can't ask for one on a push this large | yes, with `git -c http.proactiveAuth=basic push …`, so that git asks first |
| `HTTP 400` or `HTTP 405`, or *"a git push is served at &lt;repo&gt;.git/git-receive-pack only"* | the remote's URL has no `.git` at its end, or has it in another letter case | yes, with the remote's URL ending in `.git` |
| `HTTP 403` and no reason | the push was refused and the reason couldn't be sent: it is larger or slower than the mount allows, or has thousands of refs | once, with fewer commits or refs; then ask the operator |

**Policy-filtered `tools/list`:** an MCP gateway lists only the tools the
role allows. Fewer tools than you expected is not an error — it *is* the
role's grant. If the tool you need isn't listed, that role can't call it.

**SigV4 providers:** a stale JWT does not surface as 401. On AWS, Warden
answers 403 in the service's own error shape — `InvalidClientTokenId`,
`AuthFailure` (EC2), `InvalidAccessKeyId` (S3) or
`UnrecognizedClientException` (JSON APIs). On Scaleway S3 it surfaces as
`SignatureDoesNotMatch`. Same fix: refresh and retry.

## Sensitive-field handling

Treat any value that was sensitive on the way in as secret on the way out —
never log request bodies or echo credentials into your context; responses
are masked server-side, but a leaked input can still surface.
