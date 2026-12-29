---
name: gitlab
description: "Call the GitLab REST and GraphQL APIs or clone/push Git repos through Warden — without holding a GitLab access token. Covers REST (read projects, manage issues, trigger pipelines), GraphQL and Git smart-HTTP (clone, fetch, push)."
category: provider-guide
provider: gitlab
requires: []
upstream: GitLab REST API (gitlab.com/api/v4 or self-hosted /api/v4), GraphQL API (/api/graphql) and Git smart-HTTP (same host)
---

# GitLab through Warden

## What it does

Warden proxies GitLab REST and GraphQL requests. The agent calls a Warden
URL; Warden authenticates the caller (JWT/cert), resolves the chosen
role's GitLab credential — an access token it mints, or one fetched
from a secret store or held by Warden — injects it as
`Authorization: Bearer <token>`, and forwards to GitLab. The agent
**never holds an access token**.

## Configure the CLI/SDK

`<gateway-url>` is the `url` of the role you chose, as returned by the
`list_roles` discovery tool. Prepend `$WARDEN_ADDR` (the address you already
used to discover your roles). Each role has its own `url`: to act under a
*different* role, use that role's `url`.

Present your identity on every call: `Authorization: Bearer <jwt>`, or an mTLS
client certificate. A `401` means the JWT expired (typical TTL 5–60 min) —
refresh and retry.

A role that acts for a user takes two identities on each call: **the user** as
`Authorization: Bearer <user-token>`, and **the agent** as an mTLS client
certificate or `X-Warden-Agent-Token: <jwt>`. GitLab then sees that user. For
Git, the user's token is the password in the clone URL. A `401` means the
user's token is missing or expired. A `403` before GitLab answers means you
can't act for this user: their token doesn't name you, or they have no active
GitLab account. Retrying won't help: ask the user or the operator.

```bash
URL pattern : $WARDEN_ADDR<gateway-url>api/v4/<gitlab-api-path>
Auth header : Authorization: Bearer <jwt>
```

Unlike GitHub (which proxies REST off the host root), GitLab's REST
API lives under `/api/v4/`, so the gateway path includes `api/v4/`
**after** the `gateway/` segment.

For `curl` or any HTTP client: rewrite the GitLab host (including
`/api/v4`) to `$WARDEN_ADDR<gateway-url>api/v4` and
add the bearer token.

## Examples

(Examples use a concrete `<gateway-url>` of `/v1/gitlab/role/repo-reader/gateway/`;
substitute your role's `url`.)

List projects you're a member of:
```bash
curl -H "Authorization: Bearer <jwt>" \
  $WARDEN_ADDR/v1/gitlab/role/repo-reader/gateway/api/v4/projects?membership=true
```

Read a specific project's issues:
```bash
curl -H "Authorization: Bearer <jwt>" \
  "$WARDEN_ADDR/v1/gitlab/role/repo-reader/gateway/api/v4/projects/<id>/issues"
```

Open an issue (operator must grant a write-capable role):
```bash
curl -X POST -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"title":"Bug","description":"..."}' \
  "$WARDEN_ADDR/v1/gitlab/role/issue-writer/gateway/api/v4/projects/<id>/issues"
```

Read a file, naming the project and the file by path (`/` written `%2F`):
```bash
curl -H "Authorization: Bearer <jwt>" \
  "$WARDEN_ADDR/v1/gitlab/role/repo-reader/gateway/api/v4/projects/team%2Fapp/repository/files/lib%2Fclass.rb/raw?ref=main"
```

Query GraphQL (a JSON `POST` to `/api/graphql`, no `/api/v4`):
```bash
curl -X POST -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"query":"query($p: ID!) { project(fullPath: $p) { name } }","variables":{"p":"team/app"}}' \
  "$WARDEN_ADDR/v1/gitlab/role/repo-reader/gateway/api/graphql"
```

Client libraries take `$WARDEN_ADDR<gateway-url>` as GitLab's address, with
no `/api/v4`: they add it.

| Client | Setup |
|---|---|
| python-gitlab | `gitlab.Gitlab(url="$WARDEN_ADDR<gateway-url>", oauth_token="<jwt>")` |
| client-go | `gitlab.NewOAuthClient("<jwt>", gitlab.WithBaseURL("$WARDEN_ADDR<gateway-url>"))` |
| glab | `GITLAB_HOST` is Warden's host, `GITLAB_SUBFOLDER` the path of `<gateway-url>`, `GLAB_API_PROTOCOL` the scheme, and `GITLAB_TOKEN` the JWT |

client-go's `GraphQL.Do`, which most glab commands use too, drops the path
and calls `/api/graphql` on the host. Point it at `$WARDEN_ADDR` and add the
headers `X-Warden-Provider: <mount>` and `X-Warden-Role: <role>`, and
`X-Warden-Namespace: <namespace>` outside the root namespace.
python-gitlab reprints a GraphQL query before sending it, so a role that
allows only certain queries may refuse it: send those with an HTTP client.

## Quirks

- **The injected header is `Authorization: Bearer <token>`** —
  Warden swaps your `Authorization: Bearer <jwt>` (incoming)
  for the credential token (outgoing). GitLab accepts the same Bearer
  shape for OAuth2 tokens, personal access tokens, and project/group
  access tokens.
- **Prefer `Authorization` to `PRIVATE-TOKEN`.** A client that only speaks
  GitLab's native header can send the JWT there, and Warden strips it
  before proxying. It always carries the agent, never the user a role
  acts for.
- **Name a project, group, file or branch by path with its slashes
  encoded**: `projects/team%2Fapp/issues`. If GitLab answers `404` for a
  project you can see, the mount may forward paths decoded: use the
  numeric project ID.
- **Paging**: follow the `Link` header's `next` as it is. It points back at
  Warden. If it names the GitLab host instead, don't follow it: raise
  `page` yourself, on the same `<gateway-url>`.
- **GraphQL takes one shape**: a `POST` with `Content-Type: application/json`
  whose body is one object with a string `query`, and only `variables`,
  `operationName`, `extensions` or `remove_deprecated` beside it, and
  nothing in the URL after `/api/graphql`: send `remove_deprecated` in the
  body. Batches, a query string and `/api/glql` are refused (`400`). A role
  may allow only certain queries, word for word.
- **Label every `POST` body** with its `Content-Type`, or it is refused
  (`415`). Send the method you mean: a form's `_method` field is refused,
  and method override headers are dropped.
- **You can't manage the role's own token.** Rotating or revoking it,
  adding a personal access token or an SSH key for its user, and the
  GraphQL mutations that do the same are refused (`403`). Reading tokens
  is allowed.
- **Self-hosted instances** point Warden at the instance URL (e.g.
  `https://gitlab.example.com`); ask the operator which host the mount
  fronts. The same `gitlab_address` covers both REST and Git.
- **Rate limits propagate from GitLab**. Warden does not retry; back
  off when you see `429 Too Many Requests`.
- **A `403` from GitLab can mean the role's token lacks one permission**
  (a token can be limited to named projects and actions). Retrying will
  not help: ask the operator. Cloning needs the Code Download permission,
  pushing Code Push.

## Git

The same mount also proxies Git smart-HTTP (`git clone`, `fetch`, `push`)
to the configured `gitlab_address`. REST and Git share the mount; the
provider dispatches per-request based on path shape — `.git/info/refs`,
`.git/git-upload-pack`, and `.git/git-receive-pack` route to GitLab
with HTTP Basic Auth instead of the REST `Authorization: Bearer`.

(Examples use a concrete `<gateway-url>` of `/v1/gitlab/role/repo-reader/gateway/`;
substitute your role's `url`.)

### Clone

The clone URL carries the Warden role as the Basic Auth username and
the Warden JWT as the password. Substitute `<role>` and the mount path:

Git embeds Basic Auth between scheme and host in the clone URL, so
split `$WARDEN_ADDR` — `${WARDEN_ADDR%%://*}` is the scheme,
`${WARDEN_ADDR#*://}` is the host (and port if present):

```bash
git clone "${WARDEN_ADDR%%://*}://<role>:<jwt>@${WARDEN_ADDR#*://}/v1/gitlab/gateway/<group>/<repo>.git"
```

Note: Git smart-HTTP paths use `<group>/<repo>.git` directly off the
mount's `gateway/` segment — no `/api/v4/` here, since Git is a
separate protocol from REST.

Git's credential helpers cache on URL+username, so each role gets a
distinct cache entry — switching roles does not invalidate the other's
cache. Subsequent `pull`/`push` against the cloned remote re-use the
same role automatically.

To keep the JWT out of shell history and `.git/config`:
```bash
git config --global credential.helper "cache --timeout=900"
```

### Header-routed alternative

If you prefer a clone URL that looks like a real Git URL, pass the
mount and namespace as headers via `http.extraheader` instead. Both come
straight out of `<gateway-url>` (`/v1/<namespace>/<mount>/role/<role>/gateway/`):
`X-Warden-Provider` is the `<mount>` segment and `X-Warden-Namespace` is
the `<namespace>` segment.

```bash
git -c http.extraheader="X-Warden-Provider: <mount>" \
    -c http.extraheader="X-Warden-Namespace: <namespace>" \
    clone "${WARDEN_ADDR%%://*}://<role>:<jwt>@${WARDEN_ADDR#*://}/<group>/<repo>.git"
```

`http.extraheader` persists into `.git/config` at clone time, so both
headers carry through to follow-up operations automatically.

### Push

Your role decides which branches and tags you may create, update or delete,
and which push options you may send. One ref or option that it doesn't allow
refuses the whole push, and nothing changes. Git prints the reason for each
ref:

```console
 ! [remote rejected] main -> main (Warden git policy: update of branch main is not allowed)
```

- *"creation / update / deletion of … is not allowed"*: push to a branch name
  your role allows, then open a merge request. The role's `description` may
  give the names; if not, ask the operator. Forcing doesn't help.
- *"not applied because …"*: this ref is allowed, and the reason is that of
  another one. Push it alone.
- *"push option … is not allowed"*: push again without that `-o`. The message
  has the option's main name: `-o mr.create` reads as `merge_request.create`.
- *"push option … is not one this host is known to take"*: check its
  spelling, or push without it.
- *"no git policy covers this path"*: your role can't push to this repository.
  No other branch will work: ask the operator.

### Quirks

- **Basic Auth username is `oauth2`** on the upstream call — Warden
  formats the credential as `Basic base64(oauth2:<access-token>)`,
  which is GitLab's published convention for OAuth2 tokens and also
  accepted for personal/project/group access tokens. The username slot
  on your **clone URL** is still the Warden role; Warden re-encodes it
  on the upstream side.
- **Role precedence**: `X-Warden-Role` header > path-embedded
  `/role/<r>/` > Basic Auth username (Git smart-HTTP only) >
  `default_role`. Per-clone role selection via the username works even
  when a mount-level `default_role` is set.
- **Cert-auth clients** need no credentials in the clone URL when the
  role is in it, as in your role's `url`:
  `git clone "$WARDEN_ADDR<gateway-url><group>/<repo>.git"`. If Git
  still asks for a username, put the role and any placeholder password
  in the URL (`<role>:x@`): Git requires a non-empty Basic Auth
  password once it is challenged.
- **Body size**: large pushes need `git_max_body_size` raised on the
  mount (default 2 GiB, max 10 GiB), and the mount `timeout` raised to
  match. Only the operator can raise them.
- **Not in scope**: LFS, partial clone, submodules with embedded
  credentials.
