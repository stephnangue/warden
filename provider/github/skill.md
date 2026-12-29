---
name: github
description: "Call the GitHub REST API or clone/push Git repos through Warden — without holding a GitHub PAT. Covers REST (read repos, manage issues, push releases) and Git smart-HTTP (clone, fetch, push)."
category: provider-guide
provider: github
requires: []
upstream: GitHub REST API (api.github.com or GHE) and Git smart-HTTP (github.com or GHE)
---

# GitHub through Warden

## What it does

Warden proxies GitHub REST API requests. The agent calls a Warden
URL; Warden authenticates the caller (JWT/cert), resolves the chosen
role's GitHub credential — an App installation token it mints, or a
PAT fetched from a secret store or held by Warden — injects it as
`Authorization: token <token>` plus a default `X-GitHub-Api-Version`
header, and forwards to GitHub. The agent **never holds a token**.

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
certificate or `X-Warden-Agent-Token: <jwt>`. GitHub then sees that user. For
Git, the user's token is the password in the clone URL. A `401` means the
user's token is missing or expired. A `403` before GitHub answers means you
can't act for this user: their token doesn't name you, or they never granted
access. Retrying won't help: ask the user or the operator.

```bash
URL pattern : $WARDEN_ADDR<gateway-url><github-api-path>
Auth header : Authorization: Bearer <jwt>
```

Pick the client below. All three set the GitHub host to `$WARDEN_ADDR<gateway-url>`
and switch role by using the target role's `<gateway-url>` (or sending an
`X-Warden-Role` header).

(Examples use a concrete `<gateway-url>` of `/v1/github/role/repo-reader/gateway/`;
substitute your role's `url`.)

### curl / raw HTTP

Rewrite the GitHub host to `$WARDEN_ADDR<gateway-url>` and add the bearer token.

List your authenticated user's repos:
```bash
curl -H "Authorization: Bearer <jwt>" \
  $WARDEN_ADDR/v1/github/role/repo-reader/gateway/user/repos
```

Read a specific repo's issues:
```bash
curl -H "Authorization: Bearer <jwt>" \
  $WARDEN_ADDR/v1/github/role/repo-reader/gateway/repos/myorg/myrepo/issues
```

Open an issue (operator must grant a write-capable role):
```bash
curl -X POST -H "Authorization: Bearer <jwt>" \
  -H "Accept: application/vnd.github+json" \
  -H "Content-Type: application/json" \
  -d '{"title":"Bug","body":"..."}' \
  $WARDEN_ADDR/v1/github/role/issue-writer/gateway/repos/myorg/myrepo/issues
```

Read the user's profile, under a role that acts for a user:
```bash
curl -H "Authorization: Bearer $USER_TOKEN" -H "X-Warden-Agent-Token: $AGENT_JWT" \
  $WARDEN_ADDR/v1/github/role/for-user/gateway/user
```

### gh CLI

`gh`'s high-level subcommands build their own request paths and can't be pointed
at a Warden gateway, but `gh api` takes a full URL and calls any REST endpoint.
Point it at `$WARDEN_ADDR<gateway-url>` and pass the bearer token — exactly like
curl.

```bash
# gh refuses to run with no token configured; the value is unused because the
# real credential is the Authorization header below. Any placeholder works.
export GH_TOKEN="unused-real-credential-is-the-authorization-header"

# Prepend $WARDEN_ADDR to the role's <gateway-url>, then append the REST path.
gh api "$WARDEN_ADDR/v1/github/role/repo-reader/gateway/repos/myorg/myrepo" \
  -H "Authorization: Bearer <jwt>"

# --paginate and --jq work through the proxy:
gh api --paginate "$WARDEN_ADDR/v1/github/role/repo-reader/gateway/user/repos" \
  -H "Authorization: Bearer <jwt>" --jq '.[].full_name'
```

- **Auth**: pass `-H "Authorization: Bearer <jwt>"`. Warden reads the bearer value
  as your identity; `gh` leaves an `Authorization` header you set yourself
  untouched.
- **Switch role**: use the target role's `<gateway-url>`, or add
  `-H "X-Warden-Role: <role>"`.
- **Writes**: `--method POST` (or `-X`), fields via `-f key=val` / `-F key=@file`,
  or a full body with `--input file.json`.
- **Scope**: only `gh api` routes through Warden — it reaches any `api.github.com`
  REST endpoint, matching curl's reach. High-level subcommands (`gh repo`,
  `gh issue`, `gh pr`) do not work through Warden, and neither does the
  `gh api graphql` shorthand, which calls GitHub directly.
- **GraphQL**: on a github.com mount, `POST` the query to
  `$WARDEN_ADDR<gateway-url>graphql` with the same header, if your role allows
  that path.

### SDK (Octokit JS / PyGithub)

Configure the client's `baseUrl` / `base_url` to `$WARDEN_ADDR<gateway-url>` and
supply your JWT as the auth token. Switch role by pointing at a different role's
`<gateway-url>`.

## Quirks

- **The injected header is `Authorization: token <pat>` (not `Bearer`)** —
  Warden uses GitHub's classic token form, which works for both PATs
  and fine-grained tokens.
- **`X-GitHub-Api-Version: 2022-11-28` is auto-injected** unless your
  request supplies its own. Override by setting the header in your
  call.
- **GHE (GitHub Enterprise Server) deployments** point Warden at the
  GHE host instead of `api.github.com`; ask the operator which host the
  mount fronts.
- **Rate limits propagate from GitHub**. Warden does not retry; back
  off when you see `403 rate limit exceeded` headers.

## Git

The same mount also proxies Git smart-HTTP (`git clone`, `fetch`, `push`)
to the Git host (`github.com` by default; for GHE the host of `github_url`
with `/api/v3` stripped). REST and Git share the mount; the provider
dispatches per-request based on path shape — `.git/info/refs`,
`.git/git-upload-pack`, and `.git/git-receive-pack` route to the Git
host with HTTP Basic Auth instead of the REST `Authorization: token`.

(Examples use a concrete `<gateway-url>` of `/v1/github/role/repo-reader/gateway/`;
substitute your role's `url`.)

### Clone

The clone URL carries the Warden role as the Basic Auth username and
the Warden JWT as the password. Substitute `<role>` and the mount path:

Git embeds Basic Auth between scheme and host in the clone URL, so
split `$WARDEN_ADDR` — `${WARDEN_ADDR%%://*}` is the scheme,
`${WARDEN_ADDR#*://}` is the host (and port if present):

```bash
git clone "${WARDEN_ADDR%%://*}://<role>:<jwt>@${WARDEN_ADDR#*://}/v1/github/gateway/<owner>/<repo>.git"
```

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
    clone "${WARDEN_ADDR%%://*}://<role>:<jwt>@${WARDEN_ADDR#*://}/<owner>/<repo>.git"
```

`http.extraheader` persists into `.git/config` at clone time, so both
headers carry through to follow-up operations automatically.

### Push

Your role decides which branches and tags you may create, update or delete.
One ref or push option that it doesn't allow refuses the whole push, and
nothing changes. Git prints the reason for each ref:

```console
 ! [remote rejected] main -> main (Warden git policy: update of branch main is not allowed)
```

- *"creation / update / deletion of … is not allowed"*: push to a branch name
  your role allows, then open a pull request. The role's `description` may
  give the names; if not, ask the operator. Forcing doesn't help.
- *"not applied because …"*: this ref is allowed, and the reason is that of
  another one. Push it alone.
- *"push option … is not allowed"*: push again without that `-o`.
- *"no git policy covers this path"*: your role can't push to this repository.
  No other branch will work: ask the operator.

### Quirks

- **Role precedence**: `X-Warden-Role` header > path-embedded
  `/role/<r>/` > Basic Auth username (Git smart-HTTP only) >
  `default_role`. Per-clone role selection via the username works even
  when a mount-level `default_role` is set.
- **Cert-auth clients** need no credentials in the clone URL when the
  role is in it, as in your role's `url`:
  `git clone "$WARDEN_ADDR<gateway-url><owner>/<repo>.git"`. If Git
  still asks for a username, put the role and any placeholder password
  in the URL (`<role>:x@`): Git requires a non-empty Basic Auth
  password once it is challenged.
- **Body size**: large pushes need `git_max_body_size` raised on the
  mount (default 2 GiB, max 10 GiB), and the mount `timeout` raised to
  match. Only the operator can raise them.
- **Not in scope**: LFS, partial clone, submodules with embedded
  credentials.

