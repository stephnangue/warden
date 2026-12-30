---
name: forgejo
description: "Call a Forgejo's REST API or clone/push its Git repos through Warden — without holding a Forgejo token. Covers REST (repositories, issues, comments, pull requests, files) and Git over HTTPS (clone, fetch, push, open a pull request by pushing)."
category: provider-guide
provider: forgejo
requires: []
upstream: Forgejo REST API (/api/v1) and Git smart-HTTP (same host)
---

# Forgejo through Warden

## What it does

Warden proxies Forgejo's REST API and Git over HTTPS on one mount. The agent
calls a Warden URL; Warden authenticates the caller (JWT/cert), resolves the
chosen role's Forgejo credential, injects it and forwards to Forgejo. The
agent **never holds a Forgejo token**. Each mount fronts one Forgejo: the
mount's description says which.

## Configure the CLI/SDK

`<gateway-url>` is the `url` of the role you chose, as returned by the
`list_roles` discovery tool. Prepend `$WARDEN_ADDR` (the address you already
used to discover your roles). Each role has its own `url`: to act under a
*different* role, use that role's `url`.

Present your identity on every call: `Authorization: Bearer <jwt>`, or an mTLS
client certificate.

```bash
REST : $WARDEN_ADDR<gateway-url>api/v1/<forgejo-api-path>
Git  : $WARDEN_ADDR<gateway-url><owner>/<repo>.git
```

A role that acts for a user takes two identities on each call: **the user** as
`Authorization: Bearer <user-token>` (for Git, as the password), and **the
agent** as an mTLS client certificate or `X-Warden-Agent-Token: <jwt>`.

## Examples

(Examples use a concrete `<gateway-url>` of `/v1/forgejo/role/widgets-dev/gateway/`;
substitute your role's `url`.)

List a repository's open pull requests:
```bash
curl -H "Authorization: Bearer <jwt>" \
  "$WARDEN_ADDR/v1/forgejo/role/widgets-dev/gateway/api/v1/repos/acme/widgets/pulls?state=open&limit=50"
```

Comment on an issue or a pull request (both are under `issues/`):
```bash
curl -X POST -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"body":"Fixed in agent/fix-login"}' \
  "$WARDEN_ADDR/v1/forgejo/role/widgets-dev/gateway/api/v1/repos/acme/widgets/issues/7/comments"
```

Open a pull request from a branch you pushed:
```bash
curl -X POST -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"title":"Fix login","head":"agent/fix-login","base":"main","body":"..."}' \
  "$WARDEN_ADDR/v1/forgejo/role/widgets-dev/gateway/api/v1/repos/acme/widgets/pulls"
```

Clone, with the JWT in `$WARDEN_JWT`. Git asks for it each time it needs it, so
it stays out of the URL and of `.git/config`, and `pull` and `push` use the
current one:
```bash
git clone -c credential.helper= \
  -c credential.helper='!f() { echo username=git; echo "password=$WARDEN_JWT"; }; f' \
  "$WARDEN_ADDR/v1/forgejo/role/widgets-dev/gateway/acme/widgets.git"
```

## Push

Your role decides which branches and tags you may create, update or delete, and
which push options you may send. One that it doesn't allow refuses the whole
push, and nothing changes. Git prints the reason for each ref:

```console
 ! [remote rejected] main -> main (Warden git policy: update of branch main is not allowed)
```

- *"creation / update / deletion of … is not allowed"*: push to a branch name
  your role allows. The role's `description` may give the names; if not, ask
  the operator. Forcing doesn't help.
- *"not applied because …"*: this ref is allowed, and the reason is that of
  another one. Push it alone.
- *"push option … is not allowed"*: push again without that `-o`.
- *"push option … is not one this host is known to take"*: Forgejo takes
  `topic`, `title`, `description`, `force-push`, `repo.private` and
  `repo.template` only.
- *"no git policy covers this path"*: your role can't push to this repository.
  No other branch will work: ask the operator.

If your role allows it, a push to `refs/for/<branch>` opens a pull request on
that branch and creates no branch. Push the same `topic` again to update it:
```bash
git push -o topic=fix-login -o title="Fix login" origin HEAD:refs/for/main
```
After an amend or a rebase, that update needs `-o force-push`, which your role
may not allow: then open a new pull request, with another topic.

## Quirks

- **Send a write as JSON, with no query string.** A form or a body with no
  `Content-Type` is refused (`415`), and fields in the query are too (`400`).
  Write each field as Forgejo's API documents it: lower case, but for a few,
  such as `Do` in a merge.
- **Four writes take their fields in the query, with no body**: marking
  notifications read, testing a webhook, updating a pull request's branch
  (`pulls/<n>/update?style=rebase`) and, for an administrator, deleting a user.
- **An attachment is a form**: `curl -F attachment=@log.txt` to
  `issues/<n>/assets?name=log.txt`.
- **Paging**: follow the `Link` header's `next` as it is. It points back at
  Warden. If it names Forgejo's own host instead, don't follow it: raise `page`
  yourself, on the same `<gateway-url>`.
- **A `301` or `307`** means the owner or the repository was renamed. Its
  `Location` points back at Warden: follow it with the same method and body, and
  use the new name from then on. If it is a path without `/gateway/`, put that
  path after `<gateway-url>` instead. A `403` there means your role was given
  the old name only: ask the operator.
- **Git stops at `expected flush after ref listing` or a `301`**: the repository
  was renamed, and git doesn't follow that with a credential helper. Read the
  new name with a `GET` of `api/v1/repos/<owner>/<repo>`, and put it in the remote.
- **A `401` is Warden's when its body has `errors`**: your JWT expired, so
  refresh it and retry. It is Forgejo's when its body has a `message`: Forgejo
  refused the role's credential. Retry once, then ask the operator.
- **A `403` from Forgejo that names a scope** (`write:issue`, …) means the
  role's credential lacks it. Retrying won't help: ask the operator.
- **You can't act on the role's own credential**: creating or deleting access
  tokens and SSH keys, `Sudo`, and a `token` in the query are refused.
- **Git is served at `<owner>/<repo>.git` only**, with the `.git`. Web pages,
  archive downloads outside the API, packages and Git LFS are not served.
- **Certificate agents** need no password: clone the same URL without the
  `credential.helper` options, with `http.sslCert` and `http.sslKey` set.
- **A push refused for its size** needs `git_max_body_size` raised on the
  mount. Only the operator can.
