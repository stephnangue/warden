---
title: "GitLab"
---

> Source `type`: `gitlab`

:::tip[Prefer keyless]
This driver supports a **keyless mode** — use it instead of storing a secret inline. A stored secret is attack surface; keyless holds nothing. See [Keyless (via chaining)](#keyless-via-chaining).
:::

The GitLab driver creates short-lived GitLab access tokens on demand, through the GitLab API, so workloads never hold a long-lived credential. A token can act for:

- **a project or a group**, with GitLab's classic scopes;
- **the source's own user**, such as a bot account, with only the permissions and projects you name (a [fine-grained token](#fine-grained-tokens));
- **the person the agent works for**, with the same precision ([tokens that act for a user](#tokens-that-act-for-a-user)).

The driver authenticates to GitLab one of two ways, set by `auth_method`: **PAT mode** (default) uses a **personal access token**, and **OAuth2 mode** uses an application ID and secret via the client-credentials flow. Chained, that credential stays in your secret store and is fetched per request; with a stored secret, the **source** holds it.

## Keyless (via chaining)

The Personal Access Token does not have to be stored: set `secret_spec` to source it from
another cred spec via [credential chaining](/federation/credential-chaining/). Warden
fetches the PAT from a keyless-federated vault at mint time and uses it to mint the
downstream token, so nothing is stored at Warden.

The referenced credential's `personal_access_token` field is used by default; name a
different one with `secret_field`.

## Credential issued

Every mint method issues a `gitlab_access_token`. It is **dynamic**: its lifetime comes from `ttl`. GitLab ends a token on a date, at midnight UTC, so a token may live up to a day longer than `ttl`.

- **From a source that stores its credential**, the token is **revocable**. Warden deletes it at GitLab when the lease ends.
- **From a chained source**, it is not. Nothing is left to delete it with once the request is over, so it lives until its GitLab date.

See [the lifetime model](/concepts/credentials/#lifetime-and-revocation).

## Capabilities

- **Source rotation** — **fast**, prepares and activates in one step (immediately-consistent upstream). In PAT mode the driver calls GitLab's rotate endpoint; in OAuth2 mode it renews the application secret. GitLab invalidates the old credential in the same call. A chained source is not rotated: its secret's owner does that.

A rotated personal access token is given an expiry of **90 days**, or twice the wait for the next rotation when that is longer. When GitLab allows less, the driver takes the latest date it allows; if that comes before the next rotation, the rotation fails with `set a shorter rotation_period` and the current token stays. So a source you take off rotation stops working when its last token expires.

## Fine-grained tokens

`mint_method=personal_access_token` creates a token for the user of the source's own token, holding only what the spec names. GitLab enforces it on REST, GraphQL and Git:

```bash
warden cred spec create gitlab-ci-read -json '{
  "source": "gitlab-bot",
  "config": {
    "mint_method": "personal_access_token",
    "project_ids": "6,42",
    "permissions": "read_job,read_pipeline",
    "ttl": "1h"
  }
}'
```

- **`permissions`** are GitLab's own names, listed in
  [Fine-grained permissions for REST API](https://docs.gitlab.com/auth/tokens/fine_grained_access_tokens_rest/).
  Some are easy to forget: cloning needs `download_code`, pushing `push_code`, and GraphQL on a project `read_project`.
- **What they apply to** is `project_ids` and `group_ids`, by number, a group with everything below it. To name no project or group, say so with `access`: `all_memberships`, `personal_projects` or `user`.
- **`user_permissions`** adds permissions on what belongs to the user, outside any project. `GET /user` needs `read_user`.

It needs GitLab 19.2 or later, and a source with `auth_method=pat`. If the source's own token is fine-grained too, it can hand out only what it holds. Permissions that create, rotate or revoke personal access tokens are refused, and on a chained source `ttl` is at most `24h`.

Warden checks what GitLab granted. A token that goes beyond the spec, or that reaches none of the projects and groups named, is deleted and the request fails. GitLab leaves out a project the bot cannot see; the server log then says which ones were granted.

## Tokens that act for a user

Two mint methods create a fine-grained token that GitLab treats as the **user's own**: what they do with it is theirs in GitLab's history, and it reaches only what they can reach.

| `mint_method` | The user sees it in their GitLab settings | GitLab |
|---|---|---|
| `impersonation_token` | No | 19.2 or later |
| `user_personal_access_token` | Yes | 19.6 or later |

GitLab creates such a token only for an **administrator**, so this works on GitLab Self-Managed and GitLab Dedicated, not on GitLab.com. The source opts in, and stores the administrator's token so that Warden can revoke what it creates:

```bash
warden cred source create gitlab-admin -json '{
  "type": "gitlab",
  "rotation_period": 604800,
  "config": {
    "gitlab_address": "https://gitlab.example.com",
    "auth_method": "pat",
    "personal_access_token": "<glpat-…>",
    "user_tokens_enabled": "true"
  }
}'

warden cred spec create gitlab-as-user -json '{
  "source": "gitlab-admin",
  "config": {
    "mint_method": "impersonation_token",
    "delegated_user_auth_mount": "auth/jwt-users/",
    "delegated_user_claim": "sub",
    "gitlab_user_lookup": "identity",
    "gitlab_identity_provider": "openid_connect",
    "project_ids": "6,42",
    "permissions": "read_job,read_pipeline",
    "ttl": "1h"
  }
}'
```

Who the token acts for comes from the verified user of the request, and from nowhere else:

- **`delegated_user_auth_mount`** is the one auth mount the user may sign in through, a mount with `entity_kind=human`. The same name at another mount can be another person, so a user of any other mount is refused. Warden keeps the mount itself, not its path: a mount enabled later at the same path is not the one you named.
- **`delegated_user_claim`** is the claim that says who they are. Name one the user cannot change.
- **`gitlab_user_lookup`** says how that claim names a GitLab account:
  - `identity`: it holds the user's ID at the sign-in provider GitLab calls `gitlab_identity_provider`. Use it when people sign in to Warden and to GitLab with the same identity provider. The match is exact, letter case included.
  - `id`: it holds the GitLab user ID. Use it when GitLab itself signs people in to Warden. The claim must be `sub`, and the mount's issuer must be GitLab's own address.

Only an ordinary, active account is accepted: not a blocked one, a locked one, a bot or an administrator. The refusal is a `403`, and the same user is not looked up again for 30 seconds. `ttl` is `1h` by default, between `1m` and `24h`, and Warden revokes the token when it ends.

If the administrator's token is fine-grained, it must hold the permissions it hands out, on the same projects, and those GitLab asks for to look users up, create their tokens and revoke them.

:::caution[Decide which agent may act for which user]
The source can act for anyone but an administrator. Pair the agent with the user in policy, as in
[Bind the user to the agent](/identity/cel-conditions/#9-bind-the-user-to-the-agent-acting-for-them):
without that condition, every agent that holds the role can act for every user whose token it presents.
:::

[Acting for the user](/provider-backends/gitlab/#acting-for-the-user) sets up the provider side.

## What the audit log records

The credential's metadata names the token (`token_kind`, `token_id`, `expires_at`) and, for a fine-grained one, what GitLab granted: `access`, `permissions`, `project_ids`, `group_ids`, `user_permissions`. A token that acts for a user adds `delegated_user` (the claim's value), `gitlab_user_id` and `gitlab_username`. A username can change; the ID does not.

## Examples

### Keyless (via chaining, recommended)

The source stores no secret: the personal access token is fetched from a keyless-federated
vault per request.

The **consumer** is the same whichever producer you use — only the `secret_spec` name
changes:

```bash
warden cred source create gitlab-keyless \
  -type=gitlab \
  -config=gitlab_address=https://gitlab.example.com \
  -config=secret_spec=gitlab-pat-in-vault

warden cred spec create gitlab-ro \
  -source=gitlab-keyless \
  -config=mint_method=project_access_token \
  -config=project_id=42 \
  -config=token_name=warden-ro \
  -config=access_level=20 \
  -config=scopes=read_repository \
  -config=ttl=24h
```

The **producer** is the spec that yields that secret. Any of the three below can serve it;
pick the one where the secret already lives. Each is itself keyless, so nothing is stored
at either hop.

**OpenBao / Vault — `kv2_read`**

```bash
warden cred spec create gitlab-pat-in-vault \
  -source=vault-keyless \
  -config=mint_method=kv2_read \
  -config=kv2_mount=secret \
  -config=secret_path=gitlab/warden-pat \
  -config=subject_token_source=warden_identity
```

**AWS Secrets Manager — `secret_read`**

```bash
warden cred spec create gitlab-pat-in-asm \
  -source=aws-keyless \
  -config=mint_method=secret_read \
  -config=secret_id=prod/gitlab/warden-pat \
  -config=role_arn=arn:aws:iam::123456789012:role/SecretReader \
  -config=subject_token_source=warden_identity
```

**GCP Secret Manager — `secret_read`**

```bash
warden cred spec create gitlab-pat-in-sm \
  -source=gcp-keyless \
  -config=mint_method=secret_read \
  -config=secret_name=gitlab-warden-pat \
  -config=project=my-project \
  -config=subject_token_source=warden_identity
```

`vault-keyless`, `aws-keyless` and `gcp-keyless` are ordinary
[keyless sources](/federation/keyless-credentials/) — the producer holds no secret either.

**Scoped secrets: A PAT per engineer, inside their group.** A producer's locator key templates on verified
claims, so one spec resolves to a different secret per caller. GitLab attributes every push to a token owner, so a shared PAT loses the trail. **Both namespaces template into one path**: the agent's group scopes the tree, the verified user picks the engineer's own PAT.

```bash
warden cred spec create gitlab-pat-per-engineer \
  -source=vault-keyless \
  -config=mint_method=kv2_read \
  -config=kv2_mount=secret \
  -config=secret_path=gitlab/{{agent.group}}/engineers/{{user.username}}/pat \
  -config=subject_token_source=warden_identity \
  -config=assertion_metadata_claims=group \
  -config=assertion_user_claims=username
```

A claim is only resolvable if the spec projects it: `assertion_metadata_claims` for the
agent, `assertion_user_claims` for the user. Resolution is fail-closed at mint — a missing
claim fails the request rather than falling back to a shared secret, and a `{{user.…}}`
template on a request with no user fails too, so a per-user secret cannot be reached
without a user.

See [credential chaining](/federation/credential-chaining/#producers).

### Inline secret (discouraged)

**PAT source, project access token** — authenticate with a personal access token and mint a project-scoped token:

```bash
warden cred source create gitlab-ci \
  -type=gitlab \
  -config=gitlab_address=https://gitlab.example.com \
  -config=auth_method=pat \
  -config=personal_access_token=glpat-xxxxxxxxxxxx \
  -rotation-period=720h

warden cred spec create gitlab-app-deploy \
  -source=gitlab-ci \
  -config=mint_method=project_access_token \
  -config=project_id=42 \
  -config=token_name=warden-deploy \
  -config=access_level=30 \
  -config=scopes=api,read_repository \
  -config=ttl=24h
```

**OAuth2 source, group access token** — authenticate with an application ID and secret and mint a group-scoped token:

```bash
warden cred source create gitlab-oauth \
  -type=gitlab \
  -config=gitlab_address=https://gitlab.example.com \
  -config=auth_method=oauth2 \
  -config=application_id=your-application-id \
  -config=application_secret=your-application-secret \
  -rotation-period=720h

warden cred spec create gitlab-group-ci \
  -source=gitlab-oauth \
  -config=mint_method=group_access_token \
  -config=group_id=100 \
  -config=token_name=warden-group-ro \
  -config=scopes=read_repository \
  -config=access_level=30 \
  -config=ttl=24h
```

## Source config

Keys for `warden cred source create <name> -type=gitlab -config=key=value ...`:

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `gitlab_address` | Yes | — | GitLab server address (`http://` or `https://`), e.g. `https://gitlab.example.com`. |
| `auth_method` | No | `pat` | Authentication method: `pat` or `oauth2`. |
| `secret_spec` | For chaining | — | The spec that supplies the credential below, in place of storing it. See [credential chaining](/federation/credential-chaining/). |
| `personal_access_token` | Yes (pat) | — | GitLab personal access token (secret, masked on read). Required in PAT mode. |
| `application_id` | Yes (oauth2) | — | GitLab OAuth2 application ID. Required in OAuth2 mode. |
| `application_secret` | Yes (oauth2) | — | GitLab OAuth2 application secret (secret, masked on read). Required in OAuth2 mode. |
| `user_tokens_enabled` | No | `false` | Let specs on this source create [tokens that act for a user](#tokens-that-act-for-a-user). Needs PAT mode with a stored administrator's token. |
| `gitlab_external_url` | No | `gitlab_address` | GitLab's own address, its `external_url`, when Warden reaches it at another one. Only compared with a mount's issuer, for `gitlab_user_lookup=id`. |
| `ca_data` | No | — | Base64-encoded PEM CA certificate for custom/self-signed CAs. |
| `tls_skip_verify` | No | `false` | Skip TLS certificate verification (development only). |

## Specs and mint methods

| `mint_method` | Issues | Notable spec config |
|---------------|--------|---------------------|
| `project_access_token` | A project access token | `project_id`, `scopes`, `access_level` |
| `group_access_token` | A group access token | `group_id`, `scopes`, `access_level` |
| `personal_access_token` | A fine-grained token of the source's own user | `permissions`, `project_ids` |
| `impersonation_token` | A fine-grained token of the request's user, hidden from them | `permissions`, `project_ids`, `delegated_user_auth_mount` |
| `user_personal_access_token` | The same, visible to them | `permissions`, `project_ids`, `delegated_user_auth_mount` |

Every method takes `mint_method` (required) and `ttl`. A key that belongs to another method is refused.

**Project and group tokens:**

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `project_id` | Yes (project) | — | Project ID or URL-encoded path. |
| `group_id` | Yes (group) | — | Group ID or URL-encoded path. |
| `token_name` | Yes | — | Display name for the created token. |
| `scopes` | Yes | — | Comma-separated token scopes, such as `read_api,read_repository`. |
| `access_level` | Yes | — | `10` guest, `20` reporter, `30` developer, `40` maintainer or `50` owner; the number or the word. |
| `ttl` | No | `24h` | Token lifetime. |

**Fine-grained tokens:**

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `permissions` | Yes | — | Comma-separated GitLab permissions, at most 100. |
| `project_ids`, `group_ids` | One of them, or `access` | — | Comma-separated numeric IDs, at most 100 each. |
| `access` | When no ID is named | — | `all_memberships`, `personal_projects` or `user`. `user` is refused for a token that acts for a user. |
| `user_permissions` | No | — | Permissions on what belongs to the user. A token that acts for a user may hold only `read_user` and `read_personal_access_token`. |
| `token_name` | No | `warden-<spec name>` | Display name for the created token. |
| `ttl` | No | `24h`; `1h` when it acts for a user | Token lifetime. |

**The user**, for `impersonation_token` and `user_personal_access_token`:

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `delegated_user_auth_mount` | Yes | — | The auth mount the user signs in through. |
| `delegated_user_claim` | Yes | — | The claim that names their GitLab account. |
| `gitlab_user_lookup` | Yes | — | `identity` or `id`. |
| `gitlab_identity_provider` | For `identity` | — | GitLab's name for the sign-in provider, such as `openid_connect`. Not `group_saml`, a name every group shares. |

## See Also

- [Credentials](/concepts/credentials/) — the source, spec, and credential model.
- [GitLab provider](/provider-backends/gitlab/) — full operator setup guide.
- [Credential drivers](/credential-drivers/) — every driver.
