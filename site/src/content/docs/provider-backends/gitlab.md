---
title: "GitLab"
description: "Proxy GitLab's REST API, GraphQL API and Git through Warden: chain the root credential from a vault per request and mint scoped, short-lived tokens with it, for a project, a group, a bot or the user."
---

The GitLab provider gives agents access to GitLab's REST API, its GraphQL API and Git over HTTPS through Warden, without a GitLab token of their own. Warden mints a short-lived token for the work: for a project or a group, for a bot account with only the permissions you name, or for the person the agent works for. It works with GitLab.com and self-hosted instances.

## How a request flows

The credential reaching GitLab is always **minted**: Warden uses a root credential — a PAT
or an OAuth2 application — to create a scoped token for the request: a **project** or **group
access token** in the diagrams below, or one of the [other kinds](#what-to-mint). The question
is where that root credential lives.

The recommended setup keeps it in the vault that owns it.

<p align="center"><img alt="An agent presents the user's ID token and its own identity to Warden, which builds an assertion carrying user and agent claims, has an external KMS sign it, reads the GitLab PAT or application credentials from an external vault at a path templated by the agent's team and environment, mints a project access token at the GitLab token endpoint, and injects that token to the GitLab API or Git host" src="/images/warden-prov-gitlab-cred-chain.png" width="860"></p>

1. The user authenticates and the agent holds their ID token.
2. The agent calls Warden presenting both credentials and asserting a role.
3. Warden builds the assertion the referenced spec calls for and sends it to an **external
   KMS** unsigned.
4. The KMS returns it signed. No signing key lives in Warden.
5. Warden authenticates to the **external vault** and reads
   `secret/gitlab/{{agent.team}}/{{agent.env}}`.
6. The vault returns the root credential for that team and environment.
7. Warden presents it to the **GitLab token endpoint**…
8. …which mints a scoped project access token.
9. Warden injects that token and forwards.

The credential GitLab sees is scoped and short-lived even though the root credential behind
it is neither — and that root never enters Warden's storage.

:::note[Steps 3–8 run only on a cache miss]
Warden caches the minted credential, so most requests skip from step 2 to step 9 — no
assertion, no vault read, no token minting. The entry is keyed by namespace, the agent's
token id, the spec name and the user's token id.
:::

### When you must store the root credential

<p align="center"><img alt="Warden reads the GitLab root credential from its encrypted storage, mints a project access token at the GitLab token endpoint, and injects that token to the GitLab API or Git host" src="/images/warden-prov-gitlab-static-sts.png" width="860"></p>

Steps 3 to 6 collapse into a storage read. The minting and injection are unchanged, and
Warden can rotate the stored credential on a schedule.

## Credential modes

| Mode | Supported | How |
|---|---|---|
| **Chaining** ✅ *recommended* | Yes | `secret_spec` on the source; the root credential is read per request from a vault Warden reaches keylessly |
| **Stored root → short-lived mint** | Yes | `auth_method=oauth2` or `pat` on the source, rotated on a schedule |
| **Keyless federation** | No | GitLab exposes no workload-identity federation for this exchange |
| **Static inline** | No | The access token is always minted; only the root credential varies |
| **Acting for the user** | GitLab Self-Managed and Dedicated | The minted token is the user's own in GitLab, limited to the permissions and projects you name. See [Acting for the user](#acting-for-the-user) |

See the [GitLab credential driver](/credential-drivers/gitlab/) for every source and spec
key.

## Prerequisites

- Docker and Docker Compose installed and running
- One of the following:
  - **OAuth2 application** credentials (`application_id` and `application_secret`), OR
  - **Personal Access Token** with `api` scope

:::note[New to Warden?]
Follow [Local dev setup](/provider-backends/local-dev-setup/) to start a local dev environment (Ory Hydra + a Warden dev server) before Step 1.
:::

## Step 1: Configure JWT Auth

Enable the JWT auth method and point it at your identity provider's JWKS endpoint. Enabling the mount and configuring the key source is covered once in [JWT auth](/auth-methods/jwt/#step-1-configure-the-key-source) — for the local dev setup.

> **Set this up before configuring the provider.** The provider resolves
> `auto_auth_path` per request — writing the config only checks that it is
> non-empty, not that the mount exists — so a gateway call fails with `no auth
> mount registered ... for implicit auth` if the referenced auth mount isn't
> there yet.

```bash
warden auth enable jwt
warden write auth/jwt/config '{
  "jwks_url": "http://localhost:4444/.well-known/jwks.json",
  "bound_issuer": "http://localhost:4444",
  "bound_audiences": ["warden"]
}'
```

## Step 2: Mount and Configure the Provider

Enable the GitLab provider at a path of your choice:

```bash
warden provider enable gitlab
```

To mount at a custom path:

```bash
warden provider enable -path=gitlab-prod gitlab
```

Verify the provider is enabled:

```bash
warden provider list
```

Configure the provider with `auto_auth_path`. This allows clients to authenticate with their JWT directly — no explicit Warden login required:

```bash
warden write gitlab/config <<EOF
{
  "gitlab_address": "https://gitlab.com",
  "auto_auth_path": "auth/jwt/",
  "timeout": "30s",
  "max_body_size": 10485760
}
EOF
```

These settings are GitLab's own. [Provider configuration](/provider-backends/configuration/) lists the common ones (`proxy_domains`, `timeout`, `tls_skip_verify`, `ca_data`, and more).

| Field | Default | Description |
|-------|---------|-------------|
| `gitlab_address` | Required | GitLab's address, such as `https://gitlab.com`. REST, GraphQL and Git all go there. |
| `preserve_escaped_path` | `true` on a new mount | Forward the client's escaping, so `projects/team%2Fproject` reaches GitLab as sent. A mount created before v0.23.0 keeps it off until you set it: see [Projects named by path](#projects-named-by-path). |
| `rewrite_links` | `true` | Rewrite the REST addresses GitLab writes in its `Link` and `Location` headers onto the gateway. See [Paging and redirects](#paging-and-redirects). |
| `gitlab_external_url` | `gitlab_address` | The address GitLab writes in its links, its `external_url`, when Warden reaches it at another one. |
| `git_max_body_size` | `2147483648` (2 GiB) | Largest Git request body. See [Sizing](#sizing-git_max_body_size-and-timeout). |

Verify the configuration:

```bash
warden read gitlab/config
```

## Step 3: Create a Credential Source and Spec

The source holds the connection info and says where the root credential comes from. The
spec says what to mint with it.

### Option A: Chained root credential (recommended)

The flow in the diagram above. The source names a `secret_spec` and holds no credential of
its own.

```bash
# Producer: the root credential, read from KV v2 through a keyless Vault source
warden cred spec create gitlab-root -json '{
  "source": "vault-keyless",
  "min_ttl": 600,
  "max_ttl": 3600,
  "config": {
    "mint_method": "kv2_read",
    "subject_token_source": "warden_identity",
    "assertion_metadata_claims": "team,env",
    "kv2_mount": "secret",
    "secret_path": "gitlab/{{agent.team}}/{{agent.env}}"
  }
}'

# Consumer: a gitlab source holding no credential of its own
warden cred source create gitlab-src -json '{
  "type": "gitlab",
  "config": {
    "gitlab_address": "https://gitlab.com",
    "secret_spec": "gitlab-root"
  }
}'
```

Both principals are available to the path template: `{{agent.sub}}` is free,
`{{agent.<claim>}}` needs `assertion_metadata_claims`, and `{{user.<claim>}}` needs
`assertion_user_claims` plus a user on the request. Templates resolve at **mint, not at
write**, so a path naming an unprojected claim is accepted by `spec create` and fails on the
first request.

### Option B: Root credential stored on the source

Either an OAuth2 application (**Admin Area > Applications**) or a PAT (**User Settings >
Access Tokens**, with the `api` scope, which also lets Warden rotate it).

```bash
warden cred source create gitlab-src -json '{
  "type": "gitlab",
  "rotation_period": 2592000,
  "config": {
    "gitlab_address": "https://gitlab.com",
    "auth_method": "oauth2",
    "application_id": "<your-application-id>",
    "application_secret": "<your-application-secret>"
  }
}'
```

Or with a PAT:

```bash
warden cred source create gitlab-src -json '{
  "type": "gitlab",
  "rotation_period": 2592000,
  "config": {
    "gitlab_address": "https://gitlab.com",
    "auth_method": "pat",
    "personal_access_token": "<glpat-…>"
  }
}'
```

The connection key is **`gitlab_address`**, not `gitlab_url` — a source omitting it is
rejected with *"field 'gitlab_address' is required"*.

### What to mint

| `mint_method` | The token acts for | Limited by |
|---|---|---|
| `project_access_token`, `group_access_token` | The project or the group | GitLab's scopes and an access level |
| `personal_access_token` | The source's own user, such as a bot | The permissions and projects you name |
| `impersonation_token`, `user_personal_access_token` | The user of the request | The permissions and projects you name. See [Acting for the user](#acting-for-the-user) |

A project or group token needs `token_name`, `scopes` and `access_level`; a spec without one of
them is refused, naming it.

**Project access token:**

```bash
warden cred spec create gitlab-project-token -json '{
  "source": "gitlab-src",
  "min_ttl": 3600,
  "max_ttl": 86400,
  "config": {
    "mint_method": "project_access_token",
    "project_id": "123",
    "token_name": "warden-minted",
    "scopes": "api,read_api",
    "access_level": "30"
  }
}'
```

**Group access token:**

```bash
warden cred spec create gitlab-group-token -json '{
  "source": "gitlab-src",
  "min_ttl": 3600,
  "max_ttl": 86400,
  "config": {
    "mint_method": "group_access_token",
    "group_id": "79644309",
    "token_name": "warden-minted",
    "scopes": "api",
    "access_level": "30"
  }
}'
```

**Fine-grained token**, for GitLab 19.2 or later and a source with `auth_method=pat`. It belongs
to the source's own user and holds only what the spec names, on REST, GraphQL and Git:

```bash
warden cred spec create gitlab-ci-read -json '{
  "source": "gitlab-src",
  "min_ttl": 600,
  "max_ttl": 3600,
  "config": {
    "mint_method": "personal_access_token",
    "project_ids": "123",
    "permissions": "read_project,read_job,read_pipeline",
    "ttl": "1h"
  }
}'
```

The [driver page](/credential-drivers/gitlab/#fine-grained-tokens) has the permissions and
everything else a spec can set.

Verify:

```bash
warden cred spec read gitlab-project-token
```

## Step 4: Create a Policy

Create a policy that grants access to the GitLab provider gateway. Note that this policy is intentionally coarse-grained for simplicity, but it can be made much more fine-grained to restrict access to specific paths or capabilities as needed:

```bash
warden policy write gitlab-access - <<EOF
path "gitlab/role/+/gateway*" {
  capabilities = ["create", "read", "update", "delete", "patch"]
}
EOF
```

For tighter control, add runtime conditions to protect destructive operations on specific paths. For example, restrict project deletion to trusted networks during business hours while leaving read and create access unconditional:

```bash
warden policy write gitlab-prod-restricted - <<EOF
path "gitlab/role/+/gateway/api/v4/projects/*" {
  capabilities = ["delete"]
  condition = <<-CEL
    cidrContains("10.0.0.0/8", request.client_ip) &&
    now.getHours("UTC") >= 8 && now.getHours("UTC") < 18 &&
    now.getDayOfWeek("UTC") in [1, 2, 3, 4, 5]
  CEL
}

# The same path again, for what needs no condition there.
path "gitlab/role/+/gateway/api/v4/projects/*" {
  capabilities = ["create", "read", "update", "patch"]
}

path "gitlab/role/+/gateway*" {
  capabilities = ["create", "read", "update", "patch"]
}
EOF
```

The second stanza is needed because [the most specific path decides](/identity/policies/#path-matching): without it, the role could only delete there. A condition gates only its own stanza.

The `condition` is a [CEL](https://cel.dev) expression (see [CEL conditions](/identity/cel-conditions/)): `cidrContains` restricts by network and `now.getHours`/`now.getDayOfWeek` by time of day and weekday. It must evaluate to `true` for the rule to apply, and fails closed.

Verify:

```bash
warden policy read gitlab-access
```

## Step 5: Grant Agents the Role

Create the role that binds the credential spec and policy, then a virtual group that grants it to callers of the JWT mount. The provider must already be configured with its `auto_auth_path` (Step 2), so the role is reachable through it. See [Roles](/identity/roles/) and [Groups](/identity/groups/) for every field.

```bash
warden role create gitlab-user -json '{
  "policies": ["gitlab-access"],
  "cred_spec_name": "gitlab-project-token",
  "provider_path": "gitlab/"
}'

warden identity group create gitlab-user-agents -json '{
  "type": "virtual",
  "roles": ["gitlab-user"],
  "rules": [
    { "mount": ["auth/jwt/"] }
  ]
}'
```

:::caution[In production, register the agent]
The group above grants the role to every agent the mount admits: fine for trying the provider, not for production. In production, register each agent: create an [entity](/identity/entities/) for it, have its team [sponsor](/identity/sponsors/) it, and grant the role through a [static group](/identity/groups/) that lists the entity. Mark the role `governed_only` so no virtual group can grant it. Claim the agent's native identity last ([Rolling out](/identity/entities/#rolling-out)); [Governing an agent](/tutorials/identity/govern-an-agent/) walks through it.
:::

A rule with only `mount` grants the role to every token the mount admits. Narrow it with the token's facts, such as `"sub": ["agent-*"]`.

## Step 6: Get a JWT and Make Requests

Get a JWT from your identity provider — see [Obtaining a JWT](/auth-methods/jwt/#obtaining-a-jwt) (the local dev setup issues one from Hydra). Export it as `$JWT_TOKEN`.

Requests use role-based paths. Warden performs implicit JWT authentication and injects the GitLab token automatically. Note that GitLab API paths start with `/api/v4/`.

The URL pattern is: `/v1/gitlab/role/{role}/gateway/{gitlab-api-path}`

Export GITLAB_ENDPOINT as environment variable:
```bash
export GITLAB_ENDPOINT="${WARDEN_ADDR}/v1/gitlab/role/gitlab-user/gateway"
```

### List Projects

```bash
curl "${GITLAB_ENDPOINT}/api/v4/projects" \
  -H "Authorization: Bearer ${JWT_TOKEN}"
```

### Get a Specific Project

```bash
curl "${GITLAB_ENDPOINT}/api/v4/projects/123" \
  -H "Authorization: Bearer ${JWT_TOKEN}"
```

### List Merge Requests

```bash
curl "${GITLAB_ENDPOINT}/api/v4/projects/123/merge_requests?state=opened" \
  -H "Authorization: Bearer ${JWT_TOKEN}"
```

### List Pipelines

```bash
curl "${GITLAB_ENDPOINT}/api/v4/projects/123/pipelines" \
  -H "Authorization: Bearer ${JWT_TOKEN}"
```

### List Group Projects

```bash
curl "${GITLAB_ENDPOINT}/api/v4/groups/my-group/projects" \
  -H "Authorization: Bearer ${JWT_TOKEN}"
```

### Create an Issue

```bash
curl -X POST "${GITLAB_ENDPOINT}/api/v4/projects/123/issues" \
  -H "Authorization: Bearer ${JWT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Bug report",
    "description": "Description of the issue"
  }'
```

### List Repository Branches

```bash
curl "${GITLAB_ENDPOINT}/api/v4/projects/123/repository/branches" \
  -H "Authorization: Bearer ${JWT_TOKEN}"
```

## Git over HTTPS

The same mount also proxies Git smart-HTTP (`clone`, `fetch`, `push`) to the configured `gitlab_address` — no separate config field needed, since GitLab serves both REST (`/api/v4/...`) and Git (`/<group>/<repo>.git/...`) off the same host root. The provider dispatches per-request: paths ending in `.git/info/refs`, `.git/git-upload-pack`, or `.git/git-receive-pack` route to GitLab with HTTP Basic Auth carrying `oauth2:<access-token>` as the credential; everything else continues to route as REST with the existing `Authorization: Bearer` flow.

### Clone, fetch, push (path-routed form)

The clone URL carries the Warden role as the Basic Auth username and the Warden JWT as the password. Git's credential helpers cache on URL + username, so each role gets a distinct cache entry — switching roles does not invalidate the other's cache. Subsequent `pull`/`push` against the cloned remote re-use the same role automatically.

```bash
git clone "https://<role>:${JWT_TOKEN}@${WARDEN_HOST}/v1/gitlab/gateway/<group>/<repo>.git"
```

Note the path shape: `/v1/gitlab/gateway/<group>/<repo>.git`. Unlike REST (which goes under `/v1/gitlab/gateway/api/v4/...`), Git smart-HTTP paths sit directly under `gateway/` — no `/api/v4` prefix, since Git and REST are separate protocols on the same mount.

To keep the JWT out of shell history and `.git/config`:

```bash
git config --global credential.helper "store"
# or, better, a short-lived in-memory cache:
git config --global credential.helper "cache --timeout=900"
```

### Header-routed form (`X-Warden-Provider` + `X-Warden-Namespace`)

Operators who want a clone URL that looks like a real Git URL (no Warden-specific path prefix) can use header routing instead. Set `X-Warden-Provider` via Git's `http.extraheader` config, carrying the mount path from `warden provider list`:

```bash
git -c http.extraheader="X-Warden-Provider: gitlab" \
    clone "https://<role>:${JWT_TOKEN}@${WARDEN_HOST}/<group>/<repo>.git"
```

For mounts in a non-root namespace, add `X-Warden-Namespace` as a second `http.extraheader` carrying the namespace path (the same value used in `WARDEN_NAMESPACE`):

```bash
git -c http.extraheader="X-Warden-Provider: gitlab" \
    -c http.extraheader="X-Warden-Namespace: team-a/data" \
    clone "https://<role>:${JWT_TOKEN}@${WARDEN_HOST}/<group>/<repo>.git"
```

Both headers persist into `.git/config` at clone time, so follow-up `pull`/`push` against the cloned remote carry them automatically. Warden synthesises the canonical `gitlab/gateway/<group>/<repo>.git/...` path under the resolved namespace before mount lookup, so the dispatch and credential flows behave identically to the path-routed form.

### Cert-auth clients

Cert-auth clients (mTLS or `X-SSL-Client-Cert` from a TLS-terminating proxy) still need to populate Git's password slot because the Git protocol requires it. Any placeholder works — the gitlab provider's token extractor skips the Basic Auth password when `X-SSL-Client-Cert` is set, so the placeholder is never sent to the JWT validator:

```bash
git clone "https://<role>:cert@${WARDEN_HOST}/v1/gitlab/gateway/<group>/<repo>.git"
```

Mixing a malformed cert with a valid JWT in the Basic Auth password is intentionally not a fallback path: if cert auth fails the request fails with a clear cert-auth error rather than silently switching schemes.

### Role precedence

Role resolution follows core ordering, with the Basic Auth username consulted after path/header roles but before `default_role`:

1. `X-Warden-Role` header
2. Path-embedded role (`/v1/gitlab/role/<role>/gateway/...`)
3. **Basic Auth username** (Git smart-HTTP only)
4. `default_role` from the mount config

So `git clone https://<role>:$JWT@<host>/...` resolves to the username even when a mount-level `default_role` is configured; the default is used only when none of the higher-precedence sources contribute. REST callers are unaffected — the Basic Auth username is consulted only on Git smart-HTTP paths.

### Sizing `git_max_body_size` and `timeout`

- **`git_max_body_size`** caps Git request bodies in bytes. Default 2 GiB; valid range 1 MiB to 10 GiB. The existing `max_body_size` field controls REST POST bodies separately (default 10 MiB, 100 MiB ceiling) — do not raise `max_body_size` to accommodate Git pushes, that is what `git_max_body_size` is for.
- **Do not crank `git_max_body_size` to the 10 GiB ceiling reflexively.** The ceiling is a sanity cap, not a recommended value. Bodies stream through Warden chunk-by-chunk so memory is fine, but each accepted request pins one goroutine, one outbound socket, and 2× the body's bandwidth (ingress + egress to the Git host) for the duration of the transfer. Size to your actual largest expected push, not the maximum theoretical push.
- **Tune `timeout` for the longest expected push.** The mount-level `timeout` controls how long Warden will wait for the full request/response cycle. The default suits REST API calls, not multi-minute Git pushes. Rough heuristic: `timeout ≥ (git_max_body_size / smallest expected client bandwidth) × 2`, rounded up generously. Example: a 2 GiB cap with clients on a 100 Mbps link needs at least 320 s — set `timeout = 600s`. Too-tight `timeout` shows up as half-uploaded pushes that fail at the same byte count, which is a confusing failure mode.

## Projects named by path

GitLab takes a project, group, file, branch or tag by its path, with each `/` written `%2F`. On a mount with `preserve_escaped_path` on, Warden forwards that spelling as sent:

```bash
curl "${GITLAB_ENDPOINT}/api/v4/projects/team%2Fproject/repository/files/lib%2Fclass.rb/raw?ref=main" \
  -H "Authorization: Bearer ${JWT_TOKEN}"
```

**Policy sees the path decoded**, here `…/api/v4/projects/team/project/repository/files/lib/class.rb/raw`. So write the project's path as it reads:

```bash
warden policy write gitlab-team-project - <<EOF
path "gitlab/role/+/gateway/api/v4/projects/team/project" {
  capabilities = ["read"]
}

path "gitlab/role/+/gateway/api/v4/projects/team/project/*" {
  capabilities = ["read"]
}
EOF
```

- **A project has two names**, its path and its numeric ID. Allow the one your agents use. A `deny` has to cover both, and a project that moved may still answer to its old path.
- **`+` stands for one segment**, so it matches a numeric ID but not `team/project`.
- **Don't grant `delete` through a `+` in the place of an ID.** A rule on `…/projects/+/fork`, meant for a project's fork link, also matches the project `team/fork`, and `DELETE` there deletes the project.
- **Let the token set the limit.** A project token, or a fine-grained one, reaches only its own projects, whichever name a request uses.

A mount created before v0.23.0 forwards the decoded path, and GitLab answers `404` to a project named this way. Check its policies for rules that name a project by ID only, then turn the setting on:

```bash
warden write gitlab/config '{
  "preserve_escaped_path": true
}'
```

A proxy in front of Warden must leave `%2F` alone.

## Paging and redirects

GitLab puts the address of the next page in a `Link` header, and a moved project's new address in `Location`. Warden rewrites both onto the gateway, so a client that follows them stays on Warden. It needs the address clients reach Warden at, set once for the whole deployment in the root namespace:

```bash
warden protected-resource configure -resource-url=https://warden.example.com
```

GitLab writes its links under its own `external_url`. If Warden reaches GitLab at another address, name both:

```bash
warden write gitlab/config '{
  "gitlab_address": "https://gitlab.internal.example.com",
  "gitlab_external_url": "https://gitlab.example.com"
}'
```

Only REST addresses in the headers of a `GET` or `HEAD` are rewritten, never the body. A redirect to object storage, for an artifact for example, goes there directly, unless GitLab is set to proxy its downloads.

## GraphQL

GraphQL is one address, `/api/graphql`, for every query and every change, so the path tells policy nothing. Either let a [fine-grained token](#what-to-mint) set the limit, or list the documents a role may send:

```bash
warden policy write gitlab-graphql - <<'EOF'
path "gitlab/role/+/gateway/api/graphql" {
  capabilities = ["create"]
  condition    = <<-CEL
    request.data.query in [
      'query($path: ID!) { project(fullPath: $path) { id name } }'
    ] &&
    request.data.variables.path in ['team/project'] &&
    !has(request.data.operationName)
  CEL
}
EOF
```

```bash
curl -X POST "${GITLAB_ENDPOINT}/api/graphql" \
  -H "Authorization: Bearer ${JWT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "query": "query($path: ID!) { project(fullPath: $path) { id name } }",
    "variables": { "path": "team/project" }
  }'
```

- **The text must match exactly**, spaces and line breaks included. List the document as the client sends it: python-gitlab, for one, reprints a query before sending it.
- **A broader rule doesn't open it up.** The role can keep `gitlab/role/+/gateway*` in another policy, because [the most specific path decides](/identity/policies/#path-matching).

Warden accepts one shape of request: a `POST` of a JSON object with a string `query`, and no other fields than `variables`, `operationName`, `extensions` and `remove_deprecated`.

## Acting for the user

With an administrator's token on the source, Warden can mint a token that is the **user's own** in GitLab: what the agent does shows under their name, and it reaches only what they can reach, within the permissions the spec names. It works on GitLab Self-Managed and GitLab Dedicated, 19.2 or later, not on GitLab.com.

**1. Give the user an auth mount**, of kind `human`, that trusts the provider they sign in with:

```bash
warden auth enable -path=jwt-users jwt
warden write auth/jwt-users/config '{
  "oidc_discovery_url": "https://idp.example.com",
  "bound_issuer": "https://idp.example.com",
  "bound_audiences": ["warden"],
  "entity_kind": "human",
  "facts": {
    "/may_act/sub": "authorized_agent"
  }
}'
```

**2. Name it on the provider**, next to the agent's:

```bash
warden write gitlab/config '{
  "auto_auth_path": "auth/jwt/",
  "user_auth_path": "auth/jwt-users/"
}'
```

**3. Create the source and the spec** as in [Tokens that act for a user](/credential-drivers/gitlab/#tokens-that-act-for-a-user), with `delegated_user_auth_mount` set to `auth/jwt-users/`.

**4. Pair the agent with the user**, in the role's policy. Without the condition, any agent that holds the role could act for any user whose token it got hold of:

```bash
warden policy write gitlab-as-user - <<'EOF'
path "gitlab/role/+/gateway/api/v4/projects/*" {
  capabilities = ["read"]
  condition    = "user.present && user.metadata.authorized_agent == agent.principal"
}
EOF
```

`authorized_agent` comes from the `may_act` claim of the user's token. [Bind the user to the agent](/identity/cel-conditions/#9-bind-the-user-to-the-agent-acting-for-them) has the other ways to pair them.

**5. Create the role and grant it**, as in Step 5, with this policy and this spec:

```bash
warden role create gitlab-as-user -json '{
  "policies": ["gitlab-as-user"],
  "cred_spec_name": "gitlab-as-user",
  "provider_path": "gitlab/"
}'
```

**6. Send both identities.** The user goes in `Authorization`, and the agent in `X-Warden-Agent-Token` or a client certificate:

```bash
curl "${WARDEN_ADDR}/v1/gitlab/role/gitlab-as-user/gateway/api/v4/projects/6/jobs" \
  -H "Authorization: Bearer ${USER_TOKEN}" \
  -H "X-Warden-Agent-Token: ${AGENT_JWT}"
```

For Git, the user's token is the password, and the spec needs `download_code` to clone and `push_code` to push.

| Case | Answer |
|---|---|
| No user on the request, or their token expired | `401` |
| A user of another mount, without the claim, or with no ordinary active GitLab account | `403` |

## What Warden refuses

These are refused whatever policy says, and nothing reaches GitLab:

| Request | Answer |
|---|---|
| Rotating or revoking the injected token, or creating a personal access token or an SSH key for its user, over REST or GraphQL | `403` |
| A GraphQL request of another shape than [the one above](#graphql) | `400`, `405` or `415` |
| A form `POST` with a `_method` field | `400`. Send the request with the method itself. |
| A `POST` with a body and no `Content-Type` | `415` |

Creating project and group tokens is left to policy and to the token's own permissions. [Request bodies and policy](/provider-backends/configuration/#request-bodies-and-policy) lists what every provider refuses.

## Client libraries

Give the client the role's address and its Warden JWT, in `Authorization` rather than GitLab's `PRIVATE-TOKEN` header:

| Client | Setup |
|---|---|
| python-gitlab | `gitlab.Gitlab(url="<role URL>", oauth_token="<jwt>")` |
| client-go | `gitlab.NewOAuthClient("<jwt>", gitlab.WithBaseURL("<role URL>"))` |
| glab | `GITLAB_HOST` is Warden's host, `GITLAB_SUBFOLDER` the role URL's path, and `GLAB_API_PROTOCOL` its scheme |

The role URL is `$WARDEN_ADDR/v1/gitlab/role/<role>/gateway`. client-go's `GraphQL.Do`, which most glab commands use too, drops that path. Give it `$WARDEN_ADDR` as its address, with the headers `X-Warden-Provider: gitlab` and `X-Warden-Role: <role>`.

## Cleanup

To stop Warden and the identity provider:

```bash
# Stop Warden (Ctrl+C in the terminal where it's running)

# Stop and remove the identity provider containers
docker compose -f docker-compose.quickstart.yml down -v
```

Since Warden dev mode uses in-memory storage, all configuration is lost when the server stops.

## Minting Project and Group Access Tokens

Project and group tokens (`project_access_token` and `group_access_token`, configured in Step 3) are limited by an access level and by GitLab's scopes.

### Access Levels

Give the number or the word:

| Value | Word |
|-------|------|
| 10 | `guest` |
| 20 | `reporter` |
| 30 | `developer` |
| 40 | `maintainer` |
| 50 | `owner` |

The source's own account must hold at least that level on the project or group.

### Scopes

GitLab lists them for [project](https://docs.gitlab.com/user/project/settings/project_access_tokens/) and [group](https://docs.gitlab.com/user/group/settings/group_access_tokens/) tokens. The usual ones are `read_api`, `api`, `read_repository` and `write_repository`. They apply to the whole project or group: to name single permissions, use a [fine-grained token](/credential-drivers/gitlab/#fine-grained-tokens).

## Authentication Methods

How the source signs in to GitLab to mint tokens, when it stores its credential:

| Method | What it is | Rotation |
|--------|------------|----------|
| **PAT** | A personal access token, best of a bot account | Through GitLab's rotate API |
| **OAuth2** | An application ID and secret, owned by the instance rather than a person | Through GitLab's renew-secret API |

Fine-grained tokens, and tokens that act for a user, need PAT.

## Credential Rotation

Set `rotation_period` on a source that stores its credential. GitLab replaces the old one and ends it in the same call, so there is no waiting period to configure:

- **PAT mode:** `POST /api/v4/personal_access_tokens/{id}/rotate`. The new token [expires](/credential-drivers/gitlab/#capabilities), so a source taken off rotation stops working when its last token does.
- **OAuth2 mode:** `POST /api/v4/applications/{id}/renew-secret`.

## TLS Certificate Authentication

The steps above use JWT authentication. Alternatively, you can authenticate with a TLS client certificate. This is useful for workloads that already have X.509 certificates — Kubernetes pods with cert-manager, VMs with machine certificates, or SPIFFE X.509-SVIDs from a service mesh.

:::note[Prerequisite]
Certificate auth requires mTLS on the Warden listener so the client certificate can be presented during the handshake. See [Enabling mTLS on the listener](/auth-methods/cert/#enabling-mtls-on-the-listener).
:::

Steps 2-4 (provider, credential and policy setup) are identical. Replace Steps 1, 5 and 6 with the following.

### Enable Cert Auth

```bash
warden auth enable cert
```

### Configure Trusted CA

Provide the PEM-encoded CA certificate that signs your client certificates:

```bash
warden write auth/cert/config trusted_ca_pem=@/path/to/ca.pem
```

### Configure Provider for Cert Auth

Update the provider config to use cert auth. `default_role` names the role a request without one uses:

```bash
warden write gitlab/config <<EOF
{
  "gitlab_address": "https://gitlab.com",
  "auto_auth_path": "auth/cert/",
  "default_role": "gitlab-user",
  "timeout": "30s",
  "max_body_size": 10485760
}
EOF
```

### Grant the Role to Certificates

Create the role as in Step 5, and grant it with a group whose rule matches certificate fields:

```bash
warden role create gitlab-user -json '{
  "policies": ["gitlab-access"],
  "cred_spec_name": "gitlab-project-token",
  "provider_path": "gitlab/"
}'

warden identity group create gitlab-user-agents -json '{
  "type": "virtual",
  "roles": ["gitlab-user"],
  "rules": [
    { "mount": ["auth/cert/"], "cn": ["agent-*"] }
  ]
}'
```

Values support glob patterns; a rule can also match `serial`, `ou`, `org`, `dns_san`, `email_san`, `uri_san` or `ca`. See [Grant the role with a group](/auth-methods/cert/#step-4-grant-the-role-with-a-group).

### Make Requests with Certificates

```bash
# Role in URL path
curl --cert client.pem --key client-key.pem \
    --cacert warden-ca.pem \
    https://warden.internal/v1/gitlab/role/gitlab-user/gateway/api/v4/projects

# Default role (no role in URL)
curl --cert client.pem --key client-key.pem \
    --cacert warden-ca.pem \
    https://warden.internal/v1/gitlab/gateway/api/v4/projects
```

## Self-Hosted GitLab

To use with a self-hosted GitLab instance, set `gitlab_address` in both the provider config and credential source config:

```bash
warden write gitlab/config <<EOF
{
  "gitlab_address": "https://gitlab.example.com",
  "auto_auth_path": "auth/jwt/"
}
EOF
```

All gateway requests will be proxied to the configured GitLab instance.

### Custom CA Certificate

If your GitLab instance uses a certificate signed by a private CA:

```bash
# Base64-encode the CA certificate
CA_DATA=$(base64 < /path/to/corporate-ca.pem)

warden write gitlab/config <<EOF
{
  "gitlab_address": "https://gitlab.internal.corp",
  "ca_data": "${CA_DATA}",
  "auto_auth_path": "auth/jwt/"
}
EOF
```

### Development / Testing (no TLS)

For local development against a GitLab instance without TLS:

```bash
warden write gitlab/config <<EOF
{
  "gitlab_address": "http://localhost:8080",
  "tls_skip_verify": true,
  "auto_auth_path": "auth/jwt/"
}
EOF
```
