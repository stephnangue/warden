---
title: "Google Workspace"
description: "Call Gmail, Drive, Calendar and the other Workspace APIs through Warden as the signed-in user, with no service account key and no Google token in the agent."
added: v0.23
---

The Google Workspace provider (`gws`) fronts Gmail, Drive, Calendar, Docs, Sheets, Slides,
Forms, Tasks, Chat, People and the Admin SDK. The agent calls a Warden URL that names the
Google API host. Warden gets a Google token that acts as **the user the agent works for**,
adds it to the request and forwards it. The agent never holds a Google token.

Google sees the user: `users/me` is that user's mailbox, and a file they cannot open stays
closed.

## How a request flows

Google has no on-behalf-of exchange for Workspace. The way in is **domain-wide
delegation**: a Workspace administrator lets one service account act for the users of the
domain, for a list of scopes. Warden uses it without a service account key.

1. The user signs in, and the agent holds the user's token for Warden.
2. The agent calls Warden with the user's token in `Authorization` and its own identity
   apart: a client certificate, or `X-Warden-Agent-Token`. Warden admits the agent through
   `auto_auth_path` and the user through `user_auth_path`.
3. Policy decides whether this agent may make this call for this user.
4. Warden reads the user's address from their verified token and checks its domain against
   the list on the credential spec.
5. Warden presents a signed assertion to Google's **Security Token Service**, then asks
   Google to sign a short statement: *this service account acts as this user, for these
   scopes*. Google signs it with the key it holds for the account.
6. Google's token endpoint trades the statement for an access token that acts as the user.
7. Warden adds the token to the request and forwards it.

:::note[Steps 4 to 6 run only on a cache miss]
Warden caches the token per user, so most requests go from step 3 to step 7. One user's
token is never served to another. Google issues it for one hour and has no way to revoke
it; `max_ttl` on the spec makes Warden drop it sooner.
:::

:::caution[Google does not limit which users the account can act for]
Once delegated, the service account can act as **any** user of the Workspace domain, for
the scopes it was given. Three things in this guide are what narrow it, so set all three:
the domain list on the spec (Step 4), the policy that pairs the agent with the user
(Step 5), and a Google-side grant that lets only this kind of Warden assertion ask for a
signature ([Prerequisites](#prerequisites)).
:::

## Prerequisites

- Warden's [OIDC issuer](/federation/oidc-issuer/) enabled. Google must be able to read its
  public keys: at the issuer's address, through a
  [publisher](/federation/oidc-issuer/#publishers-reaching-internet-facing-upstreams), or
  as a key file you upload to the pool provider.
- A Google Cloud project, and the right to create service accounts and workload identity
  pools in it.
- A Google Workspace **super administrator**, for one screen of the Admin console. A
  personal Gmail account has no domain to delegate.
- An identity provider your users sign in with, whose tokens carry their Workspace address.

:::note[New to Warden?]
Follow [Local dev setup](/provider-backends/local-dev-setup/) to start a local dev
environment (Ory Hydra + a Warden dev server) before Step 1. Hydra issues the agent's
token; the user's token comes from your own identity provider.
:::

### On Google Cloud

The commands use these names:

```bash
export PROJECT_ID="my-project"
export PROJECT_NUMBER="123456789"
export SA="workspace-dwd@${PROJECT_ID}.iam.gserviceaccount.com"
export POOL="warden-workspace"
```

Turn on the APIs, the ones Warden calls and the ones your agents need:

```bash
gcloud services enable --project="$PROJECT_ID" \
  sts.googleapis.com iamcredentials.googleapis.com \
  gmail.googleapis.com drive.googleapis.com calendar-json.googleapis.com
```

Create the service account, with no key, and a role that can do one thing, ask Google to
sign:

```bash
gcloud iam service-accounts create workspace-dwd --project="$PROJECT_ID"

gcloud iam roles create wardenSignJwt --project="$PROJECT_ID" \
  --title="Warden signJwt" \
  --permissions=iam.serviceAccounts.signJwt
```

Create a workload identity pool **used for nothing else**, with a provider that trusts
Warden's issuer:

```bash
gcloud iam workload-identity-pools create "$POOL" \
  --project="$PROJECT_ID" --location=global

gcloud iam workload-identity-pools providers create-oidc warden \
  --project="$PROJECT_ID" --location=global \
  --workload-identity-pool="$POOL" \
  --issuer-uri="https://warden.example.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.warden_resource=assertion.warden_resource,attribute.warden_namespace=assertion.warden_namespace" \
  --attribute-condition="assertion.warden_resource.startsWith('gcp-dwd:') && assertion.warden_namespace == 'root'"
```

The condition has two halves, and both matter:

- `warden_resource` starts with `gcp-dwd:` only in an assertion Warden makes for a
  delegation spec. No other spec can write that prefix, so no other spec can use this pool.
- `warden_namespace` names the [namespace](/concepts/namespaces/) the spec is in. One
  issuer signs for all of them, so without this half a spec in any namespace would do. It is
  `root` for the root namespace, and the path with its final slash for another, such as
  `team-a/`.

Let the assertions made for this service account, and no others, ask for its signature:

```bash
gcloud iam service-accounts add-iam-policy-binding "$SA" \
  --project="$PROJECT_ID" \
  --role="projects/${PROJECT_ID}/roles/wardenSignJwt" \
  --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL}/attribute.warden_resource/gcp-dwd:${SA}"
```

### In the Workspace Admin console

Get the account's numeric client ID:

```bash
gcloud iam service-accounts describe "$SA" --project="$PROJECT_ID" \
  --format='value(oauth2ClientId)'
```

As a super administrator, open **Security** > **Access and data control** > **API
controls** > **Manage domain-wide delegation** > **Add new**. Enter that number, not the
account's email address, and the scopes the agents need, separated by commas:

```
https://www.googleapis.com/auth/gmail.readonly,https://www.googleapis.com/auth/drive.file
```

Give it the narrowest scopes that do the job. Google applies a change within minutes most
of the time, and within 24 hours at most.

## Step 1: Configure Auth for the Agent and the User

The agent and the user each have their own auth mount.

**The agent** authenticates with a JWT. Enabling the mount and configuring the key source
is covered once in [JWT auth](/auth-methods/jwt/#step-1-configure-the-key-source). For the
local dev setup:

```bash
warden auth enable jwt
warden write auth/jwt/config '{
  "jwks_url": "http://localhost:4444/.well-known/jwks.json",
  "bound_issuer": "http://localhost:4444",
  "bound_audiences": ["warden"]
}'
```

**The user** authenticates on a `human` mount that trusts your identity provider:

```bash
warden auth enable -path=workspace-users jwt
warden write auth/workspace-users/config '{
  "oidc_discovery_url": "https://idp.example.com",
  "bound_issuer": "https://idp.example.com",
  "bound_audiences": ["warden"],
  "entity_kind": "human",
  "facts": {
    "email": "email",
    "/may_act/sub": "authorized_agent"
  }
}'
```

`facts` picks what Warden keeps from the user's token:

- `email` is who the Google token will act as. **Whoever controls this claim decides whose
  mailbox opens**, so take it from the identity provider your Workspace directory follows,
  in a claim users cannot edit themselves. It must be the user's primary address or one of
  their own aliases.
- `authorized_agent` is the agent the user lets act for them, from the token's `may_act`
  claim. Step 5 compares it with the agent on the request.

> **Set this up before configuring the provider.** The provider resolves
> `auto_auth_path` per request — writing the config only checks that it is
> non-empty, not that the mount exists — so a gateway call fails with `no auth
> mount registered ... for implicit auth` if the referenced auth mount isn't
> there yet.

:::note[If your users sign in with Google itself]
Use `https://accounts.google.com` for `oidc_discovery_url` and `bound_issuer`, and your
OAuth client ID as the audience. Two things change:

- Map `hd` as well (`"hd": "hd"`), and require it in policy:
  `user.metadata.hd == 'example.com'`. Google sets it only for an account your Workspace
  manages. A personal Google account can carry a `@example.com` address without it.
- Google's ID tokens have no `may_act` claim, so they cannot say which agent the user
  trusts. Decide it in policy instead, for example by naming the one agent the role is for:
  `agent.principal == 'mail-assistant'`.
:::

## Step 2: Mount and Configure the Provider

```bash
warden provider enable gws
```

Configure it with both auth mounts, and only the hosts your agents need:

```bash
warden write gws/config <<EOF
{
  "auto_auth_path": "auth/jwt/",
  "user_auth_path": "auth/workspace-users/",
  "allowed_host_suffixes": [".gmail.googleapis.com", ".www.googleapis.com"],
  "timeout": "60s"
}
EOF
```

`www.googleapis.com` is where Drive v3 and Calendar v3 live. Leave
`allowed_host_suffixes` out to allow [every Workspace host](#configuration-reference).

Large uploads and sign-in challenges need the address clients reach Warden at. The setting
is for the whole deployment, written in the root namespace:

```bash
warden protected-resource configure -resource-url=https://warden.example.com
```

See [protected-resource](/cli/protected-resource/), and
[Provider configuration](/provider-backends/configuration/) for the common fields.

## Step 3: Create a Role and Grant It

A [role](/identity/roles/) binds the credential spec and the policy. Both come in the next
steps, so the write warns that they do not exist yet:

```bash
warden role create workspace-agent -json '{
  "policies": ["workspace-access"],
  "cred_spec_name": "workspace-user",
  "provider_path": "gws/"
}'
```

A virtual [group](/identity/groups/) grants it to the agents the JWT mount admits:

```bash
warden identity group create workspace-agents -json '{
  "type": "virtual",
  "roles": ["workspace-agent"],
  "rules": [
    { "mount": ["auth/jwt/"] }
  ]
}'
```

:::caution[In production, register the agent]
The group above grants the role to every agent the mount admits: fine for trying the provider, not for production. In production, register each agent: create an [entity](/identity/entities/) for it, have its team [sponsor](/identity/sponsors/) it, and grant the role through a [static group](/identity/groups/) that lists the entity. Mark the role `governed_only` so no virtual group can grant it. Claim the agent's native identity last ([Rolling out](/identity/entities/#rolling-out)); [Governing an agent](/tutorials/identity/govern-an-agent/) walks through it.
:::

The user is granted nothing: their token says who the request is for.

## Step 4: Create a Credential Source and Spec

The source names the pool provider. It stores no secret:

```bash
warden cred source create gcp-workspace -json '{
  "type": "gcp",
  "config": {
    "auth_method": "oidc_federation",
    "workload_identity_provider": "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/warden-workspace/providers/warden"
  }
}'
```

The spec says who to act as, and what for:

```bash
warden cred spec create workspace-user -json '{
  "source": "gcp-workspace",
  "max_ttl": 3600,
  "config": {
    "mint_method": "delegated_access_token",
    "subject_token_source": "warden_identity",
    "assertion_user_claims": "email",
    "delegated_user_claim": "email",
    "delegated_user_domains": "example.com",
    "target_service_account": "workspace-dwd@my-project.iam.gserviceaccount.com",
    "scopes": "https://www.googleapis.com/auth/gmail.readonly,https://www.googleapis.com/auth/drive.file"
  }
}'
```

- `delegated_user_claim` is the fact that holds the user's address. It must also be listed
  in `assertion_user_claims`.
- `delegated_user_domains` lists the domains the spec may act for, matched exactly: a
  subdomain needs its own entry. A user of any other domain is refused with `403`, before
  Google is asked anything.
- `scopes` has no default. Each one must be on the Admin console entry.

See the [GCP credential driver](/credential-drivers/gcp/#acting-as-a-workspace-user) for
every rule.

## Step 5: Create a Policy

Write down what the agent may do, and leave the rest refused. Reading mail, and adding
events to the user's own calendar with people of the company only:

```bash
warden policy write workspace-access - <<'EOF'
path "gws/role/+/gateway/gmail.googleapis.com/gmail/v1/users/me/messages*" {
  capabilities = ["read"]
  condition    = "user.present && user.metadata.authorized_agent == agent.principal"
}

path "gws/role/+/gateway/www.googleapis.com/calendar/v3/calendars/primary/events" {
  capabilities = ["create"]
  condition    = <<-CEL
    user.present &&
    user.metadata.authorized_agent == agent.principal &&
    (!has(request.data.attendees) ||
      request.data.attendees.all(a, a.email.endsWith('@example.com')))
  CEL
}

path "gws/role/+/gateway/www.googleapis.com/upload/drive/v3/files" {
  capabilities = ["create", "update"]
  condition    = "user.present && user.metadata.authorized_agent == agent.principal"
}
EOF
```

- `user.metadata.authorized_agent == agent.principal` is the pairing. Without it, any agent
  that holds the role could act for any user whose token it got hold of. See
  [Bind the user to the agent](/identity/cel-conditions/#9-bind-the-user-to-the-agent-acting-for-them).
- A request with no user is answered `401` with a challenge, so the client can sign the
  user in and retry.

:::caution[Allow paths, rather than deny them]
Google often has several paths for one action. Gmail sends mail from
`users/me/messages/send`, from `users/me/drafts/send`, and from both under `/upload/` and
`/resumable/upload/`; and `users/me` can also be written as the user's address. A policy
that lists what is allowed is right by default. One that denies the paths you thought of is
not.
:::

## Step 6: Make Requests

The agent gets its JWT as in [Obtaining a JWT](/auth-methods/jwt/#obtaining-a-jwt), with
`audience=warden`, and exports it as `$AGENT_JWT`. The user's token is `$USER_TOKEN`.

The URL is `/v1/gws/role/{role}/gateway/{google-host}/{google-path}`:

```bash
export GW="${WARDEN_ADDR}/v1/gws/role/workspace-agent/gateway"
```

### The user's latest mail

```bash
curl "${GW}/gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=10" \
  -H "Authorization: Bearer ${USER_TOKEN}" \
  -H "X-Warden-Agent-Token: ${AGENT_JWT}"
```

### Create a calendar event

```bash
curl -X POST "${GW}/www.googleapis.com/calendar/v3/calendars/primary/events" \
  -H "Authorization: Bearer ${USER_TOKEN}" \
  -H "X-Warden-Agent-Token: ${AGENT_JWT}" \
  -H "Content-Type: application/json" \
  -d '{
    "summary": "Sync",
    "start": { "dateTime": "2026-12-21T10:00:00Z" },
    "end": { "dateTime": "2026-12-21T10:30:00Z" },
    "attendees": [{ "email": "bob@example.com" }]
  }'
```

It needs a Calendar scope on the spec and in the Admin console, such as
`https://www.googleapis.com/auth/calendar.events`.

### From a Google client library

- Set the client's root URL to `$WARDEN_ADDR/v1/gws/role/<role>/gateway/<google-host>/`.
  Agents read the part before the host from the role's `url` in
  [discovery](/concepts/discovery-and-skills/).
- Give the client a fixed token: the user's.
- Send the agent's identity on every request: a client certificate, or
  `X-Warden-Agent-Token` as a default header.
- Turn batching off.

## What the gateway refuses

Each of these could carry something policy does not see, so it is refused whatever policy
says, and nothing reaches the API:

| Request | Answer |
|---|---|
| A batch (`/batch/…`): one body, many requests | `400` `batchNotSupported`. Send them one by one. |
| `access_token`, `oauth_token`, `key` or `userProject` in the query, or a `$` parameter other than `$alt`, `$fields`, `$prettyPrint` and `$.xgafv` | `400` `credentialInQuery` |
| A body that is not labelled as JSON, by one `Content-Type` | `415` `unsupportedMediaType`. CalDAV and CardDAV are XML, so they are refused too. |
| A body on `GET`, `HEAD` or `DELETE` | `400` `bodyNotAllowed` |
| A host the mount does not allow | `403` `hostNotAllowed` |

Methods such as `messages/batchDelete` and `documents/{id}:batchUpdate` are ordinary paths,
and work. Warden also removes the `X-Goog-Api-Key` and `X-Goog-User-Project` headers, and
the [headers that override a method](/provider-backends/configuration/#request-bodies-and-policy).

## Uploads and downloads

A path under `/upload/` or `/resumable/upload/` takes the file itself, so Warden does not
read its body, and **a condition on `request.data` sees no field there**. Decide on the path,
as the Drive rule in Step 5 does.

A resumable upload opens with a request that returns a session address. Warden rewrites that
address so the chunks come back through the gateway:

```bash
curl -i -X POST "${GW}/www.googleapis.com/upload/drive/v3/files?uploadType=resumable" \
  -H "Authorization: Bearer ${USER_TOKEN}" \
  -H "X-Warden-Agent-Token: ${AGENT_JWT}" \
  -H "Content-Type: application/json; charset=UTF-8" \
  -H "X-Upload-Content-Type: application/pdf" \
  -d '{ "name": "report.pdf" }'
# Location: https://warden.example.com/v1/gws/role/workspace-agent/gateway/www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=…
```

- Send each chunk with `PUT` to that address. The policy needs `update` for it.
- A chunk may be no larger than `max_body_size`, 10 MB by default and 100 MB at most.
- Without the external address of Step 2, Warden answers `501` `uploadNotRoutable`. Set it,
  or upload in one request with `uploadType=multipart`.
- The rewrite keeps ordinary clients on Warden. It is not a barrier: to Google, the session
  address is itself the permission to send that one file. What policy decides is whether
  the session may open.

A download is a `GET` with `alt=media`, and needs nothing special.

## Errors

A refusal from Warden has the shape of Google's own errors, so a Google client library reads
it as usual:

```json
{
  "error": {
    "code": 403,
    "message": "Warden: ...",
    "status": "PERMISSION_DENIED",
    "errors": [{ "message": "Warden: ...", "domain": "global", "reason": "userNotAllowed" }]
  }
}
```

| Case | Answer |
|---|---|
| No user on the request, or their token expired | `401` `authError`, with a `WWW-Authenticate` challenge |
| The user is outside `delegated_user_domains`, or Google has no such user | `403` `userNotAllowed` |
| Google refused the delegation or the signature | `403`. The server log says what to fix. |
| Google gave no usable answer | `503` `backendError` |

## In the audit log

The entry of a call names the agent and the user, and the credential's metadata adds
`delegated_user`, the address Warden acted as, with `service_account` and `scopes`. When the
user's address is an alias, that is what is recorded, though Google acts as the account's
primary user. See [Audit](/concepts/audit/).

## TLS Certificate Authentication

The agent can authenticate with a TLS client certificate instead of a JWT. The user's token
still rides `Authorization`.

:::note[Prerequisite]
Certificate auth requires mTLS on the Warden listener so the client certificate can be presented during the handshake. See [Enabling mTLS on the listener](/auth-methods/cert/#enabling-mtls-on-the-listener).
:::

```bash
warden auth enable cert
warden write auth/cert/config trusted_ca_pem=@/path/to/ca.pem
```

Grant the role to the certificates whose common name matches, in place of the group of
Step 3:

```bash
warden identity group create workspace-agents -json '{
  "type": "virtual",
  "roles": ["workspace-agent"],
  "rules": [
    { "mount": ["auth/cert/"], "cn": ["agent-*"] }
  ]
}'
```

Point the provider's agent side at the cert mount:

```bash
warden write gws/config '{ "auto_auth_path": "auth/cert/" }'
```

```bash
curl --cert client.pem --key client-key.pem \
    --cacert warden-ca.pem \
    "https://warden.example.com/v1/gws/role/workspace-agent/gateway/gmail.googleapis.com/gmail/v1/users/me/messages" \
    -H "Authorization: Bearer ${USER_TOKEN}"
```

## Acting as a service account instead

Some Admin SDK work belongs to no user. Assign a Workspace admin role to a service account
directly, and bind the role to a `gcp` spec that issues that account's own token
(`impersonated_access_token`). The provider takes both kinds of token. Such a role needs no
user, so leave the `user` conditions out of its policy.

## Configuration reference

| Field | Default | Description |
|---|---|---|
| `allowed_host_suffixes` | The eleven hosts below | Hosts this mount sends tokens to. Each starts with a dot and ends in `.googleapis.com`; `.gmail.googleapis.com` allows `gmail.googleapis.com` and hosts under it. An empty list restores the default. |
| `auto_auth_path` | — | The auth mount that admits the agent. |
| `user_auth_path` | — | The auth mount that admits the user. |
| `default_role` | — | The role used when the request names none. |
| `timeout` | `60s` | How long one call, or one upload chunk, may take. |
| `max_body_size` | `10485760` (10 MB) | Maximum request body size (max 100 MB). It bounds an upload chunk. |

The default hosts are `www`, `gmail`, `drive`, `docs`, `sheets`, `slides`, `forms`, `tasks`,
`chat`, `people` and `admin`, each under `.googleapis.com`.

## Troubleshooting

**`403`, and the log says domain-wide delegation is not authorized.** The Admin console entry
is missing, holds the account's email address instead of its numeric client ID, or is too
recent. Every scope on the spec must be on the entry.

**`403`, and the log says Google would not sign as the account.** Check the binding of the
`wardenSignJwt` role, and that the pool provider's condition names the spec's namespace.

**`403` `userNotAllowed` for a user of the right domain.** Google has no account with that
address. The identity provider's claim must hold the Workspace address, not a login name.

**`401` although the user's token is valid.** The token was issued for another audience, or
by another issuer than the user mount trusts.

## See also

- [GCP credential driver](/credential-drivers/gcp/#acting-as-a-workspace-user) — the source and spec keys.
- [Delegation](/concepts/delegation/) — the agent, the user, and who decides.
- [Microsoft Graph](/provider-backends/msgraph/) — the same pattern for Microsoft 365.
