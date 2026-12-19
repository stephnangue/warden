---
title: "OIDC"
sidebar:
  label: Overview
updated: v0.23
---

The `oidc` auth method signs **people** in: operators who run Warden from
the CLI, with the identity provider they already use. It runs the OpenID
Connect authorization code flow with PKCE, driven by `warden login` from a
loopback redirect, and issues a **ticket** (a `wdt.` token) that lasts the
mount's `session_ttl`. The ticket is bound to a key that stays on the person's
machine, and the mount can [require MFA](#require-mfa). Agents and workloads
use the other auth methods. If you have no identity provider, people can use a
[client certificate](/deploy/#with-a-certificate) instead.

People are never entities. A ticket carries the person's native identity and
the ID token claims the mount maps, and no role: each request asks for one,
and [virtual groups](/identity/groups/) whose rules match those claims grant
it. This page is the reference for the mount. How sign-in, sessions and role
choice work for the person is covered in
[Human operators](/identity/human-operators/).

## Prerequisites

- A **Warden server** unsealed, reachable from the operators' machines.
- An **OpenID Connect provider** with a discovery document, where you can
  register an application.
- The **roles** you want to grant, for example the
  [built-in roles](/identity/built-in-roles/).

## Identity providers

Each of these pages takes one provider through the steps below, with its
settings, how it reports MFA, and its quirks:

- [Microsoft Entra ID](/auth-methods/oidc/entra/)
- [Keycloak](/auth-methods/oidc/keycloak/)
- [Amazon Cognito](/auth-methods/oidc/cognito/)

Any other OpenID Connect provider works the same way: follow the steps below.
Check in its documentation how it names the groups or roles claim, how many
values it puts in a token, and whether it ignores the port on a `localhost`
redirect URI.

## Step 1: Register Warden at the identity provider

Register Warden as an OpenID Connect client that uses the authorization code
grant:

- **Redirect URI.** `warden login` listens on
  `http://localhost:8251/oidc/callback` and sends that as the redirect URI.
  Register it exactly. `-callback-port` changes the port: some providers
  ignore the port on a `localhost` redirect URI, others need each port
  registered.
- **Client type.** A confidential client with `client_auth` `client_secret`
  or `private_key_jwt`; a public client with `none`.
- **Claims.** A claim in the ID token listing each person's groups or roles,
  for [groups](/identity/groups/) to match.
- **Issuer.** The issuer the provider publishes must equal
  `oidc_discovery_url` exactly, trailing slash included.

## Step 2: Enable and configure the mount

```bash
warden auth enable oidc
```

This mounts at `auth/oidc/`, the mount `warden login` uses by default. Use
`-path` for another one, and `warden login -path=<name>` to reach it.

Write the configuration. The discovery document is fetched before anything is
stored, and its issuer must equal `oidc_discovery_url`:

```bash
warden write auth/oidc/config '{
  "oidc_discovery_url": "https://login.example.com",
  "client_id": "warden",
  "client_auth": "none",
  "allowed_redirect_uris": ["http://localhost/oidc/callback"],
  "facts": {
    "groups": "idp_groups"
  },
  "session_ttl": "4h"
}'
```

This is a public client: PKCE protects the code, and there is no secret to
keep. For a confidential client, set `client_auth` to `client_secret` and send
`client_secret`.

`warden write` reads a JSON argument as `key=value` pairs when it contains an
`=`. When a value holds one, put the JSON in a file and pass it on stdin:
`warden write auth/oidc/config < oidc.json`.

A write merges onto the stored configuration: keys not sent are kept,
secrets included. Changing `client_auth` drops the stored client secret,
private key and certificate unless the same write sends them. Switching to a
certificate, with the PEM files folded into JSON by `jq`:

```bash
jq -n --rawfile key warden-oidc.key --rawfile cert warden-oidc.crt '{
  "client_auth": "private_key_jwt",
  "private_key": $key,
  "client_certificate": $cert
}' | warden write auth/oidc/config
```

`warden read auth/oidc/config` shows the configuration; `client_secret` and
`private_key` are never read back.

## Step 3: Grant roles with a virtual group

Every ticket the mount issues answers these facts, which group rules match:

| Fact | Value |
|---|---|
| `sub` | The ID token's `sub`. |
| `iss` | The ID token's `iss`, equal to `oidc_discovery_url`. |
| `aud` | The ID token's `aud`, which includes `client_id`. |
| `kind` | Always `human`. |
| `mount` | The mount's path in its namespace, e.g. `auth/oidc/`. |
| *mapped* | Each claim named in `facts`, under the fact name it maps to. |

Every other claim is dropped at sign-in. With the configuration above, grant
`warden-viewer` to everyone in the identity provider's `warden-viewers` group:

```bash
warden identity group create viewers -json '{
  "type": "virtual",
  "description": "People in the warden-viewers group of the identity provider",
  "roles": ["warden-viewer"],
  "rules": [
    {
      "mount": ["auth/oidc/"],
      "kind": ["human"],
      "idp_groups": ["warden-viewers"]
    }
  ]
}'
```

How the groups claim is named, and what its values look like, depends on the
provider: see its page under [Identity providers](#identity-providers).

## Step 4: Sign in

```bash
warden login
```

The browser opens at the identity provider. Once the person signs in, the
CLI saves the session and picks a role among those the groups grant. Flags,
role choice and the session on disk are described in
[Human operators](/identity/human-operators/#warden-login).

## Tickets bound to a key

`warden login` makes a new key for each sign-in, and the ticket names that key.
The CLI then signs every request with it, following DPoP
([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)). A ticket copied without
its key is refused, wherever it was copied from.

This is on by default, and people have nothing to do: `warden login` handles
the key. It is kept in the operating system's keystore, or in the session file
when there is none (see
[Human operators](/identity/human-operators/#the-session-on-your-machine)).

The operator roles need it. `warden-admin`, `warden-provider-admin`,
`warden-security-admin` and `warden-root` are refused to a ticket that is bound
to no key. So is any role marked
[`key_proof_only`](/identity/roles/#key_proof_only-roles).

### A mount for tools that can't sign

Some tools present a ticket themselves: an MCP client with a fixed header, or a
script that calls the API with `curl`. They can't sign requests, so they need a
ticket that is bound to nothing. Give them a mount of their own, and keep the
binding on the one that operators use:

```bash
warden auth enable oidc -path=oidc-clients

warden write auth/oidc-clients/config '{
  "oidc_discovery_url": "https://login.example.com",
  "client_id": "warden",
  "client_auth": "none",
  "allowed_redirect_uris": ["http://localhost/oidc/callback"],
  "facts": { "groups": "idp_groups" },
  "dpop_enabled": false
}'
```

Grant roles through it with a group that names `auth/oidc-clients/`, then get a
ticket without saving it:

```bash
TOKEN=$(warden login -path=oidc-clients -no-store)
```

Whoever holds this ticket can use it until it expires, so keep `session_ttl`
short on this mount, and grant only the roles the tool needs.

Turning `dpop_enabled` off on a mount that already grants one of the operator
roles above is refused with `409`, because nobody signing in there could use
the role any more. Add `"force": true` to do it anyway. Tickets already issued
stay bound to their keys.

## Require MFA

Your identity provider runs the second factor. Warden asks for it at sign-in,
and checks in the ID token that it happened. Map the claim that says how the
person signed in, then name the values you accept:

```bash
warden write auth/oidc/config '{
  "facts": {
    "groups": "idp_groups",
    "acr": "acr"
  },
  "mfa_options": {
    "require": {
      "acr": ["mfa"]
    },
    "reauthenticate_after": "1h"
  }
}'
```

A write of `facts` replaces the whole map, so name the facts your groups
already use too.

| Key | What it does |
|---|---|
| `require` | Facts every sign-in must have, written like a [group rule](/identity/groups/#rules-and-selectors) without `mount`: every fact must match, by any one of its values. A fact must be one the mount publishes. |
| `reauthenticate_after` | How long a sign-in counts, from `5m` to `8h`. Each login asks the person to sign in again at the identity provider, and the ticket ends at that time even when `session_ttl` is longer. It needs the `auth_time` claim in the ID token. |

Set one or both.

- **It is checked on every request**, not only at sign-in. Turning it on, or
  making it stricter, refuses the tickets already issued from their next
  request. `warden login` notices, and signs in again.
- **A write replaces the block whole.** Name both keys to keep both; Warden
  warns when a write drops one. `"mfa_options": {}` clears it.
- **Pattern values** such as `urn:example:*` are checked, but Warden can't ask
  the identity provider for them.
- **A fact read through a JSON Pointer**, such as `"/acr": "acr"` in `facts`,
  is checked but never asked for: the way to require a claim from an identity
  provider that refuses the request, such as
  [Cognito](/auth-methods/oidc/cognito/#require-mfa).
- **In the [`bootstrap` block](/configuration/bootstrap/)**, `mfa_options` goes
  in the `config` of the `auth` block:

  ```hcl
  auth "oidc" "operators" {
    config = {
      # … the settings above …
      facts = { groups = "idp_groups", acr = "acr" }
      mfa_options = {
        require              = { acr = ["mfa"] }
        reauthenticate_after = "1h"
      }
    }
  }
  ```

:::caution[Upgrade every node first]
A v0.22.0 node drops `mfa_options` when it writes the mount. Finish the upgrade
of the cluster before you set it.
:::

### What to ask your identity provider for

| Provider | Claim to map | What to know |
|---|---|---|
| **Amazon Cognito** | `/acr` | Levels from `urn:cognito:loa:1` to `urn:cognito:loa:4`, with managed login. Cognito refuses a sign-in that asks for a level, so map the claim through the JSON Pointer `/acr`. See [Require MFA](/auth-methods/oidc/cognito/#require-mfa) on the Cognito page. |
| **Keycloak** | `acr` | Levels from a step-up flow, named in the *ACR to LoA Mapping*, such as `mfa`. Keycloak signs the person in at the **lowest** level you list. See [Require MFA](/auth-methods/oidc/keycloak/#require-mfa) on the Keycloak page. |
| **Microsoft Entra ID** | `acrs` | An authentication context, such as `c1`, behind a Conditional Access policy that is **On**. List one context. See [Require MFA](/auth-methods/oidc/entra/#require-mfa) on the Entra page. |
| **Others** | `acr` or `amr` | Look in the provider's documentation for the claim and its values, then check that a sign-in without MFA is refused. |

Warden sends values for `acr` as `acr_values`, and the others in the `claims`
parameter. A provider may ignore both, so the answer is always checked. A
provider that refuses them takes the claim through a JSON Pointer instead.

### Ask more of some roles

To let people read with a plain sign-in and administer only with MFA, use two
mounts. Leave `mfa_options` out on `auth/oidc/`, enable a second mount with the
settings above, and grant the strong role through that one only:

```bash
warden identity group create platform-admins -json '{
  "type": "virtual",
  "description": "The platform team, signed in with MFA",
  "roles": ["warden-admin"],
  "rules": [
    {
      "mount": ["auth/oidc-admin/"],
      "kind": ["human"],
      "idp_groups": ["platform"],
      "acr": ["mfa"]
    }
  ]
}'
```

People then run `warden login -path=oidc-admin` before they administer
anything. The `acr` selector repeats the mount's requirement on purpose: the
group stays safe if someone relaxes the mount later.

## Configuration reference

| Key | Type | Default | Meaning |
|---|---|---|---|
| `oidc_discovery_url` | string | required | The issuer. Discovery reads `<url>/.well-known/openid-configuration`; the published issuer and every ID token's `iss` must equal it. |
| `oidc_discovery_ca_pem` | string | system roots | PEM CA certificate the identity provider's TLS chains to, when not a public one. |
| `client_id` | string | required | Warden's client ID at the identity provider. ID tokens must carry it as `aud`. |
| `client_auth` | string | `client_secret` | How Warden authenticates when it redeems the code: `client_secret` (HTTP Basic), `private_key_jwt` (an RS256 client assertion, audience the token endpoint), or `none` (a public client; PKCE only). |
| `client_secret` | string | none | Required with `client_secret`, refused otherwise. Never read back. |
| `private_key` | string | none | PEM RSA private key (PKCS#1 or PKCS#8) signing the assertion. Required with `private_key_jwt`, refused otherwise. Never read back. |
| `client_certificate` | string | none | Only with `private_key_jwt`, optional: the PEM certificate of `private_key`. Its SHA-256 thumbprint is sent as the assertion's `x5t#S256` header. It must certify the key. |
| `client_assertion_kid` | string | none | Key ID sent as the assertion's `kid`, for a provider that looks the key up by it. |
| `supported_algs` | list | `RS256` | ID token signing algorithms accepted: `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, `PS256`, `PS384`, `PS512`, `EdDSA`. |
| `allowed_redirect_uris` | list | required | Redirect URIs a sign-in may use, matched exactly. A loopback entry (`localhost`, `127.0.0.1`, `::1`) matches on any port, so `http://localhost/oidc/callback` allows every `-callback-port`. The CLI always sends host `localhost`. |
| `scopes` | list | `openid`, `profile` | Scopes requested. `openid` is required. |
| `session_ttl` | duration | `1h` | How long a ticket lasts, at most `8h`. `0` restores the default. A ticket cannot be revoked before. |
| `facts` | map | empty | ID token claim (or a JSON Pointer with a leading `/` into a nested claim) to the fact name it is published as. At most 32 entries; names use `a-z`, `0-9`, `_ . : / -`, at most 64 bytes, never `mount` or `kind`. A write replaces the whole map. |
| `alias_name_source` | string | `sub` | The fact whose first value is the person's native identity: a built-in (`sub`, `iss`, `aud`) or a mapped fact. An empty value restores the default. |
| `entity_kind` | string | `human` | Fixed: any other value is refused. |
| `dpop_enabled` | bool | `true` | Bind each ticket to a key the client holds, and refuse a sign-in that offers none. See [Tickets bound to a key](#tickets-bound-to-a-key). |
| `mfa_options` | object | none | What every sign-in must meet: `require`, `reauthenticate_after`, or both. `{}` clears it. See [Require MFA](#require-mfa). |

A write also takes `force` (`true`), which is not stored. It lets through the
two changes refused with `409`: turning `dpop_enabled` off while a group grants
an operator role through the mount, and changing how native identities are
derived while entities claim some.

Lists take a JSON array or a comma-separated string. A stored configuration
that no longer validates stays readable but refuses every sign-in until it is
written again.

## Limits and refusals

- **Distributed claims.** When the ID token lists a mapped claim in
  `_claim_names` instead of carrying it (OpenID Connect distributed claims,
  how [Entra](/auth-methods/oidc/entra/#quirks) signals a groups overage), the
  sign-in is refused: matching it would see no values, and the person would
  silently lose every group it grants. Map a claim with fewer values, such as
  app roles, or only the groups assigned to the application.
- **Ticket size.** A ticket travels in one header, bounded at 8000 bytes,
  prefix included. Only mapped claims count, but a mapped list of group
  object IDs (36 characters each) fills it at roughly 140 entries, fewer with
  other mapped claims. A sign-in whose ticket would exceed the bound is
  refused with its size; map fewer claims, or claims with fewer values.
- **Native identity.** A sign-in whose `alias_name_source` yields no value is
  refused.
- **Claims are fixed at sign-in.** A change at the identity provider reaches
  Warden at the next sign-in (`warden login -force`). The identity provider's
  access and refresh tokens are discarded, so nothing renews a ticket.
- **Expiry.** An expired ticket is refused on every request. The CLI stops
  sending it, warns `session expired; run warden login`, and runs the command
  without a credential.
- **Disabling the mount** (`warden auth disable oidc/`) ends every ticket it
  issued from the next request on. Enabling it again at the same path does
  not bring them back.
- **Sign-in window.** A sign-in must finish within 10 minutes of starting.
  The pending login is sealed into the OAuth `state`, so the mount stores
  nothing and a sign-in survives a failover.

## Troubleshooting

**The configuration write fails with `discovery at <url>: …`.** Warden could
not reach the identity provider (502), or the document's issuer differs from
`oidc_discovery_url` (400). Match the published issuer character for
character, and set `oidc_discovery_ca_pem` for a private CA. Each page under
[Identity providers](#identity-providers) gives the exact URL.

**`warden login` fails with `no oidc auth mount at auth/oidc/ in this
namespace; name it with -path`.** The mount lives elsewhere, or in another
namespace: pass `-path` or `-namespace`.

**`the oidc auth method is not configured`** (400) or **`the oidc auth
method's configuration is invalid; rewrite it`** (503). Write the
configuration. **`the identity provider cannot be reached`** (503): the
discovery document could not be fetched at sign-in; the server log has the
reason.

**`redirect_uri is not one of the mount's allowed_redirect_uris`.** Add
`http://localhost/oidc/callback`. An entry with host `127.0.0.1` does not
match the CLI's `localhost`.

**`port 8251 is in use: choose another with -callback-port …`.** Another
process holds the port. Pick another and register that redirect URI at the
identity provider.

**`the identity provider refused the login: <error>: <description>`.** The
provider's own error, relayed. Each page under
[Identity providers](#identity-providers) explains the common ones.

**`the identity provider did not complete the login, or its ID token did not
verify`** (401). The code exchange or the ID token check failed: a wrong
client secret or certificate, a public client sending a secret, an
`aud` or `iss` mismatch, or an algorithm outside `supported_algs`. The server
log names the cause (`oidc login refused`).

**`the login state is invalid or has expired; start the login again`.** The
sign-in took more than 10 minutes, or the state was altered. Run
`warden login` again.

**`timed out waiting for the sign-in to finish in the browser`.** Finish
sooner, or raise `-timeout` (default `5m`).

**`the ID token delivers claim "groups" elsewhere (distributed claims) …`.**
See [Limits](#limits-and-refusals).

**`the session would be <n> bytes (limit 8000) …`.** Map fewer claims, or
emit only the groups assigned to the application.

**`warning: no group grants you a role in this namespace`.** The sign-in
worked but no virtual group matched. Check the rule's `mount` (the path in
the mount's namespace, e.g. `auth/oidc/`), that the claim is mapped in
`facts`, and that the value matches what the ID token carries.

**Requests fail with `the presented ticket is not valid here`.** The ticket
expired, its mount was disabled or now requires more in `mfa_options`, or the
request went to a namespace outside the ticket's own. Run `warden login`. The
server's log says which check failed, in a line with `ticket refused`.

**`this mount binds sessions to a key the client holds (dpop_enabled), and the
login offered none`.** The CLI is older than v0.23.0, or `-no-store` was used.
Update the CLI. For a tool that needs `-no-store`, see
[A mount for tools that can't sign](#a-mount-for-tools-that-cant-sign).

**`this ticket is bound to a key: present it on X-Warden-Token with a DPoP
proof`** (401). A tool sent the output of `warden print token`. It needs a
mount with `dpop_enabled` off.

**`the request's DPoP proof is not valid`** (401). Usually this machine's clock
is off: a signature counts for 30 seconds. The CLI says by how much. A proxy
that changes the request's path breaks the signature too.

**`the sign-in does not meet mfa_options.require: fact "acr" (claim "acr")
holds none of: …`** (403). The person didn't use a second factor, or the
provider doesn't offer the level. Check the claim's values with your provider.

**`the ID token carries no auth_time, which mfa_options.reauthenticate_after
needs`.** Have the provider put `auth_time` in the ID token.

**`… it kept an earlier sign-in rather than asking for a new one`.** The
provider ignored the request to sign in again. Sign out there first, or set a
sign-in frequency at the provider.

## See Also

- [Human operators](/identity/human-operators/) — sign-in, sessions and role choice for people.
- [Groups](/identity/groups/) — virtual group rules and selectors.
- [Built-in roles](/identity/built-in-roles/) — the operator roles to grant people.
- [Tokens](/identity/tokens/) — tickets beside the other token kinds.
- [Auth Methods](/auth-methods/) — the auth methods for agents and workloads.
