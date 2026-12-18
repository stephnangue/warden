---
title: "Microsoft Entra ID"
description: "Sign people in to Warden through Microsoft Entra ID: the app registration, the oidc mount, app roles or groups, and MFA through authentication contexts."
sidebar:
  label: Entra ID
added: v0.24
---

People sign in to Warden with their Microsoft Entra ID account, and get their
roles from the app roles or groups Entra assigns them. This page takes Entra
through the [OIDC auth method](/auth-methods/oidc/), which has every setting.

Tested with Entra ID in November 2026: a client secret, app roles, and MFA
through authentication contexts.

## At a glance

| | |
|---|---|
| Issuer | `https://login.microsoftonline.com/<tenant-id>/v2.0` |
| Client | The *Web* platform, with a client secret |
| Roles | App roles in the `roles` claim, or group object IDs in the `groups` claim |
| Native identity | `oid` |
| `auth_time` | An optional claim: add it |
| MFA | `acrs`, from an authentication context |
| Redirect URI | One entry covers every port |

## Step 1: Register Warden in Entra ID

In the [Microsoft Entra admin center](https://entra.microsoft.com):

1. **Create the app registration.** Under *App registrations*, create an
   application for your tenant. Note the *Application (client) ID* and the
   *Directory (tenant) ID*.
2. **Add the redirect URI.** Under *Authentication*, add the *Web* platform
   with the redirect URI `http://localhost:8251/oidc/callback`. Entra ignores
   the port when it matches a `localhost` redirect URI, so this one entry
   covers every `-callback-port`. Don't add entries that differ only in the
   port.
3. **Leave implicit grant off.** Warden redeems the code at the token endpoint
   and takes the ID token from that response. The *ID tokens (used for
   implicit and hybrid flows)* checkbox is not needed.
4. **Create a client secret.** Under *Certificates & secrets*, add a client
   secret and copy its value.
5. **Define app roles.** Under *App roles*, create one per level of access,
   such as `Warden.Viewer` and `Warden.Admin`, allowed for users and groups.
   Assign people or groups to them in the matching *Enterprise application*,
   under *Users and groups*. An assigned app role reaches the ID token in the
   `roles` claim, by its *Value*.
6. **Require assignment.** In the enterprise application's *Properties*, turn
   on *Assignment required*, so that nobody else can sign in at all.
7. **Add `auth_time`.** Under *Token configuration*, add the optional claim
   `auth_time` to the ID token. Entra leaves it out by default. Warden records
   it in the audit log as the time the person authenticated, and
   [`reauthenticate_after`](/auth-methods/oidc/#require-mfa) needs it.

### Other client types

Neither is tested with Entra yet.

- **A public client** (`client_auth` `none`): add the *Mobile and desktop
  applications* platform instead of *Web*, and create no secret. Entra
  refuses a secret or an assertion from a public client.
- **A certificate** (`client_auth` `private_key_jwt`): upload the certificate
  of an RSA key under *Certificates & secrets*, and send the key and the
  certificate as `private_key` and `client_certificate`. Warden sends the
  certificate's SHA-256 thumbprint in the assertion's `x5t#S256` header.

## Step 2: Configure the mount

```bash
warden auth enable oidc

warden write auth/oidc/config '{
  "oidc_discovery_url": "https://login.microsoftonline.com/<tenant-id>/v2.0",
  "client_id": "<application-id>",
  "client_auth": "client_secret",
  "client_secret": "<client-secret>",
  "allowed_redirect_uris": ["http://localhost/oidc/callback"],
  "scopes": ["openid", "profile"],
  "facts": {
    "oid": "oid",
    "roles": "app_roles"
  },
  "alias_name_source": "oid",
  "session_ttl": "4h"
}'
```

- **Use the tenant's issuer.** The multi-tenant `common` and `organizations`
  endpoints publish a templated issuer, which never equals the URL, so the
  write fails.
- **Keep `profile` in the scopes.** Entra puts `oid`, the person's object ID,
  in the ID token only with it.
- **`oid` names the person.** It is the same across the tenant's applications,
  while `sub` differs for each application.
- **`facts`** publishes the `roles` claim as the fact `app_roles`, for group
  rules to match.

## Step 3: Grant a role

Grant `warden-viewer` to everyone holding the `Warden.Viewer` app role:

```bash
warden identity group create entra-viewers -json '{
  "type": "virtual",
  "description": "People holding the Warden.Viewer app role in Entra",
  "roles": ["warden-viewer"],
  "rules": [
    {
      "mount": ["auth/oidc/"],
      "kind": ["human"],
      "app_roles": ["Warden.Viewer"]
    }
  ]
}'
```

### With groups instead of app roles

Under *Token configuration*, *Add groups claim* puts group object IDs in the
`groups` claim. Choose *Groups assigned to the application*: see
[Quirks](#quirks) for why. Map the claim:

```bash
warden write auth/oidc/config '{
  "facts": {
    "oid": "oid",
    "groups": "idp_groups"
  }
}'
```

A write of `facts` replaces the whole map, so name `oid` again. Rules then
match `idp_groups` against the groups' object IDs, such as
`"idp_groups": ["<group-object-id>"]`.

## Step 4: Sign in

```bash
warden login
```

```text
Opening the browser to sign in through auth/oidc/…
Signed in to namespace root; session valid until 18:30 (4h0m0s).
Using role "warden-viewer" for warden commands. Switch with: warden role use
```

[`warden whoami`](/cli/whoami/) shows the person's `oid` as the principal.

## In the server file

On a new server, the [`bootstrap` block](/configuration/bootstrap/) declares the
same mount, and who administers Warden:

```hcl
bootstrap {
  auth "oidc" "operators" {
    config = {
      oidc_discovery_url    = "https://login.microsoftonline.com/<tenant-id>/v2.0"
      client_id             = "<application-id>"
      client_auth           = "client_secret"
      client_secret         = "env://WARDEN_OIDC_CLIENT_SECRET"
      allowed_redirect_uris = ["http://localhost/oidc/callback"]
      scopes                = ["openid", "profile"]
      facts                 = { oid = "oid", roles = "app_roles" }
      alias_name_source     = "oid"
    }
  }

  group "platform-admins" {
    description = "People holding the Warden.Admin app role administer Warden"
    roles       = ["warden-admin"]
    rules       = [{ mount = ["auth/operators/"], app_roles = ["Warden.Admin"] }]
  }
}
```

People then sign in with `warden login -path=operators`. The block refuses a
secret written in the file, so `client_secret` names an environment variable.
Before people administer Warden this way, [require MFA](#require-mfa) on the
mount.

## Require MFA

Entra runs MFA through Conditional Access. For Warden to check it too, put the
policy behind an **authentication context**: a label, such as `c1`, that Entra
adds to the ID token's `acrs` claim when the sign-in met the policy. It needs
Microsoft Entra ID P1.

1. **Create the context.** Under *Conditional Access*, *Authentication
   contexts*, create one, such as `c1`, and tick *Publish to apps*.
2. **Put a policy behind it.** Create a Conditional Access policy whose target
   is that authentication context, which grants access only with MFA or an
   authentication strength. Set it **On**.
3. **Add `acrs` to the ID token.** Under the app registration's *Token
   configuration*, add the optional claim `acrs` to the ID token.

Then map the claim and require the context:

```bash
warden write auth/oidc/config '{
  "facts": {
    "oid": "oid",
    "roles": "app_roles",
    "acrs": "acrs"
  },
  "mfa_options": {
    "require": {
      "acrs": ["c1"]
    }
  }
}'
```

Warden asks Entra for the context at each sign-in, in the `claims` parameter,
and checks that `acrs` holds it.

- **The policy must be On.** In report-only mode, Entra still issues the
  context to a sign-in with only a password. Warden can't see the policy's
  mode.
- **Name one context.** Entra requires every context it is asked for. For a
  stronger tier, such as `c2` for phishing-resistant MFA, enable a second
  mount whose floor is `c2`, and grant the strong roles through it only: see
  [Ask more of some roles](/auth-methods/oidc/#ask-more-of-some-roles).
- **To bound how long a sign-in counts**, add `reauthenticate_after`, as the
  [reference](/auth-methods/oidc/#require-mfa) shows. It needs `auth_time`
  (Step 1).

A Conditional Access policy that targets the application, rather than a
context, enforces MFA too, but Warden doesn't see it.

## Quirks

- **Groups overage.** A person in more groups than Entra puts in a token gets
  no `groups` claim, only a reference to fetch them. Warden refuses that
  sign-in rather than see no groups. Use app roles, or *Groups assigned to the
  application*.
- **Ticket size.** A ticket is bounded at 8000 bytes, which a list of group
  object IDs fills at roughly 140 groups. See
  [Limits](/auth-methods/oidc/#limits-and-refusals).
- **Changes wait for the next sign-in.** A new app role assignment reaches
  Warden at `warden login -force`.

## Troubleshooting

**`AADSTS50011`.** The redirect URI isn't registered. Add
`http://localhost:8251/oidc/callback` to the platform (Step 1).

**`AADSTS50105`.** *Assignment required* is on, and the person isn't assigned
to the application. Assign them, or a group they're in, an app role.

**`discovery at https://login.microsoftonline.com/common/v2.0: …`.** Use the
tenant ID in the URL.

**`the ID token delivers claim "groups" elsewhere (distributed claims) …`.**
The groups overage: see [Quirks](#quirks).

**`warning: no group grants you a role in this namespace`.** The person holds
no app role the rules name, or a rule names the role's display name. The
`roles` claim carries the app role's *Value*.

**`the sign-in does not meet mfa_options.require: fact "acrs" …`.** `acrs` is
not an optional claim of the ID token, the context isn't published to apps, or
no policy targets it.

## See also

- [OIDC auth method](/auth-methods/oidc/) — every setting, and the limits and refusals.
- [Human operators](/identity/human-operators/) — sign-in, sessions and role choice for people.
- [Groups](/identity/groups/) — virtual group rules and selectors.
