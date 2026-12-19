---
title: "Amazon Cognito"
description: "Sign people in to Warden through an Amazon Cognito user pool: the app client, managed login, the oidc mount and groups."
sidebar:
  label: Cognito
added: v0.24
---

People sign in to Warden with their account in an Amazon Cognito user pool,
and get their roles from the pool's groups. This page takes Cognito through
the [OIDC auth method](/auth-methods/oidc/), which has every setting.

Tested with Amazon Cognito in December 2026, on the Essentials plan with
managed login: a public client, a client secret, groups, and MFA with an
authenticator app.

## At a glance

| | |
|---|---|
| Issuer | `https://cognito-idp.<region>.amazonaws.com/<user-pool-id>` |
| Client | A public client, or one with a secret |
| Roles | Groups in the `cognito:groups` claim |
| Native identity | `sub` |
| `auth_time` | In the ID token |
| Sign-in pages | Managed login, on the Essentials or Plus plan |
| Redirect URI | One entry covers every port |

## Step 1: Register Warden in Cognito

In the Amazon Cognito console, in your user pool:

1. **Use managed login.** The pool needs a domain, a Cognito prefix or your
   own, before it serves any sign-in page. Choose *managed login* rather than
   the classic hosted UI, which the Lite plan is limited to: the classic
   hosted UI reports every sign-in as a password, even after MFA, and
   ignores what Warden asks for when it [requires MFA](#require-mfa).
2. **Create an app client** of type *Single-page application*: a public
   client, with no secret to keep. Set its return URL to
   `http://localhost:8251/oidc/callback`. Cognito accepts any port on a
   `localhost` return URL, so this one entry covers every `-callback-port`.
3. **Set its sign-in options:** the *Authorization code grant*, the scopes
   `openid` and `profile`, and the *Cognito user pool* as identity provider.
4. **Create the groups.** Under *Groups*, create one per level of access,
   such as `platform` and `warden-viewers`, and add people to them.

The same with the AWS CLI, for a pool on the Essentials plan:

```bash
aws cognito-idp create-user-pool-domain --user-pool-id <user-pool-id> \
  --domain <prefix> --managed-login-version 2

aws cognito-idp create-user-pool-client --user-pool-id <user-pool-id> \
  --client-name warden --no-generate-secret \
  --allowed-o-auth-flows-user-pool-client --allowed-o-auth-flows code \
  --allowed-o-auth-scopes openid profile \
  --callback-urls http://localhost:8251/oidc/callback \
  --supported-identity-providers COGNITO

aws cognito-idp create-managed-login-branding --user-pool-id <user-pool-id> \
  --client-id <app-client-id> --use-cognito-provided-values

aws cognito-idp create-group --user-pool-id <user-pool-id> --group-name warden-viewers
```

The last-but-one command gives the client the default look of managed login.

### A client with a secret

Create the app client as a *Traditional web application* instead
(`--generate-secret`), and set `client_auth` to `client_secret` with its
secret. Cognito decides whether a client has a secret when the client is
created: to change it later, create another client.

## Step 2: Configure the mount

```bash
warden auth enable oidc

warden write auth/oidc/config '{
  "oidc_discovery_url": "https://cognito-idp.<region>.amazonaws.com/<user-pool-id>",
  "client_id": "<app-client-id>",
  "client_auth": "none",
  "allowed_redirect_uris": ["http://localhost/oidc/callback"],
  "facts": {
    "cognito:groups": "idp_groups"
  },
  "session_ttl": "4h"
}'
```

- **The issuer** is the user pool's address at `cognito-idp`, not the domain
  of its sign-in pages.
- **`facts`** publishes the `cognito:groups` claim as the fact `idp_groups`,
  for group rules to match.
- **`sub`** names the person: it is the default `alias_name_source`, and
  Cognito calls it the best way to identify a user.

## Step 3: Grant a role

Grant `warden-viewer` to the members of the `warden-viewers` group:

```bash
warden identity group create cognito-viewers -json '{
  "type": "virtual",
  "description": "People in the warden-viewers group of the Cognito user pool",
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

## Step 4: Sign in

```bash
warden login
```

```text
Opening the browser to sign in through auth/oidc/…
Signed in to namespace root; session valid until 18:30 (4h0m0s).
Using role "warden-viewer" for warden commands. Switch with: warden role use
```

[`warden whoami`](/cli/whoami/) shows the person's `sub` as the principal.

## In the server file

On a new server, the [`bootstrap` block](/configuration/bootstrap/) declares the
same mount, and who administers Warden:

```hcl
bootstrap {
  auth "oidc" "operators" {
    config = {
      oidc_discovery_url    = "https://cognito-idp.<region>.amazonaws.com/<user-pool-id>"
      client_id             = "<app-client-id>"
      client_auth           = "none"
      allowed_redirect_uris = ["http://localhost/oidc/callback"]
      facts                 = { "cognito:groups" = "idp_groups" }
    }
  }

  group "platform-admins" {
    description = "The platform group of the Cognito user pool administers Warden"
    roles       = ["warden-admin"]
    rules       = [{ mount = ["auth/operators/"], idp_groups = ["platform"] }]
  }
}
```

The quotes around `"cognito:groups"` are needed: without them, the server
refuses the file with `Missing attribute separator`. People then sign in with
`warden login -path=operators`.

## Require MFA

With managed login, Cognito names how a person signed in, as a level, in the
ID token's `acr` claim:

| `acr` | The person signed in with |
|---|---|
| `urn:cognito:loa:1` | A password |
| `urn:cognito:loa:2` | A one-time code by SMS or email, alone |
| `urn:cognito:loa:3` | A passkey, or a password and a code by SMS or email |
| `urn:cognito:loa:4` | A password and a code from an authenticator app |

Let people add a second factor in the pool's MFA settings, then map the claim
and require the levels:

```bash
warden write auth/oidc/config '{
  "facts": {
    "cognito:groups": "idp_groups",
    "/acr": "acr"
  },
  "mfa_options": {
    "require": {
      "acr": ["urn:cognito:loa:4", "urn:cognito:loa:3"]
    },
    "reauthenticate_after": "1h"
  }
}'
```

Warden checks that `acr` names one of these levels, and refuses the sign-in
otherwise.

- **Map `/acr`, not `acr`.** Mapped by its name, the claim makes Warden ask
  Cognito for the levels, as `acr_values`, and Cognito refuses the sign-in
  with *Invalid input: Invalid parameter in request*, though AWS documents the
  parameter. Read through the JSON Pointer `/acr`, the same claim is checked
  without being asked for.
- **Cognito asks for a second factor as the pool's MFA settings say.** A
  person with an authenticator app is asked for its code. A person with no
  second factor signs in with the password alone, and Warden refuses them.
- **Level 3 accepts a passkey alone.** Cognito ranks it with a password and a
  code.
- **`reauthenticate_after`** makes Cognito ask for the password and the code
  at every `warden login`, even within the hour its session lasts.

## Quirks

- **No `private_key_jwt`.** Cognito's token endpoint takes a client secret or
  nothing, so `client_auth` is `none` or `client_secret`.
- **No group, no claim.** For a person in no group, Cognito leaves
  `cognito:groups` out of the ID token. They sign in, and no rule matches.
- **At most 100 groups a person**, which stays far below the ticket's size
  limit.
- **Changes wait for the next sign-in.** A new group membership reaches Warden
  at `warden login -force`.
- **The browser stays signed in for an hour.** Within an hour of signing in,
  `warden login` in the same browser doesn't ask for the password again,
  unless the mount sets `reauthenticate_after`. To sign in as someone else,
  use a private window.

## Troubleshooting

**`warning: no group grants you a role in this namespace`.** The person is in
no group of the pool, or in none that a rule names. Cognito leaves
`cognito:groups` out of the ID token of a person in no group.

**`discovery at https://<prefix>.auth.<region>.amazoncognito.com: …
answered 404`.** The discovery URL is the domain of the sign-in pages. Use the
issuer, `https://cognito-idp.<region>.amazonaws.com/<user-pool-id>`.

**Cognito's sign-in page shows *Invalid input: Invalid parameter in request*
after the password.** The mount maps the `acr` claim by its name, so Warden
asks Cognito for the levels. Map it as `/acr` ([Require MFA](#require-mfa)).

**`the sign-in does not meet mfa_options.require: fact "acr" (claim "/acr")
holds none of: urn:cognito:loa:4, urn:cognito:loa:3`** (403). The person has
no second factor, or the pool's domain uses the classic hosted UI, which
reports level 1 even after MFA.

## See also

- [OIDC auth method](/auth-methods/oidc/) — every setting, and the limits and refusals.
- [Human operators](/identity/human-operators/) — sign-in, sessions and role choice for people.
- [Groups](/identity/groups/) — virtual group rules and selectors.
