---
title: "Keycloak"
description: "Sign people in to Warden through Keycloak: the client, the group mapper, the oidc mount, and MFA through a step-up flow."
added: v0.24
---

People sign in to Warden with their Keycloak account, and get their roles from
their Keycloak groups or realm roles. This page takes Keycloak through the
[OIDC auth method](/auth-methods/oidc/), which has every setting.

Tested with Keycloak 26.8.3 in December 2026: a public client, a client secret,
a certificate, groups, realm roles, and MFA with a one-time code.

## At a glance

| | |
|---|---|
| Issuer | `https://<host>/realms/<realm>` |
| Client | A public client with PKCE, or a confidential one with a secret or a certificate |
| Roles | Groups in a `groups` claim, once you add a mapper; or realm roles |
| Native identity | `sub`, the user's ID |
| `auth_time` | In the ID token |
| MFA | `acr`, from the levels of a step-up flow |
| Redirect URI | One entry, without a port, covers every port |

## Step 1: Register Warden in Keycloak

In the Keycloak admin console, in your realm:

1. **Create the client.** Under *Clients*, create an *OpenID Connect* client
   with the client ID `warden`. Leave *Client authentication* off: Warden is a
   public client, with no secret to keep. Keep *Standard flow* only, and turn
   on *Require PKCE* with the method `S256`.
2. **Add the redirect URI.** Set *Valid redirect URIs* to
   `http://localhost/oidc/callback`, **without a port**. Keycloak tries a
   `localhost` redirect URI again without its port, so this one entry covers
   every `-callback-port`. Keycloak versions before 25.0.6 need
   `http://localhost:8251/oidc/callback`, and an entry for each other port.
3. **Put the groups in the ID token.** Keycloak sends no groups claim by
   default. In the client's *Client scopes* tab, open `warden-dedicated` and
   add a mapper *By configuration*: *Group Membership*, with the name and
   *Token Claim Name* `groups`. Keep *Full group path* and *Add to ID token*
   on.
4. **Create the groups.** Under *Groups*, create one per level of access,
   such as `platform` and `warden-viewers`, and add people to them.

### Other client types

- **A client secret** (`client_auth` `client_secret`): turn *Client
  authentication* on, and keep the *Client Authenticator* *Client ID and
  Secret*. Copy the secret from the *Credentials* tab. Warden sends it in the
  `Authorization: Basic` header: if you restrict *Allowed authentication
  method*, allow that one.
- **A certificate** (`client_auth` `private_key_jwt`): turn *Client
  authentication* on, and choose the *Client Authenticator* *Signed JWT*. In
  the *Keys* tab, turn *Use JWKS URL* off and import the certificate of an RSA
  key with *Import keys*. Send the key and the certificate as `private_key`
  and `client_certificate`, and leave `client_assertion_kid` unset: see
  [Troubleshooting](#troubleshooting).

## Step 2: Configure the mount

```bash
warden auth enable oidc

warden write auth/oidc/config '{
  "oidc_discovery_url": "https://keycloak.example.com/realms/<realm>",
  "client_id": "warden",
  "client_auth": "none",
  "allowed_redirect_uris": ["http://localhost/oidc/callback"],
  "facts": {
    "groups": "idp_groups"
  },
  "session_ttl": "4h"
}'
```

- **The issuer** is the realm's URL, with no trailing slash. Keycloak builds it
  from its hostname (`KC_HOSTNAME`), or from the address a request came to
  when none is set. Use the same address here and in the browser.
- **`facts`** publishes the `groups` claim as the fact `idp_groups`, for group
  rules to match.
- **`sub`**, the user's ID in Keycloak, names the person: it is the default
  `alias_name_source`.

## Step 3: Grant a role

Grant `warden-viewer` to the members of the `warden-viewers` group:

```bash
warden identity group create keycloak-viewers -json '{
  "type": "virtual",
  "description": "People in the /warden-viewers group of the Keycloak realm",
  "roles": ["warden-viewer"],
  "rules": [
    {
      "mount": ["auth/oidc/"],
      "kind": ["human"],
      "idp_groups": ["/warden-viewers"]
    }
  ]
}'
```

The values are full group paths, such as `/warden-viewers` or
`/team-a/admins`. Keep *Full group path* on: without it, `/team-a/admins` and
`/team-b/admins` both arrive as `admins`, and a rule written for one team
grants the other too.

### With realm roles instead of groups

Keycloak puts realm roles in the access token only. In *Client scopes*, open
`roles`, then its *realm roles* mapper, and turn on *Add to ID token*. The
roles arrive nested, in `realm_access.roles`, so map them with a JSON Pointer:

```bash
warden write auth/oidc/config '{
  "facts": {
    "/realm_access/roles": "realm_roles"
  }
}'
```

Rules then match `realm_roles`, such as `"realm_roles": ["warden-operator"]`.
A write of `facts` replaces the whole map: name `groups` again to keep both.

## Step 4: Sign in

```bash
warden login
```

```text
Opening the browser to sign in through auth/oidc/…
Signed in to namespace root; session valid until 18:30 (4h0m0s).
Using role "warden-viewer" for warden commands. Switch with: warden role use
```

```bash
warden whoami
```

```text
| KEY        | VALUE                                             |
 ------------ ---------------------------------------------------
| Credential | ticket (bound to a key), expires 2026-12-19 03:58 |
| Namespace  | root                                              |
| Principal  | b0e917cc-44f8-4b0d-be37-540ea07efbd4              |
| Kind       | human                                             |
| Role       | warden-viewer (granted)                           |
```

The principal is the person's user ID in Keycloak.

## In the server file

On a new server, the [`bootstrap` block](/configuration/bootstrap/) declares the
same mount, and who administers Warden:

```hcl
bootstrap {
  auth "oidc" "operators" {
    config = {
      oidc_discovery_url    = "https://keycloak.example.com/realms/<realm>"
      client_id             = "warden"
      client_auth           = "none"
      allowed_redirect_uris = ["http://localhost/oidc/callback"]
      facts                 = { groups = "idp_groups" }
    }
  }

  group "platform-admins" {
    description = "The /platform group of the Keycloak realm administers Warden"
    roles       = ["warden-admin"]
    rules       = [{ mount = ["auth/operators/"], idp_groups = ["/platform"] }]
  }
}
```

People then sign in with `warden login -path=operators`. Before they administer
Warden this way, [require MFA](#require-mfa) on the mount.

## Require MFA

Keycloak reports how a person signed in through **levels of authentication**,
named in the ID token's `acr` claim. The levels come from a step-up flow:

1. **Name the levels.** In *Realm settings*, set the *ACR to LoA Mapping* to
   `pwd` → `1` and `mfa` → `2`.
2. **Build a step-up flow.** Follow Keycloak's
   [browser login flow with step-up mechanism](https://www.keycloak.org/docs/latest/server_admin/#_step-up-flow):
   level 1 asks for the password, level 2 for a one-time code. Bind it as the
   realm's browser flow, or to the `warden` client only, in its *Advanced* tab
   under *Authentication flow overrides*.

Then map the claim and require the level:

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

Warden asks Keycloak for `mfa` at each sign-in, and checks that `acr` says so.

- **Only the flow's levels count.** Keycloak's default browser flow gives
  level 1, `pwd`, even when the person typed a one-time code through its
  built-in *Conditional OTP*. Warden refuses that sign-in.
- **A person with no one-time code** is asked to set one up at their first
  sign-in.
- **`reauthenticate_after`** works: Keycloak asks for the password and the
  code again when a sign-in is older.
- **Keycloak signs in at the lowest level you list.** To ask more of some
  roles, give the stronger level a mount of its own: see
  [Ask more of some roles](/auth-methods/oidc/#ask-more-of-some-roles).

## Quirks

- **Another `groups` claim.** Keycloak's optional `microprofile-jwt` client
  scope adds a `groups` claim that holds realm roles, not groups. Don't add
  that scope to Warden's client.
- **Changes wait for the next sign-in.** A new group membership reaches Warden
  at `warden login -force`.
- **`/auth` in the issuer.** When `http-relative-path` puts Keycloak under
  `/auth`, the issuer includes it: `https://<host>/auth/realms/<realm>`.

## Troubleshooting

**The browser shows *We are sorry… Invalid parameter: redirect_uri*, and
`warden login` ends with `timed out waiting for the sign-in to finish in the
browser`.** The client's *Valid redirect URIs* don't cover the port the CLI
used. Register `http://localhost/oidc/callback`, without a port (Step 1).

**`the identity provider did not complete the login, or its ID token did not
verify`, with `invalid_client "Unable to load public key"` in Warden's log.**
The certificate client sent a `kid` Keycloak doesn't know. Keycloak names an
imported certificate with a `kid` of its own, which its log shows under
*Available kids*. Unset `client_assertion_kid`.

**`warning: no group grants you a role in this namespace`.** The *Group
Membership* mapper is missing or not added to the ID token, or a rule names a
group without its path (`warden-viewers` rather than `/warden-viewers`). For
realm roles, check *Add to ID token* on the *realm roles* mapper.

**`the sign-in does not meet mfa_options.require: fact "acr" (claim "acr")
holds none of: mfa`** (403). The client doesn't use the step-up flow, or the
realm's *ACR to LoA Mapping* has no `mfa`.

## See also

- [OIDC auth method](/auth-methods/oidc/) — every setting, and the limits and refusals.
- [Human operators](/identity/human-operators/) — sign-in, sessions and role choice for people.
- [Groups](/identity/groups/) — virtual group rules and selectors.
