---
title: "whoami"
description: "Show who Warden says you are: your credential, its namespace, the entity that claims it, and whether you hold a role."
added: v0.23
---

Show who the CLI's credential is, as Warden sees it. Run it before you change
anything, to check that you act as the right person, in the right place and
under the right role.

It answers for a [`warden login`](/cli/login/) session, a JWT in `WARDEN_TOKEN`
and a client certificate. It doesn't answer for a service token, such as the
root token.

## Usage

```text
warden whoami [options]
```

There are no flags of its own. Global flags apply: `-role` asks about a role, and
`-o json` is for scripts. See the [CLI overview](/cli/#global-flags).

## Examples

A person, signed in:

```bash
warden whoami
```

```text
| KEY        | VALUE                                             |
 ------------ ---------------------------------------------------
| Credential | ticket (bound to a key), expires 2026-12-17 16:38 |
| Namespace  | root                                              |
| Principal  | alice                                             |
| Kind       | human                                             |
| Role       | warden-admin (granted)                            |
```

A pipeline, with a client certificate:

```bash
export WARDEN_CLIENT_CERT=pipeline.pem WARDEN_CLIENT_KEY=pipeline-key.pem
warden whoami -role=warden-admin
```

```text
| KEY        | VALUE                       |
 ------------ -----------------------------
| Credential | certificate                 |
| Namespace  | root                        |
| Principal  | pipeline                    |
| Kind       | agent                       |
| Entity     | (none claims this identity) |
| Role       | warden-admin (not granted)  |
```

In a script, stop unless the role is granted:

```bash
warden whoami -role=warden-admin -o json | jq -e '.role.granted'
```

## Output

| Table | JSON | Meaning |
|---|---|---|
| Credential | `credential`, `key_bound`, `expires_at` | `ticket`, `jwt` or `certificate`. For a ticket, whether it is [bound to a key](/auth-methods/oidc/#tickets-bound-to-a-key), and when it expires. |
| Namespace | `namespace` | The namespace that admitted the credential and grants its roles. In JSON, root is an empty string. |
| Principal | `principal` | The name the auth mount gives the caller. |
| Native Identity | `native_identity` | The value an [entity](/identity/entities/) can claim. The table shows it when it isn't the principal. |
| Kind | `kind` | `human` or `agent`. |
| Entity | `entity` | The entity that claims an agent, with its state and whether it is governed. |
| Role | `role` | The role you asked about, from `-role`, `WARDEN_ROLE` or the session, and whether it is granted. |

The role reads *undecided* when an auth mount could not answer, so that a
failure never looks like a refusal. The command names no group, fact or mount.

## When it is refused

- **`introspection requires a JWT bearer token or TLS client certificate`.** There
  is no credential. Run `warden login`, or set one.
- **`the presented credential is not admitted in this namespace`.** The namespace
  has no [`auto_auth_path`](/identity/authentication/#implicit-authentication),
  or its mount refuses the credential. If a namespace above admits it, set
  [`WARDEN_AUTH_NAMESPACE`](/identity/authentication/#a-credential-from-a-namespace-above).
- **`permission denied`.** The namespace is older than v0.23.0, and its default
  policy doesn't allow the command yet. Add this to it:

  ```hcl
  path "sys/introspect/self" {
    capabilities = ["read"]
  }
  ```

  ```bash
  warden policy read default-cbp
  warden policy write default-cbp default-cbp.hcl
  ```

  A write replaces the whole policy, so keep what it already holds. A service
  token gets the same answer everywhere.

## See Also

- [`login`](/cli/login/) — sign in as a person.
- [`role list`](/cli/role/#role-list) — every role you are granted.
- [Authentication](/identity/authentication/) — how Warden admits a credential.
