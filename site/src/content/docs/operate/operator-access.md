---
title: "Operator access"
description: "Keep a way into Warden: leave the root token behind, get back in when nobody can sign in, and end the emergency access afterwards."
sidebar:
  label: Operator access
  order: 1
added: v0.23
---

Operators sign in through the identity provider, and the
[`bootstrap` block](/configuration/bootstrap/) of the server's configuration says who they
are. This page is about the days when that isn't enough: a cluster that still has a root
token, and a cluster that nobody can get into.

- [Who can get in](#who-can-get-in)
- [Leave the root token behind](#leave-the-root-token-behind)
- [Get back in](#get-back-in)
- [Get back in without an identity provider](#get-back-in-without-an-identity-provider)
- [End the emergency access](#end-the-emergency-access)

## Who can get in

| | `warden-admin` | `warden-root` | The root token |
|---|---|---|---|
| For | every day | emergencies | nothing any more |
| What it is | a role, granted to a signed-in person or a registered pipeline | a role, granted to a signed-in person or a client certificate | a secret that works for whoever holds it |
| How long | while a group grants it | 7 days at most, then it ends by itself | for ever, until it is revoked |
| What can refuse it | a policy that denies | no policy | no policy |
| In the audit log | the person | the person | `root`, with no name |
| Granted by | any group | a group of the `bootstrap` block only | `warden operator init` |

:::caution[Whoever changes the configuration is an administrator]
Someone who can edit the server's configuration and restart it can grant themselves any
role. Protect that file, and the pipeline that deploys it, as you protect Warden itself. The
audit log records each change the block makes.
:::

## Leave the root token behind

A cluster that was started with `warden operator init` has a root token that never expires.
Once operators can sign in another way, revoke it.

**1. Add a `bootstrap` block** to the configuration of every node. Use a mount name that
isn't taken, because the block never takes over a mount that was made through the API. If
your operators sign in through `auth/oidc/` today, declare `operators` beside it:

```hcl
bootstrap {
  auth "oidc" "operators" {
    config = {
      oidc_discovery_url    = "https://login.example.com"
      client_id             = "warden"
      client_auth           = "none"
      allowed_redirect_uris = ["http://localhost/oidc/callback"]
      facts                 = { groups = "idp_groups" }
    }
  }

  group "warden-operators" {
    roles = ["warden-admin"]
    rules = [{ mount = ["auth/operators/"], idp_groups = ["platform"] }]
  }
}
```

**2. Check the file, then restart the nodes** one at a time, the active one last:

```bash
warden server --config=warden.hcl -validate-config
```

**3. Sign in through the new mount**, and check that every object is `applied`:

```bash
unset WARDEN_TOKEN
warden login -path=operators -role=warden-admin
warden read sys/bootstrap -o json
```

`unset WARDEN_TOKEN` matters: while it is set, the CLI sends that token instead of your
sign-in.

**4. Revoke the root token:**

```bash
warden operator root-token revoke
warden operator root-token status
```

```
Success! Revoked 1 root token(s).
| KEY    | VALUE |
 -------- -------
| exists | false |
```

The root token can't revoke itself. Only someone granted `warden-admin` or `warden-root`
can, so nobody drops it before another way in works. In a script, add `-force`.

**5. Tidy up.** Disable the old sign-in mount and delete its groups, if nobody uses them.

## Get back in

Use this when nobody can administer Warden any more: the identity provider's application was
deleted, the group that held `warden-admin` is empty, or a policy denies everyone.

| What happened | What to do |
|---|---|
| The identity provider is down | Wait. Agents that don't depend on it keep working, and so do the people already signed in. |
| Someone changed the groups at the identity provider | Fix them there, or change the group in the `bootstrap` block and restart. |
| A `deny` in a policy refuses `warden-admin` too | Grant `warden-root` for a day, as below. No policy applies to it. |
| The sign-in mount is gone, or trusts the wrong provider | Declare a new mount in the block, as below. |

**1. Add a group that grants `warden-root`**, and that ends by itself:

```hcl
bootstrap {
  # … what the block already holds …

  group "break-glass" {
    roles       = ["warden-root"]
    rules       = [{ mount = ["auth/operators/"], idp_groups = ["platform"] }]
    valid_until = "2026-12-18T18:00:00Z"
  }
}
```

`valid_until` is required, at most 7 days ahead. Name as few people as you can: a rule can
hold a single person's `sub` instead of a group.

If the sign-in mount itself is the problem, declare another one beside it, with a name of its
own, and name it in the rule.

**2. Restart the nodes**, so that the active one reads the new file.

**3. Sign in with the role's name:**

```bash
warden login -path=operators -role=warden-root
```

If a policy denies too much, Warden can't list your roles, and the CLI warns and goes on:

```
warning: could not check role "warden-root": listing the roles you can assume was refused (403); the role is kept, and each request under it is checked when it is sent
```

**4. Repair what is broken.** For a `deny` in the default policy:

```bash
warden policy read default-cbp
warden policy write default-cbp default-cbp.hcl
```

`warden-root` works in the root namespace, on Warden's own API. It never reaches a provider.

## Get back in without an identity provider

A client certificate can hold `warden-root` too. Make one for the emergency, from a CA made
for it, and throw both away afterwards:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -pkeyopt ec_param_enc:named_curve -nodes -sha256 -days 2 \
  -subj "/CN=break-glass-ca" -keyout ca.key -out break-glass-ca.pem

openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -pkeyopt ec_param_enc:named_curve -nodes -sha256 \
  -subj "/CN=break-glass" -keyout break-glass.key -out break-glass.csr

openssl x509 -req -sha256 -days 2 -in break-glass.csr \
  -CA break-glass-ca.pem -CAkey ca.key -CAcreateserial -out break-glass.pem
```

Have the listener accept it, and the block trust it:

```hcl
listener "tcp" {
  address                 = "0.0.0.0:8400"
  tls_cert_file           = "/certs/warden.pem"
  tls_key_file            = "/certs/warden-key.pem"
  tls_client_ca_file      = "/certs/break-glass-ca.pem"
  tls_require_client_cert = false
}

bootstrap {
  # … what the block already holds …

  auto_auth_path = "auth/break-glass/"

  auth "cert" "break-glass" {
    config = { trusted_ca_pem = "file:///certs/break-glass-ca.pem" }
  }

  group "break-glass" {
    roles       = ["warden-root"]
    rules       = [{ mount = ["auth/break-glass/"], cn = ["break-glass"] }]
    valid_until = "2026-12-18T18:00:00Z"
  }
}
```

Restart the nodes, then present the certificate on each command. There is no sign-in:

```bash
unset WARDEN_TOKEN
export WARDEN_CLIENT_CERT=break-glass.pem WARDEN_CLIENT_KEY=break-glass.key
export WARDEN_ROLE=warden-root
warden read sys/bootstrap
```

- **If `tls_client_ca_file` is already set**, add the new CA to that file instead of
  replacing it, or the clients that use it are refused.
- **If `auto_auth_path` names your pipelines' mount**, they are cut off until you put it back.
- **Connect to Warden directly**, not through a proxy that ends TLS. Warden has to see the
  certificate itself.
- **If the root namespace refuses unknown identities** (`unknown_aliases` is `deny`), this
  certificate is refused too. A cluster with no identity provider has to list this mount in
  `exempt_mounts` before it needs it.

## End the emergency access

Remove the group from the block, and the mount if you added one, then restart every node.
The role is gone at the next request, also for people still signed in:

```
* role "warden-root" is not assumable through auth/operators/: no group grants it to this caller
```

Restart all of them: a node that still has the old file would grant the role again if it
became active. `valid_until` ends it whatever happens.

A mount you remove from the block stays, with nobody trusting it. Delete it when you no
longer need it:

```bash
warden auth disable break-glass
```

Then read the [audit log](/concepts/audit/) for what was done under `warden-root`.

## See Also

- [Bootstrap](/configuration/bootstrap/) — every setting and rule of the block.
- [Built-in roles](/identity/built-in-roles/) — what each role can do.
- [`warden operator`](/cli/operator/) — the root token's commands.
