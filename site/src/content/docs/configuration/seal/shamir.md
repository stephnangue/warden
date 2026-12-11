---
title: "Shamir Seal"
deprecated: v0.23
---

> `seal "shamir"`

:::caution[Deprecated, removed in v0.24.0]
Don't start a new server on this seal. Declare a [seal that unseals by
itself](/configuration/seal/) instead.
:::

`shamir` is what a server uses when its configuration has no `seal` stanza. It splits the
root key into shares at `warden operator init`, and a threshold of them would be needed to
unseal.

**Warden has no unseal call**, so nothing takes these shares. A server on this seal works
until its first restart, and then stays sealed, with data that can't be read. At the start,
and under `-validate-config`, the server warns:

```
no seal block: the server uses the Shamir seal, which is deprecated
```

## Leave it

The seal of a running cluster can't be changed. Set up a new cluster, with a
[seal](/configuration/seal/) and a [`bootstrap` block](/configuration/bootstrap/), then create
your mounts, policies, roles and groups there, before this one restarts.
[Set up your first server](/deploy/) has complete configurations.

## See Also

- [Seal configuration](/configuration/seal/) — the seals to choose from.
- [Seal and Unseal](/concepts/seal-unseal/) — the barrier model and initialization.
