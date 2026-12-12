---
title: "Storage"
updated: v0.23
---

> Server config stanza: `storage "<type>"`

The `storage` stanza selects the durable backend where Warden persists its data.
Exactly one is declared, and it is **required** — a production server will not
start without one. Storage is fixed at startup; there is no runtime command to
change it, and nothing moves the data from one type to another. Everything written here is
already encrypted by the [barrier](/concepts/seal-unseal/), so the backend only ever holds
ciphertext — see [Storage](/concepts/storage/) for why it is treated as untrusted.

```hcl
storage "postgres" {
  connection_url = "env://WARDEN_POSTGRES_URL"
  ha_enabled     = "true"
}
```

## Supported backends

| `type` | Use | Persistent | HA |
|--------|-----|------------|----|
| [`postgres`](#postgresql) | Production, several nodes | yes | yes |
| [`pebbledb`](#pebbledb) | One node, with no database to run | yes | no |
| `inmem` | Dev / tests | **no** | no |
| `inmem_ha` | HA tests | no | yes |

Choose **PostgreSQL** for production: it is the only backend that keeps Warden up when a node
goes down. `pebbledb` keeps the data of a single node in a local directory.
`inmem` keeps everything in memory and loses it on exit — it is what the
[dev server](/concepts/dev-server/) uses. `inmem_ha` exists only to exercise the HA code
paths in tests.

## PostgreSQL

| Key | Default | Description |
|-----|---------|-------------|
| `connection_url` | *(required)* | The Postgres URL. It holds a password, so give a [reference](/configuration/#secrets): `env://WARDEN_POSTGRES_URL` or `file:///secrets/postgres-url`. The `WARDEN_PG_CONNECTION_URL` environment variable works too, in place of the key. |
| `table` | `warden_kv_store` | Table holding the encrypted key/value data. |
| `ha_table` | `warden_ha_locks` | Table holding the [HA](/concepts/high-availability/) lock. |
| `ha_enabled` | `false` | `"true"` to enable active/standby HA on this backend. |
| `max_parallel` | `128` | Cap on concurrent operations against Postgres. |
| `max_idle_connections` | *(driver default)* | Idle size of the connection pool. |
| `max_connect_retries` | *(none)* | Retries while waiting for the database to come up at startup. |
| `skip_create_table` | `false` | `"true"` to skip automatic table creation (pre-provisioned or read-only databases). |

By default Warden creates its tables on first boot and verifies the server is a
supported PostgreSQL version. Writes are transactional (ACID), which Warden relies
on for atomic multi-key updates such as token persistence and credential
rotation. Set `ha_enabled = "true"` for a clustered deployment: the nodes then elect
a leader with a lock row in the `ha_table`, using the database's clock as
the single source of truth.

Two clusters can share one database schema if each has its own `table` and `ha_table`.

:::caution[Every node needs the same `ha_table`]
Nodes that lock in different tables don't see each other, and two would be active at once.
To change it, stop every node first. v0.22.0 ignored this setting: read
[the upgrade guide](/upgrade/from-v0-22/#before-you-upgrade-on-v0220) if yours sets it.
:::

## PebbleDB

```hcl
storage "pebbledb" {
  path = "/var/lib/warden/data"
}
```

| Key | Default | Description |
|-----|---------|-------------|
| `path` | *(required)* | The directory that holds the data. Warden creates it. `:memory:` keeps everything in memory, for tests. |

Warden writes to the disk before it answers, so what it accepted survives a crash. It is made
for a single node:

- **No HA.** `ha_enabled = "true"` is refused. Warden is down while its one node restarts.
- **One process at a time.** A second server on the same directory refuses to start. Use a
  local disk: the lock that ensures this can't be relied on over NFS.
- **Back up** with the server stopped, so that the copy is complete.
  [Run Warden on Docker](/deploy/docker/#back-up) has the commands.

## In-memory backends

`inmem` and `inmem_ha` take no configuration:

```hcl
storage "inmem" {}
```

Both keep all data in process memory and lose it on exit. Use them only for local
development and tests, never for a real deployment.

## See Also

- [Storage](/concepts/storage/) — why the backend is untrusted, and the barrier that encrypts every value.
- [Seal and Unseal](/concepts/seal-unseal/) — the barrier itself.
- [High Availability](/concepts/high-availability/) — leader election over the storage backend.
