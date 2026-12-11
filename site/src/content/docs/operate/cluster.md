---
title: "Run a cluster"
description: "Check the nodes of a Warden cluster, see which one is active, hand over to another, and restart them one at a time."
sidebar:
  label: Run a cluster
added: v0.23
---

In a [cluster](/concepts/high-availability/), one node is **active** and serves the requests.
The others are **standbys**: they forward what they receive to the active node, and one of
them takes over when it stops. This page is for the people who keep those nodes running, on
any platform.

- [See which node is active](#see-which-node-is-active)
- [Health checks](#health-checks)
- [Hand over to another node](#hand-over-to-another-node)
- [Restart or upgrade the nodes](#restart-or-upgrade-the-nodes)
- [What clients see](#what-clients-see)

## See which node is active

Ask any node. It takes no sign-in:

```bash
export WARDEN_ADDR=https://node-a.example.com:8400
warden status
```

```
| KEY            | VALUE                           |
 ---------------- ---------------------------------
| ha_enabled     | true                            |
| initialized    | true                            |
| is_leader      | false                           |
| leader_address | https://node-b.example.com:8400 |
| sealed         | false                           |
| server_time    | 2026-12-17T14:52:34Z            |
| standby        | true                            |
| version        | 0.23.0                          |
```

`is_leader` is about the node you asked, and `leader_address` names the active one. If you go
through a load balancer, you don't choose which node answers, so read `leader_address`.

The command exits with `0` for an active node or a standby, `10` for a node that is sealed or
not initialized, and `7` when it can't connect.

## Health checks

Three endpoints answer about the node itself, without a sign-in. A standby never forwards
them.

| Endpoint | Active | Standby | Sealed | Not initialized |
|---|---|---|---|---|
| `/v1/sys/ready` | 200 | 200 | 503 | 503 |
| `/v1/sys/health` | 200 | 429 | 503 | 501 |
| `/v1/sys/leader` | 200 | 200 | 500 | 500 |

- **For a load balancer**, check `/v1/sys/ready` and send requests to every node that answers
  200. Standbys forward, so clients don't need to find the active node.
- **To tell the active node from a standby**, use the code of `/v1/sys/health`: 200 or 429.
  `/v1/sys/leader` answers 200 on both, so read `is_leader` in its body.
- **To watch the cluster**, alert when no node answers 200 on `/v1/sys/health`, and when a
  node answers 503.

`/v1/sys/health` can answer with other codes, for a load balancer that needs them:
`?standbyok=true` makes a standby answer 200, and `standbycode`, `sealedcode` and
`uninitcode` each set a code. The [Helm chart](/deploy/kubernetes/helm/) uses them for its
probes.

## Hand over to another node

Make the active node step down, to take its machine out of service or to test that another
node takes over:

```bash
warden login
warden -role=warden-admin write sys/step-down
warden status -o json -fields leader_address
```

You can send it to any node. A standby takes over in less than a second, and the old active
node becomes a standby. You can't choose which standby it is.

It takes `warden-admin`, or a role whose policy grants `update` and `sudo` on
`sys/step-down`. It runs in the root namespace only, and it is in the audit log.

## Restart or upgrade the nodes

Restart the standbys first, one at a time, and **the active node last**. The order is the
same for a new version and for a change to the configuration file.

1. Find the active node, with `warden status`.
2. Stop a standby, change its version or its configuration, and start it. A node must
   [unseal itself](/concepts/seal-unseal/) when it starts.
3. Wait until it answers 429 on `/v1/sys/health`, then go on to the next standby:

   ```bash
   until [ "$(curl -s -o /dev/null -w '%{http_code}' \
     https://node-a.example.com:8400/v1/sys/health)" = 429 ]; do sleep 1; done
   ```

4. Stop the active node, change it and start it. When it stops, a standby that already has
   the change takes over.

Stop a node with `SIGTERM`, as systemd, Docker and Kubernetes do, so that it hands over before
it exits.

- **Before an upgrade**, read the release's guide, such as
  [Upgrading from v0.22.0](/upgrade/from-v0-22/), and take a snapshot of the storage.
- **A change to the [`bootstrap` block](/configuration/bootstrap/)** applies when a node that
  has the new file becomes active. Give every node the same block.
- **On Kubernetes**, the chart replaces the pods one at a time for you. See
  [Upgrades](/deploy/kubernetes/#upgrades).

## What clients see

Between two active nodes, the standbys refuse requests with a 503:

```json
{"errors":["node is standby and no active node found"]}
```

How long it lasts depends on how the active node stopped. These were measured on three nodes
and one PostgreSQL database, on one machine:

| The active node | Requests refused for |
|---|---|
| steps down | about half a second |
| is stopped with `SIGTERM` | about a second |
| crashes, or is killed | about 11 seconds. Its lock has to expire first, which takes up to 15 seconds |

Have clients retry on a 503. Operators stay signed in: a ticket works on every node, before
and after.

## See also

- [High availability](/concepts/high-availability/) — how the nodes elect the active one.
- [Operator access](/operate/operator-access/) — when nobody can sign in.
- [HA tuning](/configuration/#high-availability-tuning) — the timeouts, which rarely need a change.
