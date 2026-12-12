---
title: "Run Warden on Docker"
description: "Run one Warden server in a container that keeps its data: PebbleDB on a volume, a static seal key, and sign-in through your identity provider."
sidebar:
  label: Run on Docker
  order: 2
added: v0.23
---

This page runs one Warden server that keeps its data on a Docker volume. It needs no
database, and you sign in through your own identity provider. Without one, read
[With a certificate](#with-a-certificate) too.

For a server that keeps nothing, see [dev mode in a container](/install/docker/#dev-mode-in-a-container).
For several nodes, see [Kubernetes](/deploy/kubernetes/) or
[path 3 of the first server page](/deploy/#3-for-a-team).

- [Start it](#start-it)
- [Sign in](#sign-in)
- [With a certificate](#with-a-certificate)
- [Change the configuration](#change-the-configuration)
- [Upgrade](#upgrade)
- [Back up](#back-up)
- [With Docker Compose](#with-docker-compose)
- [Without Docker](#without-docker)
- [Serve other machines](#serve-other-machines)
- [File ownership and read-only filesystems](#file-ownership-and-read-only-filesystems)

## Start it

First [register Warden at your identity provider](/deploy/#with-your-identity-provider). Then
create a directory for the server's files:

```bash
mkdir warden && cd warden
```

Save this as `warden.hcl`, with your own issuer, client ID and group:

```hcl
storage "pebbledb" {
  path = "/var/lib/warden/data"
}

seal "static" {
  current_key_id = "1"
  current_key    = "env://WARDEN_STATIC_SEAL_KEY"
}

listener "tcp" {
  address     = "0.0.0.0:8400"
  tls_disable = true
}

audit "file" "default" {
  options = { file_path = "/var/log/warden/audit.log" }
}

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

  group "platform-admins" {
    description = "The platform team administers Warden"
    roles       = ["warden-admin"]
    rules       = [{ mount = ["auth/operators/"], idp_groups = ["platform"] }]
  }
}
```

Create the seal key, which protects everything the server stores:

```bash
(umask 077; echo "WARDEN_STATIC_SEAL_KEY=$(openssl rand -hex 32)" > warden.env)
```

:::caution[Keep a copy of `warden.env` somewhere else]
Without this key the data can't be read again, by you or by anyone. Whoever holds both the
key and the volume can read everything, so don't keep the copy with the backups.
:::

Create the volume, and give it to the user the container runs as:

```bash
docker volume create warden-data
docker run --rm -v warden-data:/data busybox chown 65532:65532 /data
```

Check the configuration, then start the server:

```bash
docker run --rm -v "$PWD/warden.hcl:/config/warden.hcl:ro" \
  ghcr.io/stephnangue/warden:v0.23.0 --config /config/warden.hcl -validate-config

docker run -d --name warden --restart unless-stopped \
  -p 127.0.0.1:8400:8400 \
  --env-file warden.env \
  -v "$PWD/warden.hcl:/config/warden.hcl:ro" \
  -v warden-data:/var/lib/warden \
  -v warden-audit:/var/log/warden \
  ghcr.io/stephnangue/warden:v0.23.0
```

The check prints every mistake with its line. The server then initializes itself, and its
log says so:

```bash
docker logs warden 2>&1 | grep bootstrap
```

```
INF core initialized from the bootstrap block
INF core bootstrap: applying 44fff68360a4
INF core bootstrap: run done applied=2 blocked=0 conflict=0 failed=0
```

## Sign in

With the [`warden` binary](/install/binary/) on your machine:

```bash
export WARDEN_ADDR='http://127.0.0.1:8400'
warden login -path=operators
warden read sys/bootstrap
```

`warden login` opens your browser at the identity provider. If it says that no group grants
you a role, see [Check it](/deploy/#check-it).

The data survives the container: remove it with `docker rm -f warden`, run the same
`docker run` again, and everything you set up is there. Nothing unseals it by hand.

## With a certificate

With no identity provider, a certificate that you make is the way in. Three things change:

**1. Make the certificates** in the same directory, with the commands of
[With a certificate](/deploy/#with-a-certificate). The server's go into `certs/`. On Linux,
let the container's user read its key:

```bash
sudo chown 65532:65532 certs/warden-key.pem
```

**2. In `warden.hcl`**, replace the `listener` and `bootstrap` blocks with the ones shown
there.

**3. Mount `certs/`** when you check the configuration and when you start the server. Add this
line to both `docker run` commands:

```bash
  -v "$PWD/certs:/certs:ro" \
```

Then skip `warden login`, and present the certificate:

```bash
export WARDEN_ADDR=https://127.0.0.1:8400 WARDEN_CACERT=certs/ca.pem
export WARDEN_CLIENT_CERT=alice.pem WARDEN_CLIENT_KEY=alice-key.pem
export WARDEN_ROLE=warden-admin

warden read sys/bootstrap
```

In the Compose file below, the line goes under the volumes of `warden`, as
`- ./certs:/certs:ro`.

## Change the configuration

The server reads `warden.hcl` when it starts. Edit the file, check it, then restart:

```bash
docker restart warden
```

This is also how you change who may operate Warden. The API refuses to change what the
`bootstrap` block declares:

```bash
warden identity group update platform-admins -json '{
  "roles": ["warden-viewer"]
}'
```

```
* group "platform-admins" is owned by the server's bootstrap block; edit the server config and restart instead
```

## Upgrade

Read the [upgrade guide](/upgrade/from-v0-22/) of the release, [back up](#back-up), then
start the new image on the same volumes:

```bash
docker pull ghcr.io/stephnangue/warden:<new version>
docker rm -f warden
# then the docker run above, with the new version
```

Warden is down between the two commands.

## Back up

Stop the server, so that its files are complete, then copy the volume:

```bash
docker stop warden
docker run --rm -v warden-data:/data:ro -v "$PWD:/backup" busybox \
  tar czf /backup/warden-data.tgz -C /data .
docker start warden
```

To restore it on a new volume, create the volume as above, then:

```bash
docker run --rm -v warden-data:/data -v "$PWD:/backup:ro" busybox \
  tar xzf /backup/warden-data.tgz -C /data
```

The backup is encrypted with the seal key. It is worth nothing without `warden.env`.

## With Docker Compose

The same server as a `compose.yaml`, beside `warden.hcl` and `warden.env`:

```yaml
name: warden

services:
  volume-owner:
    image: busybox
    command: chown 65532:65532 /data
    volumes:
      - data:/data

  warden:
    image: ghcr.io/stephnangue/warden:v0.23.0
    depends_on:
      volume-owner:
        condition: service_completed_successfully
    restart: unless-stopped
    env_file: warden.env
    ports:
      - "127.0.0.1:8400:8400"
    volumes:
      - ./warden.hcl:/config/warden.hcl:ro
      - data:/var/lib/warden
      - audit:/var/log/warden

volumes:
  data:
  audit:
```

```bash
docker compose up -d
```

## Without Docker

The same configuration works with the [binary](/install/binary/). Use directories that you
own:

```hcl
storage "pebbledb" {
  path = "/home/me/warden/data"
}

listener "tcp" {
  address     = "127.0.0.1:8400"
  tls_disable = true
}

audit "file" "default" {
  options = { file_path = "/home/me/warden/audit.log" }
}
```

```bash
set -a; . ./warden.env; set +a
warden server --config=warden.hcl
```

Warden creates the data directory. One server uses it at a time: a second one refuses to
start, and says that another process holds the directory.

## Serve other machines

The server above speaks plain HTTP, and `-p 127.0.0.1:8400:8400` keeps it to this machine.
Before other machines use it, give it a certificate:

```hcl
listener "tcp" {
  address       = "0.0.0.0:8400"
  tls_cert_file = "/certs/warden.pem"
  tls_key_file  = "/certs/warden-key.pem"
}
```

Mount the directory with `-v "$PWD/certs:/certs:ro"`, and publish the port with
`-p 8400:8400`. People then set `WARDEN_ADDR` to `https://` and the name in the
certificate.

:::caution[The listener must bind `0.0.0.0`]
A listener on `127.0.0.1` is reachable only from inside the container, and the server
starts with no error. Sample configurations for a binary on the host use that address, so
change it when you move one into a container. `-p` is what limits who can reach it.
:::

## File ownership and read-only filesystems

**UID 65532.** The container runs as `nonroot`, UID and GID 65532. Every file you mount has
to be readable by that user. On Linux, a private key that only root can read stops the
start with `permission denied`:

```bash
sudo chown 65532:65532 ./certs/warden-key.pem
chmod 0600 ./certs/warden-key.pem
```

Docker Desktop on macOS and Windows changes the ownership inside its own machine, so this
shows on Linux only.

**Volumes.** The image ships `/var/log/warden` and `/certs` owned by 65532, and a new
volume mounted there takes that owner. A volume mounted anywhere else, such as
`/var/lib/warden`, belongs to root until you change it, which is what the `chown` above is
for. A directory of the host keeps the host's owner: `sudo chown 65532:65532 ./audit`, once.

**Read-only root filesystem.** Warden writes to its volumes only, so it runs with no
writable filesystem and no privileges. Add these to `docker run`:

```bash
  --read-only --cap-drop ALL --security-opt no-new-privileges \
```

## Next

- [Set up your first server](/deploy/) has the other paths: a team, and a pipeline.
- [The bootstrap block](/configuration/bootstrap/) has every setting and rule.
- [Operator access](/operate/operator-access/) says what to do when nobody can sign in.
- [Verify the image](/install/docker/#verify-the-image) before you run it.
