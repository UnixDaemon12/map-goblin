# Docker discovery

Map Goblin reads Docker hosts through a locked-down SSH key, a read-only
socket proxy, or the Docker exporter. Its checks use eleven harmless write
probes. Set up ongoing collection on the
**Sources** page. Each read fails closed: unavailable or refused data is
unknown, never proof of an empty host.

| Setup | What runs on the Docker host | How Map Goblin reaches it | Best for |
|---|---|---|---|
| [SSH forced key](#1-ssh-forced-key) | sshd and the Docker CLI | SSH with a key restricted to the generated command | the default for other hosts |
| [Read-only socket proxy](#2-read-only-socket-proxy) | the HAProxy sidecar below | exact Docker API reads on an internal Compose network | the default for Map Goblin's own host |
| [Map Goblin Docker exporter](#3-map-goblin-docker-exporter) | one small exporter container | HTTPS on port 8486, a token and pinned certificate | hosts where you prefer an exporter to SSH |

For live SSH collection, Save generates the key and the Sources page
prints the exact `authorized_keys` line to install. The first read may
park with an authentication error until that line is installed. Test with
the saved settings resumes reading once it succeeds; an identity change
still needs its own answer. Use the live page's line for live collection.

The `atlas docker-preview` and `atlas docker-ssh-key` commands below are
standalone container-list previews. They do not configure the collector
or save their output. Their older, narrower listing is described next;
live proxy collection also reads engine identity, networks and volumes
through the exact allowlist in section 2. Live SSH collection keeps volume
names, not bind-mount paths.

## What Atlas keeps

The standalone preview keeps only these fields of each container:

- the name;
- the image as Docker reports it: `repository[:tag]` (any `@sha256:`
  digest is dropped), or the image ID (`sha256:<64 hex>`, or the hex
  alone) once the tag the container was made from has moved or been
  removed. An image ID is not a secret;
- the state (running, exited, paused and so on);
- the published ports;
- the network names;
- the Compose labels `com.docker.compose.project` and
  `com.docker.compose.service`.

Everything else is dropped as it is read: environment variables, the
command, mounts, every other label, container IDs, sizes and timestamps. The answer
is bounded (4 MiB, 2,000 containers, 64 ports and 32 networks per
container, names up to 128 bytes, images up to 256 bytes), each field must
pass a character allowlist, and anything unexpected (such as two
containers with one name) refuses the whole answer. A read that fails or
is refused is "unknown", never "no containers". An empty list from a read
that worked is a real answer, but it is not proof that no containers run
anywhere.

The 64-port limit counts each port once after duplicates are removed, but a
port published on both `0.0.0.0` and `[::]` (Docker's default) counts
twice, and a range counts every port in it. One container over a limit
refuses the whole answer for that host, which then shows as unknown. The
exporter's own document is larger than the Docker answer it comes from, so
it may be up to 9 MiB.

The preview prints containers as `Container 1`, `Container 2` and so on in
name order, with state, image, ports, networks and the Compose project and
service as given. A legend at the end, for your terminal only, maps the
aliases back to the real names.

## Why the Docker socket is root

The Docker daemon runs as root, and its API can start a privileged
container with the host's `/` mounted. So anything that can talk to the
socket, a member of the `docker` group, or a proxy that passes writes
through, can become root on that host. Mounting the socket `:ro` only stops
the container from replacing the socket file; it does not restrict the API
at all. Each setup below limits the Docker calls available to Map Goblin.

## 1. SSH forced key

The key Atlas uses can run exactly one command on the host: a `docker ps`
whose `--format` names only the fields above. The fields are chosen on the
host, so environment variables, the command, mounts and other labels never
leave it. The `restrict` option turns off PTYs and agent, port and X11
forwarding for the key, and sshd runs the forced command whatever the
client asks for.

1. On the Atlas machine, make the key. The file must not exist yet; it is
   written with mode 0600 and never printed.

   ```sh
   atlas docker-ssh-key --out /etc/atlas/docker-a.key --comment docker-a
   ```

   It prints one `authorized_keys` line, `restrict,command="docker ps ..."
   ssh-ed25519 AAAA... map-goblin-docker-a`, and one setup sentence. The key
   is unencrypted, as Atlas reads it unattended: keep it readable by its
   owner only (Atlas refuses it otherwise).

2. On the Docker host, make an account for it that may run `docker ps`,
   and install the line:

   ```sh
   sudo useradd --system --create-home --shell /bin/sh mapgoblin
   sudo usermod -aG docker mapgoblin
   sudo usermod -p '*' mapgoblin   # unlock, with no usable password
   sudo install -d -m 0700 -o mapgoblin -g mapgoblin ~mapgoblin/.ssh
   sudo install -m 0600 -o mapgoblin -g mapgoblin /dev/null ~mapgoblin/.ssh/authorized_keys
   sudoedit ~mapgoblin/.ssh/authorized_keys   # paste the line, as one line
   ```

   `useradd --system` leaves the account locked (`!` in `/etc/shadow`).
   Where sshd runs without PAM (`UsePAM no`, as on Alpine), OpenSSH refuses
   every login to a locked account, keys included ("not allowed because
   account is locked"), so the `usermod -p '*'` line matters there: `*` can
   never match a password, so it unlocks the account for keys only. On
   Alpine, which has no `useradd` by default:

   ```sh
   sudo adduser -S -s /bin/sh mapgoblin
   sudo addgroup mapgoblin docker
   echo 'mapgoblin:*' | sudo chpasswd -e   # unlock, with no usable password
   ```

   then make `.ssh` and `authorized_keys` as above.

   The `docker` group is root-equivalent (above); the forced command is
   what keeps this key to one listing, so do not give the account a
   password or any other key. To accept the key only from Atlas's address,
   add `from="192.0.2.10",` at the start of the line, before `restrict`.
   Optionally, in `/etc/ssh/sshd_config`:

   ```text
   Match User mapgoblin
       AuthenticationMethods publickey
       PermitTTY no
       AllowTcpForwarding no
       AllowStreamLocalForwarding no
       X11Forwarding no
   ```

   The key line's `restrict` already refuses all forwarding. This block is
   a second layer. `AllowStreamLocalForwarding no` is the line that refuses
   a forward to a unix socket such as `/var/run/docker.sock`;
   `AllowTcpForwarding no` does not cover it. (`DisableForwarding yes` can
   replace both forwarding lines.)

3. Pin the host's key. On the Docker host itself (its console, not over the
   network you are checking), print its fingerprint:

   ```sh
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

   Atlas takes that whole line, the `SHA256:...` part alone, or the
   contents of the `.pub` file. It never reads `known_hosts` and never
   accepts an unknown host key.

4. Preview:

   ```sh
   atlas docker-preview --source ssh --host docker-a \
     --addr 192.0.2.30:22 --user mapgoblin \
     --key-file /etc/atlas/docker-a.key \
     --host-key 'SHA256:...'
   ```

What this setup can see: the fields above, for every container the
`docker` CLI lists on that host, nothing else.

## 2. Read-only socket proxy

For Map Goblin's own Docker host, use the HAProxy sidecar shown on the
Sources page. Its exact URL ACL permits only the six GET requests the
live reader sends, including the query string on the container listing.
A prefix rule such as `CONTAINERS: 1` also exposes container inspection,
logs and files and is refused as broad by default.

Save this as `haproxy.cfg` alongside your Compose file:

```text
global
  log stdout format raw local0

defaults
  mode http
  log global
  timeout connect 5s
  timeout client 30s
  timeout server 30s

frontend docker
  bind :2375
  # Exactly Atlas's reads, GET only; anything else answers 403.
  acl atlas_read url -m str /_ping /version /info /containers/json?all=1 /networks /volumes
  http-request deny deny_status 403 unless METH_GET atlas_read
  default_backend engine

backend engine
  server docker /var/run/docker.sock
```

Add the sidecar and network to your existing Map Goblin service. Keep its
other settings and volumes; this is the same fragment the Sources page
renders, not a complete Map Goblin Compose file:

```yaml
services:
  socket-proxy:
    image: haproxy:3.0-alpine          # pin by digest
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    group_add: ["${DOCKER_GID}"]       # getent group docker | cut -d: -f3
    tmpfs: [/tmp]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro
    networks: [atlas-docker]           # no ports: only Atlas reaches it

  atlas:
    # ... Atlas's own settings ...
    networks: [atlas-docker, default]

networks:
  atlas-docker:
    internal: true
```

Set `DOCKER_GID` to the host's Docker group ID before starting Compose. On
the Sources page, choose Docker through a read-only socket proxy, enter
`http://socket-proxy:2375`, and enable plain HTTP for the private same-host
network. The proxy has no published port. Never expose this HTTP endpoint
on a LAN; the internal network is its access boundary. A `:ro` socket
mount does not make the Docker API read-only: HAProxy's rules do that.

If you retain a legacy tecnativa proxy for the standalone container-list
preview, it turns EVENTS, PING and VERSION on by default. Set `EVENTS: 0`
and `VERSION: 0` there to disable the events stream and unused version
route. Its `CONTAINERS: 1` prefix still exposes `archive` (container files),
`export` (the filesystem), inspection and logs; `/events` can expose labels
and actions. Those switches do not make the prefix narrow. For live
collection, use the exact HAProxy allowlist above, including `/version`,
instead of reusing that preview-only configuration.

For remote HTTPS proxies, the Sources page requires a SHA-256 certificate
fingerprint and can take a client certificate and its private key. It
does not take a CA PEM. Confirm the fingerprint through a trusted channel
before saving. The standalone preview additionally supports `--ca-file`;
that flag does not change the Sources form's pinning rule.

**Two-tier self-check.** Before the live collector reads any data, it
sends eleven bodiless writes against a random nonexistent container name:
`POST .../start`, `POST .../stop`, `POST .../restart`, `POST .../kill`,
`POST .../pause`, `POST .../unpause`, `POST .../update`, `POST .../rename`,
`POST .../exec`, `PUT .../archive` and `DELETE /containers/<name>`.
Atlas never probes a
create. Each write response must be 403 or 405. Passing shows that these
eleven writes are refused, not that every write route is closed.
Then five GET probes check container inspect, logs, archive, export and
exec inspect; every response must also be 403. A 404 means the request
could reach Docker, not that the proxy denied it. Errors and unexpected
statuses fail closed.

A writable proxy parks with `docker.proxy-writable` and cannot be
overridden. A broad proxy parks with `docker.proxy-broad` unless you
explicitly enable AllowBroad with your password; the broad warning remains
after that override. These probes check the named routes, not every
possible Docker API route, so retain the exact allowlist above.

**Save does not depend on a successful Test.** The two-tier check runs
before the first live read and refuses the unsafe source before data is
read. Test is still useful for checking connectivity and the configuration.

The standalone proxy preview uses its write-refusal check and the
container-list subset of the same allowlist:

```sh
atlas docker-preview --source proxy --host docker-a \
  --endpoint https://192.0.2.30:2376 --fingerprint 'AB:CD:...' \
  --cert-file /etc/atlas/docker-a-client.pem --key-file /etc/atlas/docker-a-client.key
```

## 3. Map Goblin Docker exporter

A tiny separate binary, `atlas-docker-exporter`, in its own distroless,
non-root container next to Docker. It holds the socket and serves filtered
inventory over HTTPS to holders of its token: `GET /v1/containers` for the
standalone container-list preview and `GET /v2/inventory` for live
collection (engine, containers, networks and volumes). Environment
variables, logs and file contents never leave the host. It is an agent,
but just a container: nothing is installed on the host itself.

An older exporter without the v2 route is read once through
`/v1/containers`; the collector shows `docker.transport-v1` for its reduced
coverage. Upgrade the exporter to get the live inventory. Optionally,
`ATLAS_EXPORTER_HOST_SYS` names a read-only mount of the host's `/sys` for
host MAC addresses and the DMI UUID; without it those host facts are not
read.

- TLS only, on `ATLAS_EXPORTER_LISTEN` (default `:8486`). With no
  `ATLAS_EXPORTER_TLS_CERT` and `ATLAS_EXPORTER_TLS_KEY`, it makes a
  self-signed ECDSA P-256 certificate in its data volume on first start
  (the key 0600), reuses it after that, and logs its SHA-256 fingerprint
  for Atlas to pin.
- A bearer token from `ATLAS_EXPORTER_TOKEN_FILE`, required and
  owner-only, at least 32 characters (`openssl rand -hex 32` makes 64),
  compared in constant time. The token is checked first, so the right
  token always works, even from an address others share. Wrong tokens are
  counted: past 5 in a minute from one address (an IPv6 /64 counts as one)
  or 30 in a minute overall, they get 429 instead of 401 until the minute
  passes. The throttle only slows noise; what keeps the token safe is its
  length. Behind Docker's userland proxy (rootless Docker, or IPv6 to a
  container without IPv6), every client seems to come from one gateway
  address, so they share one count.
- No data without the token, no health route; every other path is 404 and
  every other method 405. Answers carry `Cache-Control: no-store`.
- The Docker list is cached for 10 s, one fetch at a time, so Docker is
  never hammered. The answer carries no read time, so Atlas dates it 15 s
  (the cache time, or a fetch already running) before it asked.
- Logs hold the start, the fingerprint and redacted errors, never the token
  or container data.

Run it with the example in
[`packaging/docker-exporter/compose.yaml`](../packaging/docker-exporter/compose.yaml):
read-only root, all capabilities dropped, `no-new-privileges`, the socket
mounted (the `:ro` there does not restrict the API, above), the host's
docker group added by `DOCKER_GID`, the port published only on the address
you name in `ATLAS_EXPORTER_BIND`, the token as a Docker secret and a
`/data` volume for the certificate.

```sh
cd packaging/docker-exporter
(umask 077; mkdir -p secrets; openssl rand -hex 32 > secrets/atlas_exporter_token)
install -m 0600 secrets/atlas_exporter_token ./atlas-copy.token   # for Atlas, before the chown
sudo chown 65532 secrets/atlas_exporter_token && sudo chmod 0400 secrets/atlas_exporter_token
DOCKER_GID=$(getent group docker | cut -d: -f3) ATLAS_EXPORTER_BIND=192.0.2.31 \
  docker compose up -d --build
docker compose logs exporter | grep fingerprint
```

Host firewalls such as ufw or firewalld zones do not filter ports that
Docker publishes: Docker's own iptables rules come first. To let only Atlas
reach 8486, bind it to one address (as above) and filter in the
`DOCKER-USER` chain or on the network firewall.

For defense in depth, point `ATLAS_EXPORTER_DOCKER` at a read-only socket
proxy on a private network of that host instead of the socket.

Move `atlas-copy.token` to the Atlas machine as an owner-only file (for
example `install -m 0600 atlas-copy.token /etc/atlas/docker-b.token` there,
as the account Atlas runs as), delete the copy on the Docker host, and
preview:

```sh
atlas docker-preview --source exporter --host docker-b \
  --url https://192.0.2.31:8486 \
  --token-file /etc/atlas/docker-b.token \
  --fingerprint 'AB:CD:...'
```

The fingerprint is required: Atlas pins the exporter's exact certificate
and never sends the token to any other.

The preview sees the container fields listed above. Live collection also
gets the filtered v2 inventory; the optional host sysfs mount adds host
MAC addresses and the DMI UUID. No request can ask for arbitrary Docker
API paths.

### Upgrade the exporter

After you update the repository, rebuild and restart the exporter on each
Docker host:

```sh
cd packaging/docker-exporter
git pull
DOCKER_GID=$(getent group docker | cut -d: -f3) ATLAS_EXPORTER_BIND=192.0.2.31 \
  docker compose up -d --build
```

The generated certificate and its key live in the `/data` volume
(`exporter-data`), so an upgrade keeps them, and the fingerprint Atlas
pins stays the same. If you delete that volume, the exporter makes a new
certificate with a new fingerprint on its next start. Read it again from
the log and give the new fingerprint to Atlas.

### Rotate the exporter's token

1. Make a new token and keep a copy for Atlas, as on first setup:

   ```sh
   cd packaging/docker-exporter
   sudo rm secrets/atlas_exporter_token
   (umask 077; openssl rand -hex 32 > secrets/atlas_exporter_token)
   install -m 0600 secrets/atlas_exporter_token ./atlas-copy.token
   sudo chown 65532 secrets/atlas_exporter_token && sudo chmod 0400 secrets/atlas_exporter_token
   ```

2. Restart the exporter so it reads the new token. The old token stops
   working at once:

   ```sh
   DOCKER_GID=$(getent group docker | cut -d: -f3) ATLAS_EXPORTER_BIND=192.0.2.31 \
     docker compose up -d --force-recreate
   ```

3. Replace the token file on the Atlas machine with `atlas-copy.token`
   (owner-only, as above), then delete the copy on the Docker host.

## Secrets

For the preview commands, private keys, client-certificate keys and tokens
come only from regular files that only their owner can read (`mode & 0o077 == 0`). Atlas never
prints, logs or returns them, and its errors carry no key material, server
message or response body. Public material (host-key fingerprints, public
keys, TLS fingerprints) may be printed.

For ongoing collection, source credentials entered on the Sources page are
write-only and sealed with the master key. Generated SSH private keys
never leave Map Goblin; only the public authorized-keys line is displayed.
