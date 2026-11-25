# Commands and settings

Map Goblin is one program, `atlas`. This page lists its commands, its
pages and its settings. How to install it and reach it safely is in the
[install guide](install.md).

## Commands

One binary. Settings come only from environment variables, never flags, so
secrets never show in process listings. The preview commands take flags, but only
for files, addresses and public pins: keys and tokens stay in owner-only
files.

| Command | Does |
|---|---|
| `atlas serve` | web UI, `/metrics` and `/healthz` |
| `atlas passwd` | set or reset the admin password, read from the terminal with echo off or from standard input (`install.sh --terminal` reads it as root and pipes it in); it also removes a setup code file left in the data folder |
| `atlas setup-code` | print the one-time setup code for the first sign-in, from `setup-code` in the data folder; run it as Atlas's user or root, and only to the terminal (never the log); the code works only while Atlas runs |
| `atlas healthcheck` | ask the running server's `/healthz` (for container health checks) |
| `atlas pve-preview` | one read-only read of a Proxmox node's QEMU guests, printed as the Map preview with a private local legend; `--service-on` (required) names one of the `--guest` numbers, checked before the token file is read |
| `atlas docker-preview` | one read-only container listing of a Docker host, through a locked-down SSH key (`--source ssh`), a read-only socket proxy that must pass a write-refusal check (`--source proxy`) or the Map Goblin Docker exporter (`--source exporter`), printed with aliases and a private local legend ([Docker discovery](docker-discovery.md)) |
| `atlas docker-ssh-key` | write a new key for the SSH source (never replacing a file) and print the `authorized_keys` line that lets it run only the container listing |
| `atlas version` | print the version |
| `atlas help` | list the commands |

**Pages:** Sources configures collection and shows read status; Needs you
shows problems and identity/placement decisions; Inventory shows collected
items. Account changes the password. No JavaScript.

**`/metrics`:** Prometheus text for Uptime Goblin or Prometheus. Send the
read token as a bearer token. It never describes your topology. It holds:

- `atlas_up 1` and `atlas_build_info{version="…"} 1`;
- Go runtime numbers for leak checks: the gauges `atlas_go_goroutines`
  and `atlas_go_heap_objects_bytes`, the counter
  `atlas_go_gc_cycles_total` (apply `rate()` to it) and, on Linux, the
  gauge `atlas_process_open_fds`.

A runtime metric that the Go version or the OS does not provide is left
out, never reported as 0. A leak check should treat a missing series as a
failure, not as flat.

### Details: how the read token is taken

- The token is taken only over HTTPS (directly or through a listed
  reverse proxy), from this machine, or with `ATLAS_ALLOW_HTTP=1`, which
  sends it in clear. Elsewhere the answer is 403.
- After 5 wrong tokens from one address in 15 minutes, the answer is 429
  until the window passes. `Retry-After` gives the seconds until that
  address gets in again. An IPv6 /64, or one NAT address, counts as one
  address.
- The right token does not clear that count. But a scraper that has sent
  the right token since Atlas started is then counted by its own exact
  address, so others in its /64 cannot lock it out. One NAT address shared
  with them still can. Until the scraper has sent the right token, so can
  anyone who keeps the 50-from-all count full (see the
  [install guide](install.md)).

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `ATLAS_LISTEN` | `127.0.0.1:8485` (`:8485` in the image, and for the Linux service through `/etc/atlas/atlas.env`) | address to listen on |
| `ATLAS_DATA_DIR` | `~/.config/atlas` on Linux (`/data` in the image, `/var/lib/atlas` for the service) | holds `admin.json` (mode 0600) and, until an admin exists, `setup-code` (mode 0600) |
| `ATLAS_MASTER_KEY_FILE` | `/keys/master.key` in the image; set by `install.sh` | the master key that seals settings saved in the web UI; made there on first start when missing (not in systemd's credentials folder); refused when other users can read or write it, when a group Atlas is not in can, when it is inside the data folder (links followed), or when it has more than one hard link (a bind mount of the key file, or of a folder that holds it, from inside the data folder's source is not detected: keep the key's source outside the data folder's source); accepted when only its owner and Atlas's group can reach it (for example 0400, 0440 or 0640) |
| `ATLAS_READ_TOKEN_FILE` | unset: `/metrics` answers no one | bearer token for `/metrics`: 24 characters or more, at least 8 of them different, or the start stops; a set file that holds nothing stops the start. `install.sh --read-token` makes one and `install.sh --new-read-token` replaces it (see "Details: the read token and install.sh" below) |
| `ATLAS_READ_TOKEN` | unset | the same token in a variable; it works, with a warning at start, because `docker inspect` and the process environment show it. Use the `_FILE` form |
| `ATLAS_TLS_CERT_FILE`, `ATLAS_TLS_KEY_FILE` | unset | serve HTTPS directly (set both, as full paths); a key file other users can read or write stops the start |
| `ATLAS_TRUSTED_PROXIES` | none | reverse-proxy addresses or CIDRs whose `X-Forwarded-*` headers are believed; the proxy must pass `Host` as the browser sent it, port included (nginx: `Host $http_host`, not `$host`), `X-Forwarded-Proto` and `X-Forwarded-For` (see the [install guide](install.md#reach-it-safely)). A proxy on the same machine must send `X-Forwarded-For` or be listed here; nginx's bare `proxy_pass` sends neither, so its clients would count as this machine. A range wider than /24 (IPv4) or /64 (IPv6) gives a warning. A range that covers every address (`0.0.0.0/0`, `::/0`) stops the start |
| `ATLAS_ALLOW_HTTP` | off | allow sign-in, and the read token, over plain HTTP from the network; a warning banner is shown |
| `ATLAS_SESSION_IDLE` | `7d` | a browser session ends after this long unused: a Go duration (`30m`, `12h`) or whole days (`7d`), from `5m` to `30d` |
| `ATLAS_SESSION_MAX_AGE` | `30d` | a browser session ends this long after sign-in, used or not: from `1h` to `90d`, and at least `ATLAS_SESSION_IDLE` (unset, the idle time follows a maximum age shorter than `7d`) |
| `ATLAS_UI_LOCKDOWN` | off | refuse UI password changes, source credential changes, removal, key regeneration, identity answers and clock acceptance. Saved-secret Tests, label/interval/SSHFrom edits, disabling AllowBroad and password-free source/Needs-you actions remain available; only `atlas passwd` changes the admin password |
| `ATLAS_COLLECT_CONCURRENCY` | `4` | whole number from 1 to 16 concurrent collector fetches; invalid values stop startup. The slot is held through mapping |
| `ATLAS_LOG_LEVEL` | `info` | `off`, `error`, `warning` (or `warn`), `info`, `debug` or `trace`; anything else stops the start |

On/off settings take `1`, `true`, `yes` or `on` (or `0`, `false`, `no`,
`off`); anything else is refused. The TLS files are always full paths (a
TLS key handed over as a systemd credential is
`/run/credentials/atlas.service/NAME`).

The secret `_FILE` settings, `ATLAS_READ_TOKEN_FILE` and
`ATLAS_MASTER_KEY_FILE`, read their value from a file, as Docker and
Kubernetes secrets provide it. A bare name, without a folder, is read
from systemd's credentials folder. Any other value must be an absolute
path, not one under `/proc/` or `/dev/fd/`.

### Details: the read token and install.sh

- `install.sh --new-read-token` replaces the token (rotation) and removes
  every copy of the old one that the script keeps. The old token stops
  working when Atlas restarts. A run that stops before that says so.
- Another name for the old token's file, such as a hard link made by
  hand, keeps the old token until you remove it by hand.
- `install.sh` reads the setting's line as systemd does (blanks, quotes,
  the last line wins). It refuses `--read-token` and `--new-read-token`
  when the value is not the script's own: `read_token`,
  `/etc/atlas/secrets/read_token` by any path, or, with credentials,
  `/run/credentials/atlas.service/read_token` (which it then writes in its
  own form).

### Details: paths of the secret files

- The rule against `/proc/` and `/dev/fd/` holds as written, once the
  path's `//`, `.` and `..` parts are read, and once its links are
  followed (as `/dev/stdin` or a link to `/proc` would be). Atlas never
  needs such a path, and it can lead to the other secret's file by a way
  `install.sh` cannot follow.
- The start stops on such a read token setting. Such a master key setting
  is refused and logged, and Atlas runs without the vault.
- Their values are never shown in a message, since a value pasted in by
  mistake could be the secret itself. A full path is shown only when
  something is there (a key can start with `/` too). Otherwise the message
  names the setting, and says the file does not exist or cannot be
  reached.
- A full path whose way Atlas cannot check is refused as above, naming
  the setting: one through a folder Atlas may not search ("cannot be
  reached"), or one whose links lead through a full path longer than the
  system lets one path be ("cannot be checked"), whatever it leads to.

`install.sh` reads them the same way. It stops, before it changes
anything:

- on a value Atlas would refuse: a relative path, `.` or `..`, a name no
  credential handed to the service has, a full path through `/proc` or
  `/dev/fd` (also by a link), or one that, once its links are followed,
  is longer than the system lets one path be. Its own
  `ATLAS_READ_TOKEN_FILE=read_token` it sets to the token file instead
  where there are no credentials, and stops on it only when there is no
  read token and the run makes none;
- on one secret in both roles: `ATLAS_MASTER_KEY_FILE` naming the read
  token it keeps, `ATLAS_READ_TOKEN_FILE` naming the master key it keeps,
  or both naming one file or one credential, by any path it can follow,
  also before the file is there. The read token is handed to every
  scraper.

It shows a value only as Atlas does. Two full paths that Atlas refuses as
ones it cannot check get through `install.sh`, and Atlas refuses them at
start: one through a folder the `atlas` account may not search (the
script runs as root), and one with a part longer than a file name can be
(255 bytes) in a folder that is there.

## Ongoing source collection

Set `ATLAS_MASTER_KEY_FILE` before configuring sources. The Sources page
supports multiple Proxmox and Docker sources. Polling defaults to five
minutes, with per-source intervals from 60 to 3600 seconds and failure
backoff up to 30 minutes. The environment can define one source of each
type; the page marks it **managed by environment** and refuses edits to
its connection settings. Restart Map Goblin after changing environment
settings. An invalid environment source is left out with an error naming
the setting; it does not silently become an empty successful read.

| Variable | Meaning |
|---|---|
| `ATLAS_PROXMOX_URL` | HTTPS API endpoint, for example `https://pve.example.com:8006` |
| `ATLAS_PROXMOX_TOKEN_ID` | Dedicated token ID, for example `atlas@pve!map` |
| `ATLAS_PROXMOX_TOKEN` | Token secret, or `token-ID=secret`; at least 16 bytes |
| `ATLAS_PROXMOX_FINGERPRINT` | Required SHA-256 certificate fingerprint; hex with optional colons |
| `ATLAS_DOCKER_URL` | `unix:///path/to/proxy.sock` for a socket proxy, or `https://host:port` for a pinned proxy/exporter |
| `ATLAS_DOCKER_TOKEN` | If set with an HTTPS URL, selects the exporter; at least 32 characters with at least 8 different characters. Omit for a proxy |
| `ATLAS_DOCKER_FINGERPRINT` | Required SHA-256 certificate fingerprint for HTTPS; omit for a unix socket |

All seven names also accept `_FILE`: `ATLAS_PROXMOX_URL_FILE`,
`ATLAS_PROXMOX_TOKEN_ID_FILE`, `ATLAS_PROXMOX_TOKEN_FILE`,
`ATLAS_PROXMOX_FINGERPRINT_FILE`, `ATLAS_DOCKER_URL_FILE`,
`ATLAS_DOCKER_TOKEN_FILE` and `ATLAS_DOCKER_FINGERPRINT_FILE`. The file wins
over the variable and follows the credential-path rules above. Prefer
`_TOKEN_FILE` to putting tokens in the process environment. Environment
URLs may include a path but no user information, query or fragment; the
path is used for the connection and never displayed.

The following recognized settings are refused for both source types:
`ATLAS_PROXMOX_USER`, `ATLAS_PROXMOX_PASSWORD`, `ATLAS_PROXMOX_API_KEY`,
`ATLAS_PROXMOX_CA`, `ATLAS_DOCKER_USER`, `ATLAS_DOCKER_PASSWORD`,
`ATLAS_DOCKER_API_KEY`, `ATLAS_DOCKER_CA`, and their `_FILE` forms.
`ATLAS_DOCKER_TOKEN_ID` is also not used. Remove it and its `_FILE` form.
Configure SSH, plain HTTP on a private same-host Compose network and proxy
client certificates on the Sources page. The proxy form pins its server
certificate and has no CA PEM field. A Docker unix socket source takes
neither a token nor a fingerprint; point it at a restricted proxy, not the
raw engine socket, which fails the write-refusal check.

For live Proxmox collection, use a dedicated, privilege-separated token
with a custom audit role on `/`, propagated, holding exactly `VM.Audit`,
`Sys.Audit` and `Datastore.Audit` for full read-only coverage. Grant the
role to both the dedicated user and token. Map Goblin refuses privileges
outside that set. An unavailable guest-agent read remains explicitly
unknown. The preview-only instructions below have a narrower scope.

## Proxmox standalone preview

`atlas pve-preview` needs a dedicated Proxmox user with an API token that
can only see the guests you want to map. Run these on the Proxmox node as
root. Change `atlas@pve`, `map` and `101` to your own names and guest
numbers.

1. Make the user and a role that holds only `VM.Audit`:

   ```bash
   pveum user add atlas@pve
   pveum role add MapGoblinAudit --privs VM.Audit
   ```

2. Make a token with privilege separation. Proxmox prints the secret
   value only once, so copy it now:

   ```bash
   pveum user token add atlas@pve map --privsep 1
   ```

3. Give the role on each guest to the user and to the token. With
   privilege separation, the token can only use what both have:

   ```bash
   pveum acl modify /vms/101 --users atlas@pve --roles MapGoblinAudit
   pveum acl modify /vms/101 --tokens 'atlas@pve!map' --roles MapGoblinAudit
   ```

4. On the machine that runs `atlas`, put the token in a file with one
   line, `user@realm!tokenid=secret`, that only you can read. Map Goblin
   refuses the file when its group or other users can read it:

   ```bash
   umask 077
   mkdir -p ~/.config/atlas
   read -rs PVE_SECRET   # paste the secret, then press Enter
   printf 'atlas@pve!map=%s\n' "$PVE_SECRET" > ~/.config/atlas/pve-token
   unset PVE_SECRET
   chmod 0600 ~/.config/atlas/pve-token
   ```

   `read -rs` keeps the secret out of the screen and the shell history.

5. Read the node certificate's SHA-256 fingerprint on the node itself
   (its console, not over the network you want to check). Use the
   certificate that the web interface on port 8006 shows: Proxmox's own
   `pve-ssl.pem`, or `pveproxy-ssl.pem` if you uploaded your own:

   ```bash
   pvenode cert info
   openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256
   ```

   Pass it as `--fingerprint`. Colons are allowed. When the node gets a
   new certificate, the old pin stops working and you need the new one.

`atlas pve-preview` checks the token's own permissions and warns when the
token can do more than `VM.Audit`, or when a selected guest is missing. It
reads only QEMU virtual machines for now, so LXC containers are not
listed.
