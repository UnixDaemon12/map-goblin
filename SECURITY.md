# Security

Map Goblin (the `atlas` program) will hold read access to most of a
homelab, so security comes first. This page says how to report a
problem, which versions get fixes, how Map Goblin protects you, and how to
run it safely.

## Report a vulnerability

Please report it privately. Use GitHub's private vulnerability reporting
on this repository: the **Security** tab, then **Report a vulnerability**.
Do not open a public issue, pull request or discussion for it.

Please include what you found, the version (`atlas version`), how to
repeat it, and what an attacker could gain. Leave out real secrets,
addresses and data from your homelab; made-up values are enough. You will
get an answer, and credit if you want it, once a fix is out.

## Supported versions

Map Goblin is pre-release software. Only the newest release, or the newest
commit on the main branch before the first release, gets security fixes.
Upgrade to it before you report a problem, if you can.

## Why Map Goblin is sensitive

Over time Map Goblin will hold read-only credentials for Proxmox, Docker
hosts, reverse proxies, UniFi, NAS shares and opt-in SSH into hosts.
Together these read nearly everything, and what Map Goblin builds from
them is a map of the whole homelab. A taken-over Map Goblin would hand an
attacker both the map and the keys to read along it. Everything below
follows from that.

## What Map Goblin never does

- It never writes to a service. It never starts, stops, changes or
  deletes anything on your hosts. The only writes it ever sends are the
  harmless refusal probes to a Docker socket proxy (below), to a container
  name that cannot exist, and never a create.
- It never connects to an address you did not configure. Addresses it
  discovers, such as a proxy's upstream, are used for matching only.
- It never scans your network.
- It never shows a secret: no page, metric, log line or other response
  holds a password, token, key or source credential, not even for the
  admin. Saved source secrets show only as set or not set.
- It never sends your data to anyone. A source's credentials travel only
  to that source. `/metrics` holds build information and runtime numbers,
  never your topology.
- It never updates itself.

## The security model

**Routes fail closed.** Every route is declared with who may reach it,
and a route that is not declared does not exist. Paths and methods must
match exactly. Every other request gets the same plain 404.

| Access | Routes | Needs |
|---|---|---|
| Public | `GET /login`, `POST /login`, `GET /setup`, `POST /setup`, `GET /healthz`, `GET /static/style.css`, `GET /static/icon.svg` | nothing; `/setup` only until an admin exists |
| Token | `GET /metrics` | the read token as a bearer token, over HTTPS, from this machine, or with `ATLAS_ALLOW_HTTP=1` |
| Signed in | `GET /`, `GET /inventory`, `GET /impact`, `GET /map`, `GET /map/example.svg`, `GET /changes`, `GET /account`, `POST /account/password`, `POST /logout` | a signed-in session; each POST also needs its CSRF token |

The signed-in routes also include `GET /sources`, `GET /sources/new`,
`GET /source`, `GET /needs`, and these exact POST routes (all with CSRF):
`/sources/test`, `/sources/save`, `/sources/ssh-key`, `/sources/enable`,
`/sources/read-now`, `/sources/retry`, `/sources/identity`, `/sources/remove`,
`/needs/acknowledge`, `/needs/accept-clock`, `/needs/merge`,
`/needs/keep-apart`, `/needs/runs-on` and `/needs/accept-drop`.

Each `GET` route also answers `HEAD`. There are no `/api` routes yet. The
read token never opens a page, and a session never opens `/metrics`.

Why each public route is public:

- `GET /login` and `POST /login`: a visitor must reach the sign-in form
  and sign in. Sign-in needs the form token and the password, and is
  throttled.
- `GET /setup` and `POST /setup`: first-run setup, only while no admin
  exists. They need the one-time code from the `setup-code` file, which
  only Map Goblin's user and root can read. Afterwards both routes are the
  plain 404.
- `GET /healthz`: health checks run without credentials. It says only
  `ok`.
- `GET /static/style.css` and `GET /static/icon.svg`: the sign-in and setup
  pages need them before anyone signs in. Each is one fixed embedded file.

**Sign-in.** One admin password, at least 12 characters, stored as a
PBKDF2-HMAC-SHA256 hash (600,000 iterations). Sign-in, the setup code and
wrong read tokens are throttled per address. Sessions end after an idle
time and a maximum age that you can set. With `ATLAS_UI_LOCKDOWN=1`, only
`atlas passwd` on the host can change the password.

**HTTPS by default.** Sign-in and the read token need HTTPS (directly or
through a reverse proxy you list in `ATLAS_TRUSTED_PROXIES`), or a browser
on the same machine. Plain HTTP from the network needs
`ATLAS_ALLOW_HTTP=1`, and Map Goblin then shows a warning banner.
Forwarded headers are believed only from listed proxies.

**Secrets.** The master key is 32 random bytes, kept apart from the data:
its own volume or a Docker secret, or an encrypted systemd credential (or
a file only root and Map Goblin can read) for the Linux service. Settings
saved in the web UI are sealed with it (AES-256-GCM). The read token
must be 24 characters or more and must never be the master key. Key and
token settings take files, never values on the command line. The log
masks secrets at every level.

**Source settings and form echo.** Secrets entered on the Sources page
are write-only, sealed at rest and shown only as set or not set. Save
refuses an address, label, user, SSH restriction, pin or
client-certificate setting that contains a posted or known secret. A
saved address that holds a known secret is never shown; leaving the
field empty keeps it. A re-rendered
form shows a setting only if it passes that field's validation and holds
no posted or known secret. Invalid raw input is not echoed. This check
cannot recognize every arbitrary value as secret: put credentials only
in their designated secret fields.

**Sources.** Each source uses a dedicated read-only credential. Live
Proxmox collection requires HTTPS with a pinned certificate, no redirects
or environment proxy, and refuses a token with privileges outside
`VM.Audit`, `Sys.Audit` and `Datastore.Audit`. A propagated custom role on
`/`, granted to both user and privilege-separated token, provides full
read-only coverage. The standalone `pve-preview` instead checks the
selected guests and warns about privileges beyond `VM.Audit`.
Docker live collection reads only its fixed allowlist; it never reads
container environment variables, logs or file contents. Responses are
size/count limited and refused whole when invalid. A failed or incomplete
read remains unknown, not proof of absence.

**Docker socket proxy check.** The own-host default is the exact-path
HAProxy sidecar on an internal Compose network in the
[Docker discovery guide](docs/docker-discovery.md#2-read-only-socket-proxy).
Before live data is read, two tiers probe eleven writes and five broad
reads against nonexistent objects. Writes must return 403 or 405, and broad
reads must return 403. A
writable proxy parks with `docker.proxy-writable`; a broad proxy parks
with `docker.proxy-broad` unless overridden with the password, and keeps
that warning after override. Save is not gated on Test because these
checks fail closed before the first read. These probes are
not proof that every write route is closed; keep the exact allowlist. For other hosts,
the locked-down SSH key is the default, with the exporter also available.

**The image and the service.** The image is distroless and static, runs
as uid 65532 with a read-only root, and both base images are pinned by
digest. The systemd unit runs Map Goblin as its own system account with no
capabilities, a read-only system (`ProtectSystem=strict`), no home
folders, private `/tmp` and devices, a system-call filter, and memory and
task limits.

## Hardening checklist for operators

- Put Map Goblin behind a reverse proxy with HTTPS, and list only that
  proxy's address in `ATLAS_TRUSTED_PROXIES` (not a range). Pass `Host`
  with its port, `X-Forwarded-Proto` and `X-Forwarded-For`
  ([install guide](docs/install.md#reach-it-safely)).
- Give Map Goblin a host name of its own, not a port on a host that runs
  other apps: browsers send a host's cookies to every port on it.
- Use `ATLAS_ALLOW_HTTP=1` only on a network you trust.
- Publish the container port on `127.0.0.1` or a private address, never
  on every address. Docker-published ports skip host firewalls such as
  `ufw`.
- Keep the master key off the data volume, and back it up apart from the
  data ([keep the master key](docs/install.md#keep-the-master-key)).
- Set the read token with `ATLAS_READ_TOKEN_FILE`, not
  `ATLAS_READ_TOKEN`: `docker inspect` and the process environment show
  variables. Rotate it with `sudo ./install.sh --new-read-token` on the
  Linux service.
- Give every source a dedicated, least-privilege credential: never root,
  an admin login or a write right. For live Proxmox collection, use the
  dedicated audit role above. For Docker, follow the
  [Docker discovery guide](docs/docker-discovery.md).
- Keep the image limits (`--read-only`, `--cap-drop ALL`,
  `no-new-privileges`, memory, CPU and process limits) as the examples set
  them.
- Consider `ATLAS_UI_LOCKDOWN=1` once the password is set.
- Use full-disk encryption on the host: removed files are unlinked, not
  overwritten, so their bytes can stay on the disk.

## Known limits

- Map Goblin has not had an outside security review yet. It needs one
  before the first stable release.
- There is one admin account, with no second factor yet.
- A taken-over host that runs Map Goblin can read what Map Goblin can
  read. Least-privilege source credentials limit what that is.
- A removed source keeps its scopes counted against the 64-scope limit
  until the store releases them (about seven days), so near the limit a
  new source or node is refused until then. A removed Proxmox record
  written by a pre-release build that lost its node list reserves the
  whole limit until it is purged. These are capacity refusals, never
  successful reads.
