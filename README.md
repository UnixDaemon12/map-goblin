# Map Goblin

Map Goblin is a read-only inventory for your homelab. It reads your
Proxmox and Docker hosts, finds what runs where, and shows what breaks if
you reboot something. It never changes a service.

The program is called `atlas`; its settings (`ATLAS_*`), account and
folders use that name. Map Goblin is pre-release software.

## What it does

- Reads Proxmox nodes and guests, and the containers on Docker hosts,
  on a schedule you choose.
- Shows what it found on the Inventory and Map pages, in a web UI with
  no JavaScript. The Overview, Impact ("what depends on this?") and
  Changes pages come next.
- Offers a share-safe SVG download (no names or addresses) of the
  built-in map example.
- Serves Prometheus metrics behind a read token.

Missing, refused or old data is shown as unknown, never as "no impact".

## Requirements

- Docker with Compose, **or** a Linux VM or LXC with systemd (tested on
  Debian 13, amd64).
- 128 MB of memory and port 8485.
- HTTPS through your reverse proxy (or `ATLAS_ALLOW_HTTP=1` on a network
  you trust).
- For each source, a dedicated read-only credential (step 4 of Setup).

## Install

No image is published yet, so both ways build from the source.

**Docker Compose**

1. `git clone https://github.com/UnixDaemon12/map-goblin.git && cd map-goblin`
2. `docker compose up -d --build`

**Linux service (systemd)**

1. `git clone https://github.com/UnixDaemon12/map-goblin.git && cd map-goblin`
2. `sudo ./install.sh`

The installer builds with Go 1.27.4 or newer (or in Docker), and creates a
locked-down service, account and master key. Plain `docker run`, TLS and
backups: [install guide](docs/install.md).

## Setup

1. Read the one-time setup code:
   - Docker Compose: `docker compose exec atlas /atlas setup-code`
   - Linux service: `sudo cat /var/lib/atlas/setup-code`
2. Open Map Goblin on port 8485, enter the code, and choose an admin
   password of 12 characters or more. The code expires after 60 minutes;
   read it again if needed.
3. Back up the master key
   ([keep the master key](docs/install.md#keep-the-master-key)).
4. Open **Sources**, choose **Add a source**, and follow the form:
   - **Proxmox:** a privilege-separated API token with an audit role
     holding only `VM.Audit`, `Sys.Audit` and `Datastore.Audit`
     ([Proxmox steps](docs/configuration.md#ongoing-source-collection)).
   - **Docker:** an SSH forced key, a read-only socket proxy, or the
     small Map Goblin Docker exporter
     ([Docker discovery guide](docs/docker-discovery.md)).
5. Press **Test**, confirm the certificate or host-key fingerprint, then
   **Save**. The Inventory and Map pages fill in after the first read,
   and the source's page shows its status.

## Update

1. Back up the master key.
2. Pull and rebuild:
   - Docker Compose: `git pull && docker compose up -d --build`
   - Linux service: `git pull && sudo ./install.sh`

Settings, key and data stay. Map Goblin never updates itself.

## Uninstall

- Docker Compose: `docker compose down` (add `-v` to delete the data and
  the key).
- Linux service: `sudo ./install.sh --uninstall` (add `--purge` instead
  to delete settings, key and data).

## Help

- Commands and settings: [docs/configuration.md](docs/configuration.md)
- Install, TLS, backups, metrics: [docs/install.md](docs/install.md)
- Security model and reporting a vulnerability: [SECURITY.md](SECURITY.md)
- Changes: [CHANGELOG.md](CHANGELOG.md)

## Licence

GNU Affero General Public License, version 3 or (at your option) any
later version ([LICENSE](LICENSE)). Copyright (C) 2026 UnixDaemon12. The
image carries the licence and the vendored Go module notices under
`/licenses`.
