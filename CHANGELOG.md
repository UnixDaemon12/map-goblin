# Changelog

All notable changes for people who run Map Goblin (the `atlas` program).

## Unreleased

The first public release is not out yet. This is what it will hold so far.

### Added

- **Web UI** (`atlas serve`): first-run setup with a one-time code, sign-in,
  an Account page to change the password, and the Overview, Inventory,
  Impact, Map and Changes pages, each saying what it will show. No
  JavaScript.
- **Map example:** the Map page opens a clearly labeled offline Proxmox
  example, with observed placement, a declared service dependency and a
  read-only impact preview. Unknown or old data is shown as unknown, never
  as "no impact".
- **Share-safe SVG download** of the Map example. The SVG holds only
  random references, coarse kinds and link types, with a fixed
  "sanitized, not anonymous" notice: no names, addresses, scripts or
  links. A private-mode export is refused.
- **`atlas pve-preview`:** one read-only read of a Proxmox node's guests,
  printed as the Map preview with a private local legend. It checks the
  API token's own permissions and warns when the token can do more than
  `VM.Audit` on the guests you chose, or when a chosen guest is missing.
- **`atlas docker-preview`:** one read-only container listing of a Docker
  host, three ways: a locked-down SSH key, a read-only socket proxy, or
  the new Map Goblin Docker exporter. `atlas docker-ssh-key` makes the key
  and prints its `authorized_keys` line.
- **Map Goblin Docker exporter** (`atlas-docker-exporter`): a small
  distroless, non-root container that holds the Docker socket, only lists
  containers, and serves the allowlisted list over TLS with a required
  token and a pinned certificate.
- **`/metrics`** for Uptime Goblin or Prometheus, behind a read token:
  build information and Go runtime numbers for leak checks. A number the
  system does not provide is left out, never shown as 0.
- **Linux installer** (`install.sh`): installs Map Goblin as a locked-down
  systemd service, makes the master key (as an encrypted systemd
  credential where the machine supports it), can set the password on the
  terminal (`--terminal`), makes and rotates the read token
  (`--read-token`, `--new-read-token`), upgrades in place, and uninstalls
  (`--uninstall`, `--purge`).
- **Docker image and Compose example:** distroless, non-root, read-only
  root, all capabilities dropped, and memory, CPU and process limits.
- `atlas passwd`, `atlas setup-code`, `atlas healthcheck` and
  `atlas version`.
- A graph library for the coming sources: merging with evidence, a sealed
  store with a change journal, and impact and path queries. Nothing uses
  it yet.

### Security

- Every route is declared with who may reach it; anything else is one
  plain 404. Apart from sign-in, first-run setup, the health check and two
  static files, every request needs a session or the read token.
- No page, log line or other response ever holds a secret, not even for
  the admin. The log masks secrets at every level.
- A source setting that holds a secret, its address included (a token
  pasted into a host name, say), is refused on save. An address saved
  earlier that holds a known secret is never shown: the source list says
  it is hidden, and its form keeps it when the field is left empty.
- Under lockdown, a connection test that carries a secret or the password
  is refused before Map Goblin contacts the address at all.
- A connection test can no longer make Map Goblin hide arbitrary text in
  its log or pages: only valid secrets are masked, and tests without the
  password can add at most 32 new ones per run.
- Sign-in, the setup code and wrong read tokens are throttled. Every
  form has a CSRF token. Sign-in needs HTTPS unless you allow plain HTTP.
- The master key is kept apart from the data. The read token can never be
  the master key.
- Every source answer is size and count limited, decoded strictly, and
  refused whole when in doubt. Docker discovery keeps only each
  container's name, image, state, published ports, network names and
  Compose project and service.
- Source keys and tokens are read only from files that only their owner
  can read; a FIFO or other special file is refused without hanging.
- A Docker socket proxy is used only after it refuses a set of harmless
  write probes.
- The images ship the licence notices of the vendored Go modules under
  `/licenses`.
- Go 1.27.4 or newer is required, because Go 1.27.3 has a crash in its
  HTTP/1 server.
