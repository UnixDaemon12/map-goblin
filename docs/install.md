# Install Atlas

## Delivery policy

Map Goblin's program is called `atlas`, and this guide calls it Atlas.
Its settings (`ATLAS_*`), account and folders use that name too.

Map Goblin ships two ways, and both are supported: Docker, and the
Linux/systemd script `install.sh`. No official image is published yet, so
the steps below build Atlas from the source. Once a stable release is
published, the Docker steps will use the official image's `:latest` tag
by default (`ghcr.io/unixdaemon12/atlas`), and a fixed version or digest
will be an option. Atlas never updates itself: you choose when to
upgrade. Section C lists the platforms that have not been tested yet.

## Choose a delivery path

A few minutes. Atlas only reads: it never changes your systems. After
sign-in, add your Proxmox and Docker sources on the Sources page.

Pick one way to run it:

- **A. Docker Compose**: anywhere Docker Compose runs.
- **B. docker run**: plain Docker.
- **C. Linux service**: a VM or LXC with systemd. One script does it all
  (run in Debian 13 test machines, on amd64 with encrypted credentials
  and an upgrade in place; arm64 credentials and LXC have not run: see
  section C).

## A. Docker Compose

```bash
git clone https://github.com/UnixDaemon12/map-goblin.git && cd map-goblin
docker compose up -d --build
docker compose exec atlas /atlas setup-code
```

`compose.yaml` already sets a read-only root, dropped capabilities and
limits. Set `ATLAS_TRUSTED_PROXIES` there to your reverse proxy's address
(see "Reach it safely").

## B. docker run

```bash
git clone https://github.com/UnixDaemon12/map-goblin.git && cd map-goblin
docker build -t atlas:local .
docker run -d --name atlas --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --memory 128m --cpus 0.5 --pids-limit 64 --tmpfs /tmp:size=8m,mode=1777 \
  -e GOMEMLIMIT=100MiB -e ATLAS_TRUSTED_PROXIES=192.0.2.10 \
  -p 127.0.0.1:8485:8485 \
  -v atlas-data:/data -v atlas-keys:/keys atlas:local
docker exec atlas /atlas setup-code
```

Replace `192.0.2.10` with your reverse proxy's address. The two volumes
keep the data and the master key apart.

## C. Linux service

**Tested:** `install.sh` passed on Debian 13 amd64 with encrypted
credentials: install, the systemd hardening, the health check, the setup
flow, an upgrade in place, sign-in, the Map and the SVG download. It also
passed on Debian 13 arm64 with the file fallback (no encrypted
credentials).

**Not tested yet:** arm64 with encrypted credentials; LXC, where the
unit's namespacing may not be allowed; and the installer's own Go and
Docker build paths on a real machine.

**Architectures:** the image is built for linux/amd64 and linux/arm64;
`install.sh` builds for whatever architecture the machine has. CI
compiles and vets the shipped configuration (`CGO_ENABLED=0`) for amd64,
arm64, 32-bit ARM as ARMv6 and ARMv7 (`GOARM=6` and `7`) and 386, and
runs the tests on amd64 only. A native build on 32-bit ARM uses the Go
toolchain's default `GOARM`, or `GOARM` if set. Give it after `sudo`,
as for `TMPDIR` below: `sudo GOARM=6 ./install.sh` reaches the build,
while a `GOARM` set or exported before `sudo` is dropped by sudo's
`env_reset`. The build in Docker (when there is no Go
1.27.4 or newer) ignores `GOARM`: the script passes only `CGO_ENABLED`,
`GOFLAGS` and `GOCACHE` into the container. Either way the script's run
check refuses a binary that does not run on the host. For
any other `GOARM` (5) or architecture (riscv64, for one), CI neither
vets nor tests what the script builds.

**Go 1.27.4 or newer:** Go 1.27.3 has GO-2026-6859, a crash in the
HTTP/1 server, and Atlas serves HTTP, so `go.mod` asks for 1.27.4. The
script uses the Go it finds only when that Go is 1.27.4 or newer (asked
with `GOTOOLCHAIN=local`, so it never fetches a newer one); otherwise it
builds in the Dockerfile's Go image, pinned to the digest of Go
1.27.4's, and with neither it stops before it changes anything. A
development build of Go is not taken: build Atlas with it yourself and
pass `--binary`.

On the machine that will run Atlas, with Go 1.27.4 or newer, or Docker,
to build it:

```bash
git clone https://github.com/UnixDaemon12/map-goblin.git && cd map-goblin
sudo ./install.sh
```

It installs Atlas as its own locked-down service, makes the master key,
asks how browsers will reach Atlas, and prints the address and how to read
the setup code. Prefer to choose the admin password here instead?
`sudo ./install.sh --terminal` asks for it before anything is installed,
so browser setup never opens.

With `--terminal`, the script (as root) reads the password and hands it
to `atlas passwd`. You get up to 3 tries. If no password is set, nothing
is installed or changed, and nothing starts. The details follow.

### Details: how `--terminal` handles the password

- The script itself (as root) reads the password from the terminal,
  twice and with echo off, and hands it to `atlas passwd` on a pipe.
- `atlas passwd` runs as the `atlas` user (`runuser`, or `setpriv`) in a
  session of its own (`setsid`), with its input and output going to the
  script, so no process of the `atlas` user ever holds your terminal.
- What `atlas passwd` says reaches your terminal as printable ASCII, tab
  and newline only, so no escape sequence from it, 7-bit or 8-bit,
  reaches your terminal.
- `atlas passwd` gets only the data folder and a system `PATH` from the
  environment (the script empties the environment, but for `PATH`,
  before it switches to the `atlas` user, so no process of that user
  gets yours), and none of the script's other open files from 3 to 9
  (`sudo` closes any others you had open).
- No prompt has a time limit, even with `TMOUT` set.
- The password never appears in a command line, the environment or a
  file, nor in a trace: not with `bash -x`, not with allexport, not when
  a variable of the same name was exported before the run, not with a
  DEBUG trap or an ERR trap set in a `BASH_ENV` file.
- The script also removes, at its start, any function or alias root's
  environment brought in (an exported function would otherwise run in
  place of a builtin the password passes through), and turns printf,
  read, test, shopt and `[` back on. It then turns bash's glob options
  off (globasciiranges on) and unsets `GLOBIGNORE`, so a glob option
  from `BASHOPTS` (bash 4.1 and later) or set by a `BASH_ENV` file, such
  as nocaseglob, failglob or dotglob, no longer changes which files its
  patterns match, and turns noclobber and keyword (`set -C`, `set -k`,
  also from `SHELLOPTS`) off, which stopped a run part way.
- That is no defence against everything a `BASH_ENV` file can do, since
  it runs as root before the script's first line: run the script with
  `sudo` and its default `env_reset`, as shown, not from a root shell
  whose environment holds `BASH_ENV` or exported functions.

### Details: tries, stops and signals

- You get up to 3 tries: two entries that differ, an empty password, or
  one `atlas passwd` refuses (it says why) each use one.
- If no password is set (three failed tries; Ctrl-C, `Ctrl-\`, a SIGTERM
  or a SIGHUP; or the end of the terminal's input), the script stops
  with an error (exit 1, or 129, 130, 131 or 143 after a SIGHUP, Ctrl-C,
  `Ctrl-\` or a SIGTERM), with your terminal's echo back on, before the
  program, the settings, the keys or the service are installed or
  changed (only the `atlas` account and its folders may have been made),
  and nothing starts. A SIGHUP at a prompt (the terminal hung up) ends
  it with 129 and no message. Run it again with `--terminal`, or with
  `--gui` to use the setup code in the browser. (On a re-run over an
  earlier install that still has no password, that earlier service is
  left exactly as it was: its program, settings and keys unchanged, not
  restarted.)

### Details: what `--terminal` needs

- `--terminal` needs `setsid` with `-w` (util-linux 2.24 or newer) and
  `runuser` or `setpriv`.
- When `--terminal` is given on the command line, the script checks them
  first, before anything is built, installed or changed, on a first
  install and on an upgrade; without them it stops and says what to
  install.
- A first install asks its questions before anything is built or
  changed, so answering "here" where they are missing gets the reason
  and the question again before the `atlas` account is made.
- The reverse proxy's address is asked again when it holds anything but
  letters, digits, `.`, `:`, `/`, `,`, `%`, `_`, `-` and blanks (quotes,
  say).
- On an upgrade, if `atlas passwd` cannot run as the `atlas` user (exit
  126: a `noexec` mount, or its permissions), the script says so and
  that the old password still works.

### Details: when you stop it, and upgrades

- Ctrl-C, `Ctrl-\`, a SIGTERM or a SIGHUP while `atlas passwd` runs
  takes effect once it ends: the script shows what `atlas passwd` said,
  then stops the same way and says whether the password was saved.
- `atlas passwd` runs in a session of its own, so your terminal's Ctrl-C
  never reaches it; if it ever hangs there, stop it from another
  terminal with `sudo pkill -u atlas -f 'atlas passwd'`.
- On an upgrade of an install that already has a password, `--terminal`
  asks after Atlas restarts; if that step fails or is stopped, the old
  password still works, unless `atlas passwd` said it saved a new one.
- `--terminal` keeps a taken-over Atlas service away from your terminal,
  but not necessarily from the new password: `atlas passwd` runs as the
  `atlas` user, as the service does. If the service may have been taken
  over, clean or rebuild it before you set the password.

### Details: the temporary folder (`TMPDIR`)

- The script runs the new program from its temporary folder (to check
  it, and for the password step). If that folder does not allow running
  programs (`noexec`, as `/tmp` is on some systems), or the `atlas` user
  cannot reach it, the script says so and stops before anything is
  installed. Run it again with `TMPDIR` given after `sudo`, for example
  `sudo TMPDIR=/var/tmp ./install.sh --terminal`. A `TMPDIR` set or
  exported before `sudo` (`TMPDIR=/var/tmp sudo ./install.sh`) is
  dropped by sudo.
- Use a folder that allows running programs, is owned by root and that
  other users cannot write to (or a sticky one, like `/var/tmp`). With
  `--terminal`, the `atlas` user must also be able to reach it. A folder
  another user can write would let that user swap the program root is
  about to install.
- `TMPDIR` must also be a full path (it starts with `/`) with no `:` and
  no line break, as the build needs it: the build runs from the
  repository's folder, Go refuses a relative `GOCACHE` or `GOPATH`, and
  `GOPATH` and Docker's `-v "$tmp:/out"` split at a `:` (a line break
  would split the messages that name the folder). On any other an
  install stops before it changes anything; `--uninstall` and `--purge`
  do not check it, but still make the folder (and remove it), so a
  `TMPDIR` they run with must name a folder that exists.
- Blanks and `//`, `.` or `..` parts are fine: the check that systemd
  can hand Atlas an encrypted key does not use `TMPDIR`, but a folder of
  its own in `/run` (`mktemp -d /run/atlas-probe.XXXXXXXXXX`, 0700),
  removed as soon as the check is done. When that folder cannot be made
  (a full or read-only `/run`), the run stops before it changes anything
  and shows `mktemp`'s error, rather than take it for systemd failing
  and keep the keys as files.
- Each probe first removes folders an earlier run left in `/run`
  (`atlas-probe.*`, owned by root, last changed more than 10 minutes
  ago) with `rmdir`, which removes only an empty folder, never a file, a
  link or what a link names; a fresher one may be another run's, going
  on at the same moment, and stays.

### Details: where the script is run from

- The messages that say to run the script again name it by its full
  path, quoted for a shell, so they work as given from any folder while
  `install.sh` keeps the execute bit it has in the repository (on a copy
  without it, put `bash` before the path).
- An install stops, before it changes anything, when the `packaging`
  folder is not beside the script; `--uninstall` and `--purge` need
  none, and work from a copy of `install.sh` alone.
- The script finds its own folder with `CDPATH` unset, so a `CDPATH` in
  the caller's environment never sends it to another folder of the same
  name (with `bash sub/install.sh`, another `sub/`).
- A relative folder is entered as `./` and its name, so a repository in
  a folder named `-` works.
- A line break in the path the script is run by, or in its folder's path
  (through a link), stops it before anything else, and so does, for an
  install, a `:` in its folder's path (Docker's `-v "$HERE:/src:ro"`
  splits there, so it stops with or without `--binary`); nothing is
  changed in either case.

`--read-token` also makes a read token for `/metrics` (see "Metrics for
Uptime Goblin or Prometheus"); `--new-read-token` replaces it.

**Requirements** beyond systemd: where systemd can hand encrypted
credentials to Atlas (systemd 251 or newer, with `systemd-creds`, and
the script's own check passes: a test credential handed to a service;
where that fails, the script says that systemd here could not hand a test
credential to a service, as in many containers such as LXC, and keeps the
master key as a file), the script needs `sha256sum` (coreutils)
to compare a key file left in `/etc/atlas/secrets` with its credential;
without it, the script stops before it changes anything. `--terminal`
needs `setsid` with `-w` (util-linux 2.24 or newer) and `runuser` or
`setpriv`, not `sha256sum`.

**The settings file** (`/etc/atlas/atlas.env`) must be written in plain
forms: each setting on a line of its own as `NAME=value`, with quotes, if
any, only around the whole value, and no backslash outside single quotes.
The script reads it the way systemd does only in those forms, so on any
other it stops before it changes anything and names the line: a
backslash (systemd reads it as an escape, or at the end of a line as a
line that goes on), a comment that ends in a backslash (before systemd
254 it goes on to the next line), a quote left open or opened again (a
value over several lines), a value that goes on after its closing quote,
a carriage return inside a line, a NUL, or a line that starts with `=`.
Each could hide a line from the script, or show it one systemd does not
see. With encrypted credentials it also stops on a credential in
`/etc/atlas/credentials` that is a link to nothing, or not a regular
file (an unmounted disk, say), rather than make a new key in its place.

**Tested without a machine:** an automated test suite runs the whole
script on every change, with its system paths moved under a test folder
and every system command it calls stood in for, so it needs no root,
network or real system. The script also passes `shellcheck` and
`bash -n`.

Settings are in `/etc/atlas/atlas.env`; after a change,
`sudo systemctl restart atlas`. The script uses the `atlas` account, new
or existing, only when no other group or account shares its group ID or
user ID and no other account is in its group. An existing one must also
be a system account (user ID 1 to `SYS_UID_MAX` in `/etc/login.defs`:
the last line that sets it; without one, `UID_MIN` - 1 when the last
`UID_MIN` line is at most 1000, else 999; a value in the line read other
than plain decimal digits, a leading 0 or a comment after the number
among them, stops the run before it changes anything) with no login shell,
and `--purge` removes the account
only when the script created it.

## First sign-in

1. Read the one-time setup code. Atlas keeps it in `setup-code` in its data
   folder (mode 0600), and `atlas setup-code` prints it, run as Atlas's
   user or root:
   - Docker Compose: `docker compose exec atlas /atlas setup-code`
   - docker run: `docker exec atlas /atlas setup-code`
   - Linux service: `sudo cat /var/lib/atlas/setup-code`, or
     `sudo -u atlas env ATLAS_DATA_DIR=/var/lib/atlas /usr/local/bin/atlas setup-code`
2. Open Atlas: `http://127.0.0.1:8485`, or the address you publish it at.
3. Enter the code and choose an admin password of 12 characters or more.

Only someone who can read Atlas's files (its own user, or root) can finish
setup. The code is never written to the log: the log says only where the
file is. A new code replaces it 60 minutes after it was written, so read it
again if it has expired. Once a password is set, the file is removed and
`/setup` no longer exists. `atlas setup-code` refuses a file that other
users or its group could reach, and one that is not a plain file.

The code works only while Atlas runs. A clean stop (SIGINT, SIGTERM or
SIGHUP; `systemctl stop` and `docker stop` send SIGTERM) removes the file,
and the next start writes a new code. An Atlas started with SIGHUP ignored
(`nohup atlas serve &`) keeps ignoring it, so closing the terminal does not
stop it. A file left by SIGKILL, SIGQUIT
(Go's goroutine dump) or a crash holds a dead code; `atlas setup-code`
says on standard error that the code works only while Atlas runs.

## Set or reset the password: `atlas passwd`

It reads the password from the terminal with echo off, or from standard
input.

```bash
# Docker Compose
docker compose exec atlas /atlas passwd
# docker run
docker exec -it atlas /atlas passwd
# Linux service, as the atlas user
sudo runuser -u atlas -- env ATLAS_DATA_DIR=/var/lib/atlas /usr/local/bin/atlas passwd
```

For the Linux service, `sudo ./install.sh --terminal` from your copy of
the repository also resets it. It installs the program again, restarts
Atlas, then asks as in section C, so no process of the `atlas` user holds
your terminal. The `runuser` line above runs `atlas passwd` as the `atlas`
user on your terminal. Avoid it if you suspect the running service has
been taken over: a process of the same user could reach your terminal
through it where the kernel lets one user's processes trace each other.
`--terminal` keeps such a service away from your terminal, but not
necessarily from the new password, since `atlas passwd` still runs as
the `atlas` user: if the service may have been taken over, clean or
rebuild it before you set the password, either way.

With `ATLAS_UI_LOCKDOWN=1`, this is the only way to change the password.
Set before the first sign-in, it closes browser setup for good, and it
removes a setup code file left in that data folder.

Run it as Atlas's own user, as above. A password file Atlas cannot read
(for example one root wrote, owned by root with mode 0600) is not ignored:
Atlas refuses sign-in and setup, and logs why, until the file belongs to
Atlas's user (`sudo chown atlas: /var/lib/atlas/admin.json`) or the password
is set again as that user. That way a reset never leaves the old password
working.

## Reach it safely

- **Behind a reverse proxy (recommended):** HTTPS at the proxy, and
  `ATLAS_TRUSTED_PROXIES` set to the proxy's address as Atlas sees it, so
  its `X-Forwarded-*` headers are believed. Name that one address, not a
  range: every address listed can claim to be any client (a range wider
  than /24 for IPv4 or /64 for IPv6 gives a warning at start). The proxy
  must pass the Host header as the browser sent it, port included, and the
  scheme and the client's address:

  ```nginx
  proxy_set_header Host $http_host;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  ```

  `$http_host` keeps the port the browser used. `$host` drops it, and
  behind nginx on any port other than the default one (443 for HTTPS),
  every POST, sign-in included, then fails with 403 ("The form expired or
  came from another site"). Caddy (`reverse_proxy`) and Traefik pass all
  three by default. Nginx Proxy Manager's defaults use `$host`, so they
  work on the default port only (from its known configuration; not tried
  with it). The same three lines are in `compose.yaml` and
  `packaging/atlas.env`. Without `X-Forwarded-For`, a client can choose the address its
  sign-in attempts count against, or every client shares the proxy's, so
  one person's wrong passwords lock everyone out; Atlas logs a warning,
  once per run, when a listed proxy sends a request without it. A proxy on
  the same machine must send `X-Forwarded-For` or be listed in
  `ATLAS_TRUSTED_PROXIES`. nginx's bare `proxy_pass` sends neither: then
  Atlas cannot tell its clients from a browser on the machine, and they
  all count as "this machine" (plain HTTP allowed, one shared sign-in
  limit). Atlas logs a warning the first time someone signs in over plain
  HTTP as this machine. Once 127.0.0.1 is listed as the proxy, plain HTTP
  straight from 127.0.0.1 counts as coming through it too, so a browser on
  the machine then needs HTTPS or `ATLAS_ALLOW_HTTP`.
- **HTTPS directly:** set `ATLAS_TLS_CERT_FILE` and `ATLAS_TLS_KEY_FILE` to
  the full paths of files Atlas can read. Atlas refuses to start with a key
  file other users can read or write (`chmod o-rwx` it; 0600 or 0640 with
  Atlas's group), and warns about one a group Atlas is not in can read. A
  renewed key with such a mode is not used: the old certificate stays, and
  the log says why.
- **Plain HTTP:** `ATLAS_ALLOW_HTTP=1`, only on a network you trust; Atlas
  shows a warning banner.

Through Docker's port mapping your browser is never "this machine", so
sign-in needs one of the three. Give Atlas a host name of its own, not a
port on a host that runs other apps: browsers send a host's cookies to every
port on it.

## Metrics for Uptime Goblin or Prometheus

`/metrics` answers a read token, sent as a bearer token. For the Linux
service, `sudo ./install.sh --read-token` makes one (32 random bytes as 64
hex characters), keeps it like the master key (an encrypted credential, or
`/etc/atlas/secrets/read_token`), points `ATLAS_READ_TOKEN_FILE` at it, and
prints how to read it, never the token itself; a run without the option
keeps it. Elsewhere, put a random token (`openssl rand -hex 32`) in a file
only Atlas can read and set `ATLAS_READ_TOKEN_FILE` to it; `compose.yaml`
shows where. The token must have 24 characters or more, at least 8 of them
different, or Atlas does not start. A set `ATLAS_READ_TOKEN_FILE` that holds
nothing stops the start too. `ATLAS_READ_TOKEN` (the token in the
environment) still works, with a warning: `docker inspect` and anyone who
can read Atlas's environment see it.

The token is taken only over HTTPS (directly or through a listed reverse
proxy), from this machine, or with `ATLAS_ALLOW_HTTP=1`. A scraper that
reaches Atlas over plain HTTP from another machine (Prometheus or Uptime Goblin on
the LAN, or in another container) gets 403 unless `ATLAS_ALLOW_HTTP=1` is
set, and that sends the token in clear on the network: prefer HTTPS. After
5 wrong tokens from one address in 15 minutes (or 50 from all addresses),
Atlas answers 429 until the window passes; its `Retry-After` header gives
the seconds until that address gets in again, never fewer if nothing else
is counted meanwhile (also when the address's 30-day exemption from the
50-from-all limit, below, runs out during the wait, or before the wait
rounded up to a whole minute ends: the seconds are then those without
the exemption, so a retry when they end gets in). That counter
is apart from sign-in's, so a scraper with a stale token never locks
anyone out of signing in. The right token takes back only its own count. Until Atlas
restarts, it also keeps its own address (the exact address, not its /64)
clear of the 50-from-all limit, and has that address counted by its own
wrong tokens only. It never clears wrong tokens already counted against
its address, which may be a neighbour's: every host in one IPv6 /64, or
behind one NAT address, counts as one address. A neighbour that guesses
therefore gets 5 tries per 15 minutes, and cannot lock out a scraper in
its /64 that has sent the right token since Atlas started. Three cases
are left. A scraper that shares the neighbour's exact address (one NAT
address, a reverse proxy not listed in `ATLAS_TRUSTED_PROXIES`, or a
listed proxy that sends no `X-Forwarded-For`, so every client is the
proxy's one address) gets 429 for as long as the neighbour keeps sending
wrong tokens. Until the scraper's address has sent the right token since
Atlas started (after a restart, or when the scraper's address changes: an
IPv6 temporary address, a recreated container, DHCP), it is counted with
its /64, so a neighbour that keeps that count full keeps it out too. And
in that same time the 50-from-all limit applies to it as well, so anyone
who keeps that count full from 10 or more addresses, on any network,
keeps it out. A scraper whose token was wrong 5 times waits out the window
once its token is fixed.
Wrong tokens are logged by address, once per 15 minutes, never the token.

To replace the read token (Linux service), run the script with
`--new-read-token`:

```bash
sudo ./install.sh --new-read-token
```

It makes a new token (32 random bytes as 64 hex characters) whatever is
kept now, and stores it as `--read-token` does (an encrypted credential
where systemd can hand one to Atlas, else
`/etc/atlas/secrets/read_token`). It removes every other copy of the old
token that it keeps: a `read_token` file an older systemd left in
`/etc/atlas/secrets` beside the credential is removed, never moved into
the credential. It does not look for other names of the old token's
file: a hard link made to it elsewhere (which `ATLAS_READ_TOKEN_FILE` may
name; the line then names the script's file) keeps the old token, which
stops working when Atlas restarts; remove it by hand. It
keeps `ATLAS_READ_TOKEN_FILE` pointing at the new token, never prints it
(not even with `bash -x`), and restarts Atlas. The old token stops
working with that restart, since Atlas reads the token at start, and the
script says so only once the restart has run. If the run stops after the
new token is made but before the restart, it says on its way out that
the old read token still works until Atlas restarts
(`sudo systemctl restart atlas`). There is no such note after the stop
for one secret in both roles that keeps the token line, since Atlas
refuses to start with those settings. `--read-token` and `--new-read-token`
read `ATLAS_READ_TOKEN_FILE` the way systemd does: blanks and quotes are
not part of the value, and the last line wins. A value other than the
script's own (`read_token`; `/etc/atlas/secrets/read_token` by any
path, such as `//`, `/./`, a link or a hard link to it; or, with
credentials, `/run/credentials/atlas.service/read_token` by any
spelling: each is then written in the script's own form) stops
them before any token is made, in any of the plain forms (a settings
file in another form stops the run earlier, see "The settings file"):
remove that line, or run without the option. With credentials, a token
file that the line names by another path stays a file, and
`--read-token` keeps it, with the line as it was. The refusal shows the value
only when it is a full path where something is there (a token pasted in
place of a path can start with `/` too); otherwise it says the file
`ATLAS_READ_TOKEN_FILE` names does not exist. One secret in both roles
stops every run, before any change and whatever the options:
`ATLAS_MASTER_KEY_FILE` naming the read token the script keeps
(`read_token` with credentials, or its file), `ATLAS_READ_TOKEN_FILE`
naming the master key it keeps (`master_key` with credentials, or its
file), or both naming one file or one credential. A file counts by any
path the script can follow (a path through `/proc` or `/dev/fd` is
refused, below), also before the run makes it (a `//`, `.` or `..` part,
or a link made ahead to it or to a folder on its way), and a credential
by its name or by its path in `/run/credentials/atlas.service`, or,
while Atlas runs with it, by any full path that is that file now
(another mount's view of the folder); with Atlas stopped, such a view is
caught only by Atlas at start. The
master key and the read token the script keeps must also be two files
(two credentials), whatever the settings name: a link or a hard link
that makes them one, there when the run starts, stops every run before
any change, since `--new-read-token` replaces the read token in its
place and would replace the master key with it. With key files, a new
key file is made by `mktemp` in `/etc/atlas/secrets` under a name of its
own (`.read_token.atlas-new.` or `.master_key.atlas-new.` and 10 random
letters and digits), which refuses whatever is already at that name, a
link, a FIFO or a device included, and it is written, and renamed into
place, only while that name is still a regular file and no link (checked
before and after the write); else the run stops, with the key in place
as it was (only root can change anything in that folder; a FIFO put
there by root between the check and the write would still hold the run
up). What a stopped run can leave for the key being stored goes first,
and nothing else: anything but a folder at that key's
`.read_token.atlas-new.` or `.master_key.atlas-new.` followed by exactly
10 letters or digits (a link itself, never what it names; a folder there
stays), each named on standard error
("Removed PATH: a run of this script that stopped before it stored the
key NAME left it there."). This clean-up touches nothing else in
`/etc/atlas/secrets`: a copy you keep beside a key under any other name,
such as `.master_key.2026-11-13`, `.master_key.backup2026`,
`.master_key.new` or `.read_token.2026-11-13`, stays, also in the run
that makes a new master key and with `--new-read-token`.
That holds under bash's default glob options, which the script restores
at its start: with nocaseglob from your environment, a copy
at `.MASTER_KEY.ATLAS-NEW.` and 10 characters would have matched.
Two kinds of file that older versions of the script left after a
stopped run are no longer removed either, and each may hold a key or the
read token: a `.read_token.new` or `.master_key.new`, and a
`.read_token.` or `.master_key.` followed by 10 random letters and
digits (mode 0600). Remove them by hand once you have checked that one is not a
copy you keep, which can have the same shape (`.master_key.new`,
`.master_key.backup2026`). The
check of one secret in both roles runs again once the keys are there, before the service is
installed and Atlas restarts, for what only a file that is there shows
(a bind mount, a hard link, a file system that ignores case); a stop
there comes after the program and keys are in place. Atlas reads the
settings at its next start, so the stop says what the settings as left
do. When the run's own `ATLAS_READ_TOKEN_FILE` line (from `--read-token`
or `--new-read-token`) is what put one secret in both roles, it is put
back as it was. When `ATLAS_MASTER_KEY_FILE` names the read token, the
line stays (Atlas then refuses to start, rather than load the token as
its master key), and the stop says which line to fix before Atlas next
starts. A full path for either setting through `/proc` or `/dev/fd`, as
written or by a link, stops the run before any change: Atlas never
needs one, and what it names depends on the process that opens it. So
does a full path that, once its links are followed, is longer than the
system lets one path be (4096 bytes on Linux), however short it is as
written: Atlas refuses it as one it cannot check, whatever it leads to,
and the script cannot follow it either. Two other full paths
Atlas refuses as ones it cannot check go through the script, and Atlas
refuses them at start: one through a folder the `atlas` account may not
search (the script runs as root), and one with a part longer than a file
name can be (255 bytes) in a folder that is there.
Atlas itself also refuses, at start, an `ATLAS_MASTER_KEY_FILE` or
`ATLAS_READ_TOKEN_FILE` full path under `/proc/` or `/dev/fd/`, as
written or once its links are followed (`/dev/stdin`, a link to
`/proc`), and it
compares the two secrets as files and by content,
so it also catches a copy of one secret in the other's file, which the
script does not: the script's check compares files, not what they hold.
The read token is handed to every scraper, so it must never be the
master key, and replacing one would replace the other: give each its own
file, or remove the line. Where the token is a credential, systemd loads a drop-in
that hands the new one to Atlas before the setting names it and before
the old file goes, so a run that stops half-way leaves Atlas able to
start with the token its setting names (as does a first `--read-token`). Old copies
are unlinked, not overwritten (see the note on residue under "Keep the
master key"). Read the new token as the summary says and give it to Uptime Goblin
or Prometheus right away: a scraper still sending the old one gets 401,
then 429 after 5 tries until the 15-minute window passes. `--read-token`
keeps its meaning: it makes a token only when none is kept. If the kept
token is gone and you run the script without either option, it stops,
before it changes anything, and says so, because Atlas could not start
without the token its setting names (a first install whose settings file
already names it stops the same way). Make a new one with `--read-token`, or remove the
`ATLAS_READ_TOKEN_FILE` line from `/etc/atlas/atlas.env` to turn
`/metrics` off.

## Sessions

A browser session ends after `ATLAS_SESSION_IDLE` unused (default `7d`) or
`ATLAS_SESSION_MAX_AGE` after sign-in (default `30d`), whichever comes
first, and when Atlas restarts. Both take a Go duration (`30m`, `12h`) or
whole days (`7d`): the idle time from `5m` to `30d`, the maximum age from
`1h` to `90d` and at least the idle time (with only a maximum age under
`7d` set, the idle time follows it). Anything else stops the start
with a message naming the setting. Shorter is safer on a shared or
wall-mounted screen.

## Logs

`ATLAS_LOG_LEVEL` is `off`, `error`, `warning` (or `warn`), `info` (the
default), `debug` or `trace`; anything else stops the start. `trace` adds
one line per request (method, route, status, time, client). Every level is
redacted, and so are the errors Atlas prints when it cannot start. While no
admin exists, the line that says where the setup code file is prints
whatever the level; the code itself is never logged.

## Keep the master key

The master key will seal the settings you save in the browser. It lives
apart from the data: the `atlas-keys` volume in Docker, or an encrypted
systemd credential (or a file only root and Atlas can read) for the
service. Atlas refuses a key file other users can read or write, one a
group Atlas is not in can read or write, one inside the data folder
(links followed), and one with more than one hard link (another name for
it could be in the data folder: keep only the name outside the data
folder, remove every name for it inside the data folder or wherever it
was linked from, and make a second copy only by copying, never with `ln`,
and never into the data folder). A bind mount into a container from
inside the data folder's source is not detected, whether of the key file
or of a folder that holds it, so the key's source on the host, file or
folder, must not be inside the data folder's source (never mount
`./data/keys` as the keys folder when `./data` is the data folder). One
only its owner and Atlas's
group can reach (for example 0400, 0440 or 0640) is accepted. Never
replace a key in use. Nothing is sealed with it yet, so nothing can be
lost yet.

Back it up apart from the data:

Every backup command below makes the copy with `umask 077`, so it is
readable by you alone from the moment it exists (a plain `> file` would use
your shell's umask, often 0644):

- **Docker:** copy `master.key` out of the `atlas-keys` volume (or keep the
  Docker secret file) somewhere offline, readable by you alone.
- **Linux service with an encrypted credential:** the `.cred` file in
  `/etc/atlas/credentials` only decrypts on this machine (and, with a TPM,
  only while its Secure Boot state holds), so copying it is no backup. Save
  the key itself, offline:
  `(umask 077; sudo systemd-creds decrypt --name=master_key /etc/atlas/credentials/master_key.cred - > master_key.backup)`.
  To restore on a new machine, put that file at
  `/etc/atlas/secrets/master_key` (owned by root, mode 0600; the file
  itself, not a link: where systemd can encrypt credentials, the script
  stops on a link there and asks for the file) before running
  `install.sh`: where systemd can hand credentials to services, the script
  turns it into an encrypted credential; where it cannot, give it to
  Atlas's group after the install
  (`sudo chgrp atlas /etc/atlas/secrets/master_key && sudo chmod 0640 /etc/atlas/secrets/master_key`).
  (Not tested on a machine yet.)
- **Linux service with a file:**
  `(umask 077; sudo cat /etc/atlas/secrets/master_key > master_key.backup)`.

(These backup commands have not been tested on a machine yet.)

When `install.sh` moves key files into encrypted credentials, it encrypts
every key first. Only then do the credentials take their place, the
service's drop-in is written to name them, systemd reloads it, and the
files are removed. If `systemd-creds` cannot encrypt one of them, the
script stops with a message and removes nothing: the files, and the
drop-in naming them, stay as they were, and the next run moves them. A
run that stops after the move leaves systemd with a drop-in that names
only files that exist.

On every run, once systemd has reloaded the drop-in, the script also
checks `/etc/atlas/secrets` for a `master_key` or `read_token` file beside
a credential of the same name. Such a file can be left by a run that
stopped half-way through a move, or put there by hand. A file that holds
the same key as the credential is removed, and the script says so. A
file that holds a different key, or one the script cannot compare with
the credential (`systemd-creds` cannot decrypt it, or `sha256sum`
fails), is kept, with a warning on standard error that says which, and
the summary says what remains there: Atlas uses the credential. A link
there, or anything else that is not a regular file, is kept with a
warning and a summary line too. Remove the file if it is an old copy. To
use it instead (a key restored from a backup onto a machine that already
has a credential), put the file itself in place of a link, remove the
credential (for example `/etc/atlas/credentials/master_key.cred`) and run
the script again: it moves the file into a new credential. The settings
sealed with the credential's key are then lost. A file that
`ATLAS_MASTER_KEY_FILE` or `ATLAS_READ_TOKEN_FILE` in
`/etc/atlas/atlas.env` names is left alone, by whatever path it is named.
The script reads those two settings as Atlas does: a full path names a
file, and a name without a `/` names a systemd credential, which the
drop-in hands over only where systemd can encrypt keys (`master_key`,
`read_token`, or another credential in `/etc/atlas/credentials` whose name
is 1 to 40 of `a-z`, `0-9` and `_`: the drop-in skips any other). For
the check of one secret in both roles and the master key's warning, a
full path to one in `/run/credentials/atlas.service`, the folder systemd
hands them in, names the same credential (`ATLAS_MASTER_KEY_FILE` naming
`master_key` there is the script's own key, with no warning). Atlas
refuses any other value, so a relative path, `.` or `..`, or a name no
such credential has (any name on a machine without credentials, but for
`ATLAS_READ_TOKEN_FILE=read_token`, which the script rewrites to the token
file), stops the run before it changes anything. So does
`ATLAS_READ_TOKEN_FILE=read_token` (or `/etc/atlas/secrets/read_token`
however written, or, with credentials,
`/run/credentials/atlas.service/read_token` however written) when there
is no read token for it to name and the run makes
none (in the pre-flight, and again for a token that goes during the
run), so does a full path for either setting that goes through `/proc`
or `/dev/fd`, or that, once its links are followed, is longer than the
system lets one path be, and so does one secret in both roles (see "Metrics for
Uptime Goblin or Prometheus"). No message of the script shows a value unless it is a full
path where something is there (`[ -e ]` or `[ -L ]`): any other could be a
key or a token pasted in place of a path (base64 can start with `/`), and
is named by its setting instead.
The script compares the file with the credential by their SHA-256
digests, untraced, so the key never prints, not even with `bash -x`;
with credentials it needs `sha256sum` for that and stops, before it
changes anything, without it.

The script reads these settings in `/etc/atlas/atlas.env` as systemd
does: blanks around the name, the `=` and the
value, and quotes around the value, are not part of it; `#` and `;` lines
are comments; the last line wins. When it writes a setting, it leaves one
line for that name (a commented example stays). A `read_token` file that
`ATLAS_READ_TOKEN_FILE` names as `/etc/atlas/secrets/read_token`, quoted
or spaced however, moves into the credential, and the setting is
rewritten to name the credential before the file goes. A file the
setting names by another path (a link, `//`) stays a file, with a
message, and the summary says it is not encrypted; `--read-token` then
keeps that token and the line as they are. With encrypted
credentials, a `master_key` or `read_token` in `/etc/atlas/secrets` that
is a link (or not a regular file), with no credential of its name yet,
stops the run before anything changes: put the file itself in the link's
place, then run again. When systemd first becomes able to
encrypt keys and `ATLAS_MASTER_KEY_FILE` names
`/etc/atlas/secrets/master_key` itself, the script leaves that file as
the key and makes no other one: the setting overrides the drop-in, so it
is the key Atlas loads. The summary says it is not encrypted; remove the
line and run the script again to encrypt that same key. With
credentials, `ATLAS_MASTER_KEY_FILE=master_key` names the script's own
key (the one the drop-in hands over), with no warning. When
`ATLAS_MASTER_KEY_FILE` names another file, or another credential (named
by its setting, not its value), the summary says Atlas loads it, and the
warning says that removing the line switches Atlas to
the script's key, so settings sealed with the named key would no longer
open (unless the two are the same key). A full path where nothing is
there is not shown: the warning says it names a file that does not exist,
so Atlas does not use the script's key, and the summary names the
setting. To keep the named key instead,
with credentials: put it at `/etc/atlas/secrets/master_key`, remove
`/etc/atlas/credentials/master_key.cred` and that line, and run the
script again; with key files: put it in place of
`/etc/atlas/secrets/master_key` (keep a copy of that one), remove the
line and run again.

When `install.sh` moves a key file into an encrypted credential, removes a
key file left beside a credential, or replaces the read token
(`--new-read-token`), and when `--purge` removes `/etc/atlas`, the old
files are unlinked, not overwritten: their bytes may stay in free space
on the disk until something reuses it.
Overwriting would not help reliably on SSDs or copy-on-write and journaling
file systems either. Full-disk encryption is the answer to that residue.

## Upgrade

- **Docker Compose:** `git pull && docker compose up -d --build`.
- **docker run:** `git pull`, build again, then `docker rm -f atlas` and
  run the same `docker run` line. The volumes keep the data and the key.
- **Linux service:** `git pull && sudo ./install.sh`. Settings, key and
  data stay.
- **Map Goblin Docker exporter** (on each Docker host): see
  [Upgrade the exporter](docker-discovery.md#upgrade-the-exporter).

## Uninstall

- **Docker Compose:** `docker compose down`. Add `-v` to also delete the
  data and the master key.
- **docker run:** `docker rm -f atlas`, then
  `docker volume rm atlas-data atlas-keys` to delete the data and the key.
- **Linux service:** `sudo ./install.sh --uninstall` removes the service and
  the program; settings, key and data stay. `--purge` removes them too (by
  unlinking: see "Keep the master key" on what may stay on the disk).
