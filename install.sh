#!/usr/bin/env bash
# Installs or upgrades Atlas as a systemd service on Linux. Run it from a
# copy of this repository:
#
#   sudo ./install.sh                 install, or upgrade and keep your settings
#   sudo ./install.sh --no-prompt     the same, without any questions
#   sudo ./install.sh --gui           then choose the admin password in the
#                                     browser, with the one-time setup code
#                                     from /var/lib/atlas/setup-code (the
#                                     default; the code is never logged)
#   sudo ./install.sh --terminal      choose the admin password here instead,
#                                     typed twice without echo (up to 3
#                                     tries); this script reads it and
#                                     hands it to atlas passwd on a pipe.
#                                     On a first install that is before
#                                     Atlas first starts, so browser setup
#                                     never opens; with no password set, it
#                                     stops before the program, settings,
#                                     keys or service are installed or
#                                     changed, and nothing is started
#   sudo ./install.sh --read-token    also make a read token for /metrics
#                                     (Uptime Goblin, Prometheus), kept like the
#                                     master key; an existing one is kept
#   sudo ./install.sh --new-read-token
#                                     make a new read token in place of the
#                                     one kept (to rotate it), remove every
#                                     copy of the old one this script keeps,
#                                     and restart Atlas
#   sudo ./install.sh --binary FILE   use an atlas binary built elsewhere
#   sudo ./install.sh --uninstall     remove the service and the program
#                                     (settings, key and data stay)
#   sudo ./install.sh --purge         remove everything: settings, key, data
#
# The master key, which will seal the settings saved in the web UI, is made
# once. With systemd 251 or newer it is an encrypted systemd credential in
# /etc/atlas/credentials, sealed to this machine's TPM when it has one and to
# its host key. Only systemd decrypts it, for the Atlas service alone. With
# older systemd it is a file in /etc/atlas/secrets that only root and Atlas
# can read.
#
# It builds Atlas with Go 1.27.4 or newer if you have it, or else inside the
# same Go container the Dockerfile uses. Atlas runs as its own user, with
# its settings in /etc/atlas and its data in /var/lib/atlas.
#
# Run it with sudo and sudo's default env_reset, as above: the caller's
# environment is trusted, and env_reset drops what could change bash itself.
#
# First, what root's own environment could still put in front of bash's
# builtins (an exported function, BASH_FUNC_name%%, or a function, alias or
# disabled builtin a BASH_ENV file left): a function named builtin, printf,
# read or local, or a disabled [, would see the admin password. In posix
# mode (POSIXLY_CORRECT) special builtins such as unset come before
# functions, so those named here go first, with every alias, and the
# builtins are enabled again; then posix mode ends, and every other function
# goes ([ only outside posix mode). This undoes what such a file left, not
# what it can do: a BASH_ENV file runs before this line and could, for one,
# disable unset itself. sudo's env_reset drops BASH_ENV.
POSIXLY_CORRECT=y
\unset -f builtin command compgen enable unalias unset local printf read test trap set
\unalias -a
\enable printf read test shopt '['
\unset POSIXLY_CORRECT IFS
\unset -f '['
\set -f
for f in $(\compgen -A function); do \unset -f "$f"; done
\set +f
unset f
set -euo pipefail
# No core dump, of this script or of a fork of it that holds the password
# or a key: Ctrl-\ while passwd runs ends two such forks with SIGQUIT.
ulimit -c 0
umask 077
# The admin password and the read token go through shell variables only
# (pw_try, make_read_token). None may reach a program's environment: not
# through allexport (from SHELLOPTS), and not because the caller exported a
# variable of the same name, since a function's local copy keeps that
# export. So allexport goes off and those names start unset.
set +a
unset pw again t
# No read has a time limit (pw_try, ask): TMOUT, from the caller's
# environment (a hardened root profile exports it), would give every read
# one.
unset TMOUT
# cd looks a relative folder up in CDPATH, from the caller's environment,
# before the current folder, and then prints where it went: HERE (below)
# would be another folder's, on two lines.
unset CDPATH
# The glob options and GLOBIGNORE, from the caller's environment (BASHOPTS
# on bash 4.1 and later, or a BASH_ENV file), would change what a pattern
# matches or what an unmatched one does: nocaseglob would let store_key's
# sweep take an admin's .MASTER_KEY.ATLAS-NEW. copy, failglob would stop it
# when nothing is left over, and dotglob would have check_creds try a
# hidden copy of a credential. Each goes off (globasciiranges on, bash 5's
# default); an option this bash lacks (globstar before 4.0,
# globasciiranges before 4.3) is left out. noclobber and keyword (set -C
# and -k, also from SHELLOPTS) go off too: the first stops a write over a
# file the run replaces, the second empties a function's local
# initialisers.
unset GLOBIGNORE
shopt -u nocaseglob failglob nullglob dotglob extglob nocasematch
shopt -u globstar 2>/dev/null || :
shopt -s globasciiranges 2>/dev/null || :
set +C +k

say() { printf '%s\n' "$*"; }
die() {
	printf 'atlas install: %s\n' "$*" >&2
	exit 1
}

# A line break in the path the script was run by stops it before anything
# else: each command substitution below drops the line breaks at the end of
# what it reads, so the folder found from a script in "/p/repo<line break>/"
# would be "/p/repo", another folder, whose packaging and program the run
# would install. The path is not shown: it would split the message.
case $0 in
*$'\n'*) die "the path this script was run by has a line break in it, which would make it take another folder for its own: run it by a path without one (for example cd atlas && sudo ./install.sh). Nothing was changed" ;;
esac

BIN=/usr/local/bin/atlas
ETC=/etc/atlas
ENVF=$ETC/atlas.env
SECRETS=$ETC/secrets
CREDS=$ETC/credentials
DATA=/var/lib/atlas
UNIT=/etc/systemd/system/atlas.service
DROPINS=/etc/systemd/system/atlas.service.d
DROPIN=$DROPINS/10-credentials.conf
# The folder systemd hands the service its credentials in, as the service
# sees it (the drop-in's %d): a setting's full path into it names a
# credential (cred_name). This script only compares settings with it.
SVC_CREDS=/run/credentials/atlas.service
# Present only when this script made the atlas account: --purge deletes the
# account only then.
MADE_USER=$ETC/.created-user
# The folder $0 is in, with the links on that folder's path resolved; a link
# to the script itself is not followed, so a linked install.sh uses the
# packaging folder beside the link. "--" keeps a $0 that starts with "-"
# from being read as options, and a relative folder is entered as "./" and
# its name, so that one named "-" is not $OLDPWD to cd (nor looked up in
# CDPATH, which is unset above as well). pwd -P prints an "x" after the
# folder, so that a line break at the end of its name is kept (the command
# substitution drops only those after the "x"): a folder reached through a
# link whose name has a line break stops the run, as a $0 with one does
# above. Empty when it cannot be entered; the run stops on that below,
# before it changes anything.
HERE=""
if here_dir=$(dirname -- "$0") && [ -n "$here_dir" ]; then
	case $here_dir in /*) ;; *) here_dir=./$here_dir ;; esac
	HERE=$(cd -P -- "$here_dir" && pwd -P && printf x) || HERE=""
	HERE=${HERE%?x}
fi
unset here_dir
case $HERE in
*$'\n'*) die "the folder this script is in has a line break in its path (a link on the way leads there), which would split every path and message that names it: move the repository to a folder whose path has none, then run this again. Nothing was changed" ;;
esac

# no_trace turns tracing off while a secret is in a shell variable or
# compared: xtrace, functrace and a DEBUG trap (from bash -x, SHELLOPTS or
# BASH_ENV) would print it, and errtrace with an ERR trap would run that
# trap, in the forks that hold the password too, when passwd refuses one.
# This script sets no DEBUG or ERR trap of its own. trace_back turns xtrace
# back on when no_trace found it on. They do not nest.
traced=0
no_trace() {
	case $- in *x*) traced=1 ;; *) traced=0 ;; esac
	{ set +xTE; trap - DEBUG ERR; } 2>/dev/null
}
trace_back() { [ "$traced" -eq 0 ] || set -x; }

# valid_name NAME: a key's name is 1 to 40 of a-z, 0-9 and _.
valid_name() { [[ $1 =~ ^[a-z0-9_]{1,40}$ ]]; }

prompt=1
binary=""
action=install
mode=""
read_token=0
new_read_token=0
while [ $# -gt 0 ]; do
	case $1 in
	--no-prompt) prompt=0 ;;
	--gui) mode=gui ;;
	--terminal) mode=terminal ;;
	--read-token) read_token=1 ;;
	--new-read-token)
		read_token=1
		new_read_token=1
		;;
	--binary)
		[ $# -ge 2 ] && [ -n "$2" ] || die "--binary needs a file"
		binary=$2
		shift
		;;
	--uninstall) action=uninstall ;;
	--purge) action=purge ;;
	-h | --help)
		# The shell opens the script: awk would read a $0 with a "=" in
		# it as a setting, and standard input instead.
		awk 'NR > 1 { if (!/^#/) exit; sub(/^# ?/, ""); print }' <"$0"
		exit 0
		;;
	*) die "unknown option $1 (see --help)" ;;
	esac
	shift
done

# The install takes the unit and the settings file from the packaging
# folder beside the script. --uninstall and --purge use neither, so they
# still work from a copy of install.sh alone; every action needs HERE,
# which names the script in the advice below.
if [ -z "$HERE" ] || { [ "$action" = install ] && [ ! -d "$HERE/packaging" ]; }; then
	die "cannot find the folder this script is in, with its packaging folder beside it: run it from a copy of the repository (for example cd atlas && sudo ./install.sh). Nothing was changed"
fi
# The build in Docker mounts this folder with docker run -v "$HERE:/src:ro",
# which splits at a ":" (as the temporary folder's check below says): an
# install stops on one here, with or without that build, before it changes
# anything. --uninstall and --purge build nothing.
if [ "$action" = install ]; then
	case $HERE in
	*:*) die "the folder this script is in has a : in its path ($HERE), which the build in Docker cannot take (docker run -v splits it at a :): move the repository to a folder whose path has none, then run this again. Nothing was changed" ;;
	esac
fi
# How the advice below names this script, to run it again: by its full
# path, quoted for a shell, so that it works from any folder, under sudo
# (which looks a bare name up in its own PATH) and with a blank in a path.
self=$(printf '%q' "$HERE/${0##*/}")

[ "$(id -u)" -eq 0 ] || die "run it as root: sudo $self"
[ "$(uname -s)" = Linux ] || die "this script is for Linux; elsewhere, use the container (docs/install.md)"
command -v systemctl >/dev/null && [ -d /run/systemd/system ] ||
	die "systemd is not running here; use the container instead (docs/install.md)"
[ -t 0 ] && [ -r /dev/tty ] || prompt=0
if [ "$action" = install ] && [ "$mode" = terminal ] && [ "$prompt" -eq 0 ]; then
	die "--terminal asks for the password: run it on a terminal, without --no-prompt"
fi

# The master key is an encrypted systemd credential when systemd can, else a
# file only root and Atlas can read. Credentials came in systemd 250, but
# the %d the drop-in uses for their folder in 251.
sdver=$(systemctl --version 2>/dev/null | awk 'NR == 1 {print $2 + 0}')
sdver=${sdver:-0}
creds=0
pinned_master=0 # set by move_keys: a master key file the settings name stays a file
pinned_token=0  # and so does a read token file they name by another path
token_line=0    # set by manage_read_token: this run changed ATLAS_READ_TOKEN_FILE
if [ "$sdver" -ge 251 ] && command -v systemd-creds >/dev/null; then
	creds=1
elif [ "$action" = install ]; then
	if compgen -G "$CREDS/*.cred" >/dev/null; then
		die "$CREDS holds encrypted keys, but this systemd ($sdver) cannot hand them to Atlas: it needs systemd 251 or newer with systemd-creds"
	fi
fi

# The terminal's settings while --terminal reads the password, so that echo
# is turned back on however the script ends (restore_tty runs from the EXIT
# trap too): bash's read -s turns it back on only when the read ends.
tty_saved=""
restore_tty() {
	[ -z "$tty_saved" ] || stty "$tty_saved" </dev/tty 2>/dev/null || true
	tty_saved=""
}

# --new-read-token: the old read token keeps working until Atlas restarts
# (it reads the token at start). From the new token to the restart, a run
# that stops says so on its way out (the EXIT trap).
token_pending=0
token_note() {
	[ "$token_pending" -eq 0 ] ||
		say "Note: a new read token was made, but the old read token still works until Atlas restarts (sudo systemctl restart atlas)." >&2
}

# The credential probe's folder (creds_work), while it is there.
probe=""
tmp=$(mktemp -d)
# "--": a folder whose path starts with "-" is never read as rm's options.
# "|| true": a folder that cannot be removed never ends the trap early, so
# token_note always runs.
trap 'restore_tty; rm -rf -- "$tmp" ${probe:+"$probe"} || true; token_note' EXIT
# The build needs $tmp as a full path with no ":" in it: it runs from this
# script's folder, and Go refuses a relative GOCACHE or GOPATH;
# GOPATH="$tmp/gopath" is a list that splits at ":", and so does Docker's
# -v "$tmp:/out". A line break is refused too: it would split every
# message that names the folder. That is all $tmp needs (the credential
# probe has a folder of its own in /run), so blanks and "//", "." or ".."
# parts are fine. It is checked on every install, --binary too, and never
# for --uninstall or --purge, which do not build: mktemp still makes the
# folder for them (and the EXIT trap removes it), so their TMPDIR, if set,
# must name a folder that exists.
if [ "$action" = install ]; then
	case $tmp in
	*:* | *$'\n'*) bad_tmp=1 ;;
	/*) bad_tmp=0 ;;
	*) bad_tmp=1 ;;
	esac
	[ "$bad_tmp" -eq 0 ] ||
		die "the temporary folder ($tmp) is not a full path without a : or a line break, which the build needs (Go's GOPATH and docker run -v split it at a :): set TMPDIR to a folder whose path starts with / and has neither (or unset it), for example sudo TMPDIR=/var/tmp $self (with the same options). Nothing was changed"
fi
# bash runs the EXIT trap when a SIGINT, SIGTERM or SIGHUP ends it, but a
# SIGQUIT (Ctrl-\) would end it without: so it exits 131 itself.
trap 'exit 131' QUIT

# Some systems have systemd-creds but cannot hand a credential to a service
# (many containers, LXC among them). Try one before relying on them. The
# test credential goes in a folder of its own in /run, which root owns and
# PID 1 sees (a TMPDIR could be in a private /tmp, or too long a path), so
# the probe does not depend on TMPDIR. mktemp makes it 0700; it goes as
# soon as the probe is done, and the EXIT trap removes it too. When mktemp
# cannot make that folder (a full or read-only /run), the run stops before
# it changes anything, right after mktemp's own words (its standard error
# is the script's, not a file: nothing here uses TMPDIR): that says
# nothing about systemd, so it never falls back to key files for it.
# A signal that ends the run after mktemp made the folder but before probe
# names it (or one that leaves mktemp to make it after bash has gone)
# leaves an empty folder that the EXIT trap does not know of. So each probe
# first removes the folders an earlier run left: /run/atlas-probe.* that
# root owns (only this script makes them) and that were last changed more
# than 10 minutes ago (find -mmin +10), with rmdir, which removes only an
# empty folder: never a file, a link or what a link names. Another run
# going on at the same moment has a folder of its own there, empty only
# from its mktemp to its systemd-creds encrypt, a moment: the age keeps
# this sweep from removing it under that run's probe, which would then
# fail. A folder left less than 10 minutes ago stays until a later run.
# shellcheck disable=SC2016 # $CREDENTIALS_DIRECTORY is for the probe's shell
creds_work() {
	local out="" rc=1 left
	for left in /run/atlas-probe.*; do
		if [ -O "$left" ] && [ -n "$(find "$left" -maxdepth 0 -mmin +10 2>/dev/null)" ]; then rmdir -- "$left" 2>/dev/null || true; fi
	done
	if ! probe=$(mktemp -d /run/atlas-probe.XXXXXXXXXX); then
		probe=""
		die "cannot make a folder for the check that systemd can hand Atlas an encrypted key (mktemp says why, above): make room in the folder it names, or let root write there, then run this again. Nothing was changed"
	fi
	if printf 'atlas-probe' | systemd-creds encrypt --name=probe - "$probe/probe.cred" >/dev/null 2>&1 &&
		out=$(systemd-run --quiet --wait --pipe --collect -p "LoadCredentialEncrypted=probe:$probe/probe.cred" \
			/bin/sh -c 'cat "$CREDENTIALS_DIRECTORY/probe"' 2>/dev/null) &&
		[ "$out" = atlas-probe ]; then
		rc=0
	fi
	[ -z "$probe" ] || rm -rf -- "$probe" || true
	probe=""
	return "$rc"
}

if [ "$creds" -eq 1 ] && [ "$action" = install ] && ! creds_work; then
	if compgen -G "$CREDS/*.cred" >/dev/null; then
		die "$CREDS holds encrypted keys, but systemd here cannot hand them to a service any more"
	fi
	say "systemd here could not hand a test credential to a service (common in containers such as LXC),"
	say "so the master key is kept as a file that only root and Atlas can read."
	creds=0
fi

# --- helpers -------------------------------------------------------------------

ask() {
	local answer
	read -r -p "$1: " answer </dev/tty
	printf '%s' "$answer"
}

# The settings file is read as systemd's EnvironmentFile= reads it: blanks
# before the name, around the "=" and after the value, and quotes around
# the value, are not part of it; a line that starts with "#" or ";" is a
# comment; and the last line that sets a name wins. get_setting is the one
# reader for every decision this script takes on a setting. It reads
# exactly as systemd does only a file in the plain forms plain_settings
# accepts, so the pre-flight stops on any other.

# plain_settings says which line of the settings file is in a form
# get_setting does not read as systemd does, and fails; it passes a file
# where every line is blank, a comment, or NAME=VALUE with VALUE plain
# (no backslash or double or single quote at its start), or wholly in
# double quotes (no backslash or other double quote inside) or in single
# quotes (no other single quote inside). systemd reads a backslash as an
# escape, or at a line's end as a line that goes on (also after a comment
# before systemd 254); a quote left open on its line, or opened again
# after it closed, as a value that runs over the next lines; a carriage
# return as a line's end; a NUL as the file's end; and a line that starts
# with "=" as a name that holds the "=". Each could hide a line from
# get_setting, or show it one systemd does not see.
plain_settings() {
	[ -f "$ENVF" ] || return 0
	if od -An -v -tx1 "$ENVF" | grep -q ' 00'; then
		say "it holds a NUL byte"
		return 1
	fi
	LC_ALL=C awk '
		function bad(why) { printf "line %d %s\n", NR, why; found = 1; exit }
		{
			l = $0
			sub(/\r$/, "", l)
			if (index(l, "\r")) bad("has a carriage return inside it")
			sub(/^[ \t]+/, "", l)
			if (l ~ /^[#;]/) {
				if (l ~ /\\$/) bad("is a comment that ends in a backslash")
				next
			}
			if (substr(l, 1, 1) == "=") bad("starts with \"=\"")
			i = index(l, "=")
			if (i == 0) next
			v = substr(l, i + 1)
			sub(/^[ \t]+/, "", v)
			sub(/[ \t]+$/, "", v)
			q = substr(v, 1, 1)
			if (q == "\047" || q == "\"") {
				inner = substr(v, 2, length(v) - 2)
				if (length(v) < 2 || substr(v, length(v), 1) != q || index(inner, q)) bad("has a quote other than one at each end of the value")
				if (q == "\"" && index(inner, "\\")) bad("has a backslash inside double quotes")
			} else if (index(v, "\\")) {
				bad("has a backslash")
			}
		}
		END { exit found }' "$ENVF"
}

# get_setting KEY prints the value the settings file gives KEY, as systemd
# reads it, and nothing when it gives none.
get_setting() {
	[ -f "$ENVF" ] || return 0
	awk -v k="$1" '
		{ sub(/^[ \t]+/, "") }
		/^[#;]/ { next }
		{
			i = index($0, "=")
			if (i == 0) next
			n = substr($0, 1, i - 1)
			sub(/[ \t]+$/, "", n)
			if (n != k) next
			v = substr($0, i + 1)
			sub(/^[ \t]+/, "", v)
			sub(/[ \t\r]+$/, "", v)
			q = substr(v, 1, 1)
			if ((q == "\"" || q == "\047") && length(v) >= 2 && substr(v, length(v), 1) == q) v = substr(v, 2, length(v) - 2)
			last = v
			found = 1
		}
		END { if (found) print last }' "$ENVF"
}

# setting KEY VALUE leaves exactly one line that sets KEY in the settings
# file, KEY=VALUE: in place of the first line that set it, however written,
# with every other such line removed; or, when none did, after its
# commented example (which stays), or at the end. VALUE must be plain (no
# quote, backslash, line break or blank at either end), so the line is one
# plain_settings accepts; it stops before writing anything otherwise. It
# then reads the file back (get_setting) and stops unless KEY is VALUE.
setting() {
	local key=$1 value=$2
	case $value in
	*[\"\'\\]* | *[[:cntrl:]]* | " "* | *" ")
		die "$key cannot be written in $ENVF as the value given ($value): it holds a quote, a backslash or a control character, or starts or ends with a blank"
		;;
	esac
	V=$value awk -v k="$key" '
		function sets(s,   i, n) {
			sub(/^[ \t]+/, "", s)
			if (s ~ /^[#;]/) return 0
			i = index(s, "=")
			if (i == 0) return 0
			n = substr(s, 1, i - 1)
			sub(/[ \t]+$/, "", n)
			return n == k
		}
		{ line[NR] = $0; if (sets($0)) { set[NR] = 1; any = 1 } }
		END {
			kv = k "=" ENVIRON["V"]
			for (i = 1; i <= NR; i++) {
				if (i in set) {
					if (!done) print kv
					done = 1
					continue
				}
				print line[i]
				if (!any && !done && index(line[i], "#" k "=") == 1) {
					print kv
					done = 1
				}
			}
			if (!done) print kv
		}' "$ENVF" >"$tmp/env"
	cat "$tmp/env" >"$ENVF"
	[ "$(get_setting "$key")" = "$value" ] ||
		die "$key in $ENVF does not read back as the value just written ($value); fix that file, then run this again"
}

key_exists() {
	if [ "$creds" -eq 1 ]; then [ -e "$CREDS/$1.cred" ]; else [ -e "$SECRETS/$1" ]; fi
}

# seal_key NAME encrypts standard input with systemd-creds into
# $CREDS/.NAME.new (mode 0600) and checks that it decrypts. The value goes
# from the pipe straight into systemd-creds (its default key, auto: the TPM2
# and the host key when there is a TPM, else the host key), so it never
# reaches the disk in clear. On failure it removes that file and returns 1;
# it touches nothing else.
seal_key() {
	local new=$CREDS/.$1.new
	rm -f "$new"
	if systemd-creds encrypt --name="$1" - "$new" &&
		systemd-creds decrypt --name="$1" "$new" - >/dev/null 2>&1 &&
		chmod 0600 "$new"; then
		return 0
	fi
	rm -f "$new"
	return 1
}

# store_key NAME stores standard input as the key NAME: an encrypted
# credential (seal_key), or a file only root and Atlas can read. Either way
# the new file replaces the old one only once it is complete. The file is
# written through no name something else could already hold: mktemp makes
# it in $SECRETS under a name of its own, .NAME.atlas-new. and 10 random
# letters and digits, with O_CREAT|O_EXCL (mode 0600), which refuses
# whatever is already at that name (a file, a link, a FIFO, a device)
# rather than open it. The key goes in, and chown, chmod and the rename act
# on it, only while that name is still a regular file and no link, checked
# before the write and again after it; else the file goes (rm -f: a link
# itself) and the run stops, with the key in place as it was. Only root
# can change anything in $SECRETS, so that check guards against root alone
# in between (a FIFO put there after the first check still holds the write
# up). Callers pipe the key in, so this runs in a subshell, which the EXIT
# trap does not cover: a signal between mktemp and the rename leaves the
# file, so each call first removes what such a run left for the same key,
# and names each on standard error: anything but a folder (a file, a link,
# a FIFO; rm -f removes a link or a hard link itself, never what it names)
# at .NAME.atlas-new. and exactly 10 letters or digits, each matched
# against the 62 written out in c (never a range such as A-Z, whose meaning
# depends on the locale). A folder at such a name stays. This sweep
# touches no other name in $SECRETS: a copy an admin keeps beside a key
# (.master_key.2026-11-13, .master_key.backup2026, .master_key.new) stays,
# in the run that makes a new master key too. With no such name, the
# pattern stays as written, longer than a file name can be (NAME_MAX,
# 255), so [ -L ] and [ -e ] find nothing there.
store_key() {
	local name=$1 new old c='[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789]'
	if [ "$creds" -eq 1 ]; then
		seal_key "$name" ||
			die "systemd-creds cannot encrypt the key $name (or cannot decrypt it again); nothing was removed"
		mv -f "$CREDS/.$name.new" "$CREDS/$name.cred"
	else
		for old in "$SECRETS/.$name.atlas-new."$c$c$c$c$c$c$c$c$c$c; do
			if [ -L "$old" ] || { [ -e "$old" ] && [ ! -d "$old" ]; }; then
				rm -f -- "$old"
				say "Removed $old: a run of this script that stopped before it stored the key $name left it there." >&2
			fi
		done
		new=$(mktemp "$SECRETS/.$name.atlas-new.XXXXXXXXXX") ||
			die "cannot make a new file in $SECRETS for the key $name (mktemp says why, above), so it was not stored; nothing was replaced"
		if ! { [ -f "$new" ] && [ ! -L "$new" ] && cat >"$new" && [ -f "$new" ] && [ ! -L "$new" ]; }; then
			rm -f -- "$new" || true
			die "cannot write the key $name into $new, the new file mktemp made for it (it is no longer a regular file, or the write failed), so the key was not stored; nothing was replaced"
		fi
		chown root:atlas "$new"
		chmod 0640 "$new"
		mv -f "$new" "$SECRETS/$name"
	fi
}

# move_keys NAME... turns the key files an older systemd left in
# /etc/atlas/secrets into encrypted credentials. Every key is encrypted
# first. Only when all are do the credentials take their places, then the
# drop-in is written again to name them and systemd loads it, and only then
# are the files removed (unlinked, not overwritten: see docs/install.md).
# So when one cannot be encrypted, the files and the drop-in naming them
# stay as they were, and a run that stops after the move leaves systemd
# with a drop-in that names only what exists. It moves only a regular file
# (not a link: the pre-flight stops on one), and only when no credential of
# that name exists yet; anything else stays as it is, and drop_key_files
# deals with it later. A read token file the settings name in this
# script's own form (ATLAS_READ_TOKEN_FILE=/etc/atlas/secrets/read_token,
# however quoted or spaced) moves, and the setting names the credential
# before the file goes, so it never names a removed file.
move_keys() {
	local name sealed="" n v
	[ -d "$SECRETS" ] || return 0
	for name in "$@"; do
		if [ ! -f "$SECRETS/$name" ] || [ -L "$SECRETS/$name" ] || key_exists "$name"; then continue; fi
		# A master key file that ATLAS_MASTER_KEY_FILE in the settings
		# names is the one Atlas loads (the setting overrides the drop-in),
		# so it stays a file; the warning about that setting comes later.
		if [ "$name" = master_key ] && named_in_settings "$SECRETS/$name"; then
			say "Kept $SECRETS/$name as a file: ATLAS_MASTER_KEY_FILE in $ENVF names it."
			pinned_master=1
			continue
		fi
		# So does a read token file ATLAS_READ_TOKEN_FILE names by another
		# path (a link, "//", "./"): this script cannot tell what else
		# reads that path.
		if [ "$name" = read_token ]; then
			v=$(get_setting ATLAS_READ_TOKEN_FILE)
			if [ "$v" != "$SECRETS/read_token" ] && path_is "$v" "$SECRETS/read_token"; then
				say "Kept $SECRETS/read_token as a file: ATLAS_READ_TOKEN_FILE in $ENVF names it by another path ($(file_shown ATLAS_READ_TOKEN_FILE "$v")). To encrypt it, write that line as ATLAS_READ_TOKEN_FILE=$SECRETS/read_token and run this again."
				pinned_token=1
				continue
			fi
		fi
		if ! seal_key "$name" <"$SECRETS/$name"; then
			for n in $sealed; do rm -f "$CREDS/.$n.new"; done
			die "systemd-creds cannot encrypt the key $name (or cannot decrypt it again), so no key was moved; nothing was removed from $SECRETS"
		fi
		sealed="$sealed $name"
	done
	[ -n "$sealed" ] || return 0
	for name in $sealed; do mv -f "$CREDS/.$name.new" "$CREDS/$name.cred"; done
	write_dropin
	systemctl daemon-reload
	case " $sealed " in
	*" read_token "*)
		[ "$(get_setting ATLAS_READ_TOKEN_FILE)" != "$SECRETS/read_token" ] || setting ATLAS_READ_TOKEN_FILE read_token
		;;
	esac
	for name in $sealed; do
		rm -f "$SECRETS/$name"
		say "Moved the key $name from $SECRETS into an encrypted credential in $CREDS."
	done
}

# check_creds stops when a credential no longer decrypts here, since the
# service would not start: a TPM-sealed one is bound to PCR 7 (systemd-creds'
# default), which a Secure Boot or firmware key update changes.
check_creds() {
	local f name bad=""
	for f in "$CREDS"/*.cred; do
		[ -f "$f" ] || continue
		name=${f##*/}
		name=${name%.cred}
		systemd-creds decrypt --name="$name" "$f" - >/dev/null 2>&1 || bad="$bad $name"
	done
	[ -n "$bad" ] || return 0
	say "These keys no longer decrypt on this machine:$bad" >&2
	say "(after a Secure Boot or firmware update, or copied from another machine)." >&2
	case " $bad " in
	*" master_key "*)
		say "The master key cannot be stored again: the settings saved in the web UI" >&2
		say "are lost with it. Remove $CREDS/master_key.cred and run this again" >&2
		say "to make a new one, then add those settings again." >&2
		;;
	*)
		say "Remove each from $CREDS, then run this again." >&2
		;;
	esac
	exit 1
}

# prepare_keys makes the place for the master key, moves a plain key file
# into a credential where systemd can decrypt it, and makes the master key.
# With --new-read-token the old read token's file is never moved: it goes
# (manage_read_token).
prepare_keys() {
	pinned_master=0
	pinned_token=0
	if [ "$creds" -eq 1 ]; then
		install -d -m 0700 -o root -g root "$CREDS"
		check_creds
		if [ "$new_read_token" -eq 1 ]; then
			move_keys master_key
		else
			move_keys master_key read_token
		fi
		rmdir "$SECRETS" 2>/dev/null || true
	else
		install -d -m 0750 -o root -g atlas "$SECRETS"
	fi
	# The master key will encrypt every setting saved in the web UI. Never
	# make a new one while one exists: every saved setting would be lost.
	# That includes a key file the settings name (pinned_master), anything
	# at all at $SECRETS/master_key (a link, even a broken one), and a link
	# to nothing at the credential (the pre-flight stops on one first).
	if ! key_exists master_key && [ "$pinned_master" -eq 0 ]; then
		if [ -L "$CREDS/master_key.cred" ]; then
			die "$CREDS/master_key.cred is a link to nothing, so no new master key was made. Put the encrypted credential itself there, then run this again"
		fi
		if [ -e "$SECRETS/master_key" ] || [ -L "$SECRETS/master_key" ]; then
			die "$SECRETS/master_key is there but is not a key this script can use (a link, or not a regular file), so no new master key was made. Replace it with the key file itself, then run this again"
		fi
		head -c 32 /dev/urandom | base64 | store_key master_key
	fi
}

# managed_token prints the ATLAS_READ_TOKEN_FILE value for the read token
# this script keeps: the credential's bare name, or the file.
managed_token() {
	if [ "$creds" -eq 1 ]; then printf 'read_token'; else printf '%s' "$SECRETS/read_token"; fi
}

# own_token VALUE reports whether VALUE, as ATLAS_READ_TOKEN_FILE, names the
# read token this script keeps: read_token, its file in $SECRETS by any
# path, also while it is not there (same_file: "//", "." and ".." parts, a
# link), or, with credentials, its credential by its path in the folder
# systemd hands it in (cred_name: /run/credentials/atlas.service/read_token,
# however written).
own_token() {
	local c
	case $1 in read_token | "$SECRETS/read_token") return 0 ;; esac
	same_file "$1" "$SECRETS/read_token" && return 0
	[ "$creds" -eq 1 ] && c=$(cred_name "$1") && [ "$c" = read_token ]
}

# make_read_token stores a new read token, 32 random bytes as 64 hex
# characters, the way the master key is stored. The token goes through a
# pipe and a shell variable only, untraced (no_trace): never argv, the
# environment, the output, or a file in clear outside its place.
make_read_token() {
	local t
	no_trace
	t=$(head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n')
	if ! [[ $t =~ ^[0-9a-f]{64}$ ]]; then
		t=""
		die "cannot make a random read token"
	fi
	printf '%s\n' "$t" | store_key read_token
	t=""
	trace_back
}

# manage_read_token: with --read-token, make the read token unless one is
# kept already, and point ATLAS_READ_TOKEN_FILE at it; a setting naming
# another file stops the script rather than being replaced. With
# --new-read-token, make a new one in place of the one kept, whatever is
# there, and remove every other copy of the old one this script keeps: a
# file an older systemd (or a run that stopped half-way) left in $SECRETS
# beside the credential. Other names for the old token's file (a hard link
# made by hand, which the setting may name) are not looked for: they keep
# the old token, which stops working when Atlas restarts. Without either,
# a token an earlier run made keeps its setting in the form this machine
# uses (after a move into a credential), and a setting that names such a
# token when it is gone stops the script: Atlas could not start.
manage_read_token() {
	local current want made
	current=$(get_setting ATLAS_READ_TOKEN_FILE)
	want=$(managed_token)
	if [ "$read_token" -eq 1 ]; then
		# A value without a leading "/" is never shown (as credentialPath in
		# cmd/atlas/main.go): it could be a token pasted in place of a path.
		# Nor is a full path that names nothing (file_shown).
		# Whatever own_token takes for a run without either option is this
		# script's token here too, and the line is written in the script's
		# own form below: the token's own file by another path ("//", "."
		# and ".." parts, a link, a hard link: same_file) and, with
		# credentials, the credential by its path in the folder systemd
		# hands it in (cred_name).
		case $current in
		"" | read_token | "$SECRETS/read_token") ;;
		/*)
			own_token "$current" ||
				die "ATLAS_READ_TOKEN_FILE in $ENVF names another file ($(file_shown ATLAS_READ_TOKEN_FILE "$current")); remove that line to let --read-token keep the token, or run this without --read-token"
			;;
		*) die "ATLAS_READ_TOKEN_FILE in $ENVF names something other than this script's token (a systemd credential; its value is not shown); remove that line to let --read-token keep the token, or run this without --read-token" ;;
		esac
		made=0
		if [ "$new_read_token" -eq 1 ]; then
			# store_key replaces the kept token (credential or file) in one
			# rename. The old token works until Atlas restarts below
			# (token_note says so if the run stops before).
			make_read_token
			token_pending=1
			made=1
		elif ! key_exists read_token && [ "$pinned_token" -eq 0 ]; then
			# With credentials, a token file the line names by another path
			# stayed a file (move_keys: pinned_token): that is the token
			# kept, so none is made, and the line stays as it is (below).
			make_read_token
			made=1
		fi
		# A new credential: systemd loads a drop-in that hands it over
		# before the setting names it and the old file goes, so a restart
		# before this run ends finds the token the setting names.
		if [ "$made" -eq 1 ] && [ "$creds" -eq 1 ]; then
			write_dropin
			systemctl daemon-reload
		fi
		# The settings file as it was before this change is kept, for the
		# check after the keys (below): when this change is what puts one
		# secret in both roles, a stop there puts the line back as it was.
		if [ "$current" != "$want" ] && [ "$pinned_token" -eq 0 ]; then
			cat "$ENVF" >"$tmp/env-before-token"
			token_line=1
			setting ATLAS_READ_TOKEN_FILE "$want"
		fi
		if [ "$new_read_token" -eq 1 ]; then
			# With credentials, Atlas no longer reads $SECRETS/read_token
			# (ATLAS_READ_TOKEN_FILE names the credential now).
			[ "$creds" -eq 0 ] || rm -f "$SECRETS/read_token"
			say "Made a new read token; Atlas restarts below to use it."
		fi
	elif key_exists read_token; then
		case $current in
		read_token | "$SECRETS/read_token") [ "$current" = "$want" ] || setting ATLAS_READ_TOKEN_FILE "$want" ;;
		esac
	else
		# The pre-flight stops on this before any change; this is the same
		# stop for a token that went during the run. Only a full path to the
		# file (by any path: same_file) names a file Atlas could still read,
		# so while that file is there the run goes on.
		if own_token "$current" && { ! same_file "$current" "$SECRETS/read_token" || [ ! -e "$current" ]; }; then
			die "ATLAS_READ_TOKEN_FILE in $ENVF names the read token this script keeps, but there is none, so Atlas could not start. Run this again with --read-token to make a new one (then give it to the scrapers), or remove that line to turn /metrics off"
		fi
	fi
	return 0
}

# write_dropin hands the keys to the service: a LoadCredentialEncrypted line
# per credential, and where the master key is. It is written again on every
# run, so it always matches the keys there are.
write_dropin() {
	local f name
	install -d -m 0755 -o root -g root "$DROPINS"
	{
		say "# Written by install.sh on every run; changes here are lost."
		if [ "$creds" -eq 1 ]; then
			say "# The keys systemd decrypts at start and hands to Atlas alone."
			say "[Service]"
			for f in "$CREDS"/*.cred; do
				[ -f "$f" ] || continue
				name=${f##*/}
				name=${name%.cred}
				valid_name "$name" || continue
				say "LoadCredentialEncrypted=$name:$f"
			done
			say "Environment=ATLAS_MASTER_KEY_FILE=%d/master_key"
			# systemd 253 (and later 251 and 252 stable releases) lets a
			# service with encrypted credentials reach the TPM by itself;
			# before, the device policy PrivateDevices=yes sets blocks it.
			if [ "$sdver" -lt 253 ] && [ -e /dev/tpmrm0 ]; then
				say "DeviceAllow=/dev/tpmrm0 rw"
			fi
		else
			say "# Where Atlas's master key is."
			say "[Service]"
			say "Environment=ATLAS_MASTER_KEY_FILE=$SECRETS/master_key"
		fi
	} >"$tmp/dropin"
	install -m 0644 -o root -g root "$tmp/dropin" "$DROPIN"
}

# drop_key_files runs once systemd has loaded the drop-in that names the
# credentials. A key file an older systemd left in $SECRETS beside the
# credential of the same name (a run that stopped during the move, or a key
# put back there by hand) is removed when it holds the same key, and kept
# with a warning when it holds another, or when the two cannot be compared:
# Atlas uses the credential. A link there (or anything else that is not a
# regular file) is kept, with a warning too. What is kept goes in
# left_master and left_token, for the summary. Then the folder goes if it
# is empty. A file a setting in the settings file names, by any path, is
# left alone (ATLAS_MASTER_KEY_FILE there overrides the drop-in, with its
# own warning below).
drop_key_files() {
	local name file rc what
	left_master="" left_token=""
	[ "$creds" -eq 1 ] && [ -d "$SECRETS" ] || return 0
	for name in master_key read_token; do
		file=$SECRETS/$name
		{ [ -e "$file" ] || [ -L "$file" ]; } && [ -f "$CREDS/$name.cred" ] || continue
		! named_in_settings "$file" || continue
		if [ -L "$file" ]; then
			say "Warning: $file is a link, so it was left where it is; Atlas uses the encrypted credential $CREDS/$name.cred. Remove the link if it is an old copy. To use the key it points to instead, put that file in its place, remove $CREDS/$name.cred and run this again: the file then becomes the credential." >&2
			what="a link remains in $file"
		elif [ ! -f "$file" ]; then
			say "Warning: $file is not a regular file, so it was left where it is; Atlas uses the encrypted credential $CREDS/$name.cred." >&2
			what="$file, not a regular file, remains"
		else
			rc=0
			same_key "$name" "$file" || rc=$?
			case $rc in
			0)
				rm -f "$file"
				say "Removed $file: the encrypted credential $CREDS/$name.cred holds the same key."
				continue
				;;
			1)
				say "Warning: $file holds a key other than the encrypted credential $CREDS/$name.cred, which Atlas uses, so it was left where it is. Remove it if it is an old copy. To use it instead (a key restored from a backup), remove $CREDS/$name.cred and run this again: the file then becomes the credential." >&2
				if [ "$name" = master_key ]; then what="a different key"; else what="a different token"; fi
				what="$what remains in $file"
				;;
			*)
				say "Warning: $file could not be compared with the encrypted credential $CREDS/$name.cred (systemd-creds could not decrypt it, or sha256sum failed), so it was left where it is; Atlas uses the credential. Run this again to compare them; remove the file if it is an old copy." >&2
				what="a key file that could not be compared remains in $file"
				;;
			esac
		fi
		if [ "$name" = master_key ]; then left_master="; $what (see the warning above)"; else left_token="; $what (see the warning above)"; fi
	done
	rmdir "$SECRETS" 2>/dev/null || true
}

# same_key NAME FILE returns 0 when the credential NAME decrypts to the
# same bytes as FILE holds, 1 when to others, and 2 when the two cannot be
# compared (systemd-creds cannot decrypt it, or sha256sum fails). The key
# goes from systemd-creds through a pipe into sha256sum, and only the two
# SHA-256 sums are compared, untraced: the key is never in a shell
# variable, argv, the environment or the output.
same_key() {
	local a b rc=2
	no_trace
	if a=$(systemd-creds decrypt --name="$1" "$CREDS/$1.cred" - 2>/dev/null | sha256sum) &&
		b=$(sha256sum <"$2") && [[ $a =~ ^[0-9a-f]{64}[[:space:]] ]] && [[ $b =~ ^[0-9a-f]{64}[[:space:]] ]]; then
		if [ "${a%% *}" = "${b%% *}" ]; then rc=0; else rc=1; fi
	fi
	a="" b=""
	trace_back
	return "$rc"
}

# path_is VALUE FILE reports whether VALUE, a setting's value, names FILE:
# the same file, by this path or another (a link, "//", "./"). Atlas reads
# the value as credentialPath (cmd/atlas/main.go) does: only a full path
# names a file. A value without a "/" names a systemd credential, never a
# file here, and Atlas refuses a relative path (the pre-flight stops on
# one).
path_is() {
	case $1 in
	/*) [ "$2" -ef "$1" ] ;;
	*) return 1 ;;
	esac
}

# canon PATH prints PATH, a full path, as the kernel will find it once the
# files on it are there: every "//", "." and ".." part gone, and every link
# on it that is there now followed (readlink), a link to nothing yet too, as
# far as the path goes; a part that is not there yet stays as written. It
# fails for a path that does not start with "/", a link it cannot read, or
# more than 40 links (a loop). It fails with status 2 for a path whose way
# it cannot check, where Atlas's own walk (walksUnderProcOrFd in
# cmd/atlas/main.go) cannot check it either and Atlas refuses the path
# (R10R-1): while every part so far is there, a part that [ -L ] and [ -e ]
# do not find because the full path canon has reached, with that part, is
# longer than the system lets one path be (PATH_MAX, 4096 bytes on Linux;
# within_path_max). The kernel, which follows a path a part at a time, may
# still open such a path, and to /dev/stdin or into /proc as well as
# anywhere else. Once a part is not there, the walk is over, as Atlas's
# is, and the rest is read as written, however long. It reads the file
# system and changes nothing.
canon() {
	local rest=$1 out="" part link n=0 walk=1
	case $rest in /*) ;; *) return 1 ;; esac
	while :; do
		while [ "${rest#/}" != "$rest" ]; do rest=${rest#/}; done
		[ -n "$rest" ] || break
		part=${rest%%/*}
		if [ "$part" = "$rest" ]; then rest=""; else rest=${rest#*/}; fi
		case $part in
		.) ;;
		..) out=${out%/*} ;;
		*)
			if [ -L "$out/$part" ]; then
				n=$((n + 1))
				[ "$n" -le 40 ] || return 1
				link=$(readlink -- "$out/$part") || return 1
				case $link in /*) out="" ;; esac
				rest=$link/$rest
			else
				if [ "$walk" -eq 1 ] && [ ! -e "$out/$part" ]; then
					within_path_max "$out" "$part" || return 2
					walk=0
				fi
				out=$out/$part
			fi
			;;
		esac
	done
	printf '%s\n' "${out:-/}"
}

# within_path_max OUT PART reports whether OUT/PART is short enough for
# the system to look at, where OUT is a full path canon has reached part by
# part and found there ("" for /). It asks [ -e ] about a path of as many
# bytes that names OUT itself: "/" once for each byte of PART and once
# more, then OUT (the system reads several "/" as one, and checks a path's
# length before it looks at any part). It counts bytes, not characters,
# with LC_ALL=C in a subshell, so the run's own locale stays as it is.
within_path_max() {
	(
		LC_ALL=C
		pad=/${2//?//}
		[ -e "$pad$1" ]
	)
}

# proc_path PATH reports whether PATH, a full path, goes through /proc or
# /dev/fd as written, or once canon has followed the links on it (a link to
# /proc/self/root/..., or /dev/fd, itself a link to /proc/self/fd on
# Linux). Such a path names a file as the process that opens it sees it:
# canon, which runs readlink, follows /proc/self to readlink's own process.
# It returns 2 for a path whose way canon cannot check (canon's status 2),
# which Atlas refuses too, and 1 for any other path.
proc_path() {
	local c rc=0
	case $1 in /proc/* | /dev/fd/*) return 0 ;; esac
	c=$(canon "$1") || rc=$?
	case $rc in
	0) ;;
	2) return 2 ;;
	*) return 1 ;;
	esac
	case $c in /proc/* | /dev/fd/*) return 0 ;; esac
	return 1
}

# same_file A B reports whether the full paths A and B name one file: the
# same file now, by any path ([ -ef ], a hard link too), or, while it is not
# there yet (a key this run makes), once it is: the same path to canon.
# A path that ends in "/", "/." or "/.." names a folder, never a file.
same_file() {
	local a b
	case $1 in /*) ;; *) return 1 ;; esac
	case $2 in /*) ;; *) return 1 ;; esac
	case $1 in */ | */. | */..) return 1 ;; esac
	case $2 in */ | */. | */..) return 1 ;; esac
	if [ "$1" -ef "$2" ]; then return 0; fi
	a=$(canon "$1") && b=$(canon "$2") && [ "$a" = "$b" ]
}

# cred_name VALUE prints the systemd credential a setting's VALUE names
# where the drop-in hands credentials over: VALUE itself when it has no
# "/", or NAME for a full path to NAME in the folder systemd hands the
# service its credentials in (SVC_CREDS, the drop-in's %d), however written
# (canon). It fails for any other value. Only with credentials (creds=1).
cred_name() {
	local c d
	case $1 in
	"" | . | ..) return 1 ;;
	*/*) ;;
	*)
		printf '%s\n' "$1"
		return 0
		;;
	esac
	case $1 in */ | */. | */..) return 1 ;; esac
	c=$(canon "$1") || return 1
	# The folder as canon writes it here too, in case a link on its path.
	d=$(canon "$SVC_CREDS") || d=$SVC_CREDS
	case $c in
	"$d"/*/*) return 1 ;;
	"$d"/?*) printf '%s\n' "${c#"$d"/}" ;;
	*) return 1 ;;
	esac
}

# both_roles sets both (and fix, how to mend it) when one secret would be
# both the master key and the read token, as the settings name them:
# ATLAS_MASTER_KEY_FILE naming the read token this script keeps (read_token
# with credentials, or its file), ATLAS_READ_TOKEN_FILE naming the master
# key this script keeps (master_key with credentials, or its file), or both
# naming one file or one credential. A credential is named by its name or
# by its path in the folder systemd hands it in (cred_name); a file by any
# path, also before it is there (same_file). A full path that is the same
# file now ([ -ef ], path_is) as the credential the service has loaded in
# the other role, $SVC_CREDS/read_token for ATLAS_MASTER_KEY_FILE or
# $SVC_CREDS/master_key for ATLAS_READ_TOKEN_FILE, counts too while that
# is there (Atlas running with credentials): a second view of the
# credentials folder (a bind mount, or a mount of / elsewhere) that canon
# cannot see through. The read token is handed to every scraper, so it
# must never be the master key, and replacing one (--new-read-token) would
# replace the other. both is empty when none is.
both_roles() {
	local m t mc="" tc=""
	both="" fix="remove that line"
	m=$(get_setting ATLAS_MASTER_KEY_FILE)
	t=$(get_setting ATLAS_READ_TOKEN_FILE)
	if [ "$creds" -eq 1 ]; then
		mc=$(cred_name "$m") || mc=""
		tc=$(cred_name "$t") || tc=""
	fi
	if [ "$mc" = read_token ] || same_file "$m" "$SECRETS/read_token" || path_is "$m" "$SVC_CREDS/read_token"; then
		both="ATLAS_MASTER_KEY_FILE in $ENVF names the read token this script keeps"
	elif [ "$tc" = master_key ] || same_file "$t" "$SECRETS/master_key" || path_is "$t" "$SVC_CREDS/master_key"; then
		both="ATLAS_READ_TOKEN_FILE in $ENVF names the master key this script keeps"
	elif [ -n "$mc" ] && [ "$mc" = "$tc" ]; then
		both="ATLAS_MASTER_KEY_FILE and ATLAS_READ_TOKEN_FILE in $ENVF name the same systemd credential"
		fix="remove one of the two lines"
	elif same_file "$m" "$t"; then
		both="ATLAS_MASTER_KEY_FILE and ATLAS_READ_TOKEN_FILE in $ENVF name the same file"
		fix="remove one of the two lines"
	fi
	return 0
}

# file_shown NAME VALUE prints how a message may name VALUE, the full path
# the setting NAME (ATLAS_MASTER_KEY_FILE or ATLAS_READ_TOKEN_FILE) gives:
# the path itself only when something is there (a file, a folder, a link,
# even a broken one), else "the file NAME names, which does not exist". A
# key or token pasted in place of a path can start with "/" too (base64
# does, 1 time in 64), and only a path that exists is surely a path (as
# credentialPath in cmd/atlas/main.go decides).
file_shown() {
	if [ -e "$2" ] || [ -L "$2" ]; then
		printf '%s' "$2"
	else
		printf 'the file %s names, which does not exist' "$1"
	fi
}

# named_in_settings FILE reports whether ATLAS_MASTER_KEY_FILE or
# ATLAS_READ_TOKEN_FILE, as the service gets them (get_setting), names FILE
# (path_is).
named_in_settings() {
	local name
	for name in ATLAS_MASTER_KEY_FILE ATLAS_READ_TOKEN_FILE; do
		if path_is "$(get_setting "$name")" "$1"; then return 0; fi
	done
	return 1
}

# can_run_as_atlas says why passwd cannot run as the atlas user, and fails,
# when setsid is missing or cannot wait for the program it runs (-w, from
# util-linux 2.24), or both runuser and setpriv are missing: trying again
# cannot help.
can_run_as_atlas() {
	if ! command -v setsid >/dev/null 2>&1 || ! setsid -w true >/dev/null 2>&1; then
		say "setsid is not installed, or it is too old to wait for the program it runs (-w, util-linux 2.24 or newer), so passwd cannot run as the atlas user away from this terminal." >&2
		return 1
	fi
	if ! command -v runuser >/dev/null 2>&1 && ! command -v setpriv >/dev/null 2>&1; then
		say "Neither runuser nor setpriv is installed, so the password cannot be set as the atlas user." >&2
		return 1
	fi
}

# as_atlas runs a command as the atlas user, in a new session with no
# controlling terminal; setsid -w waits for it and returns its exit code.
# The environment is emptied as root first, but for PATH (env -i), so the
# command starts as the atlas user with only PATH and what runuser adds
# (HOME, SHELL, USER, LOGNAME), never the caller's environment.
as_atlas() {
	if command -v runuser >/dev/null 2>&1; then
		env -i PATH="$PATH" setsid -w runuser -u atlas -- "$@"
	else
		env -i PATH="$PATH" setsid -w setpriv --reuid=atlas --regid=atlas --init-groups -- "$@"
	fi
}

# --- uninstall, purge ------------------------------------------------------------

if [ "$action" = uninstall ] || [ "$action" = purge ]; then
	systemctl disable --now atlas.service 2>/dev/null || true
	rm -f "$UNIT" "$BIN" "$DROPIN"
	rmdir "$DROPINS" 2>/dev/null || true
	if [ "$action" = purge ]; then
		made_user=0
		[ -f "$MADE_USER" ] && made_user=1
		rm -rf "$DROPINS" "$ETC" "$DATA"
		systemctl daemon-reload
		if [ "$made_user" -eq 1 ] && id atlas >/dev/null 2>&1; then
			userdel atlas
		elif id atlas >/dev/null 2>&1; then
			say "The atlas account was not made by this script, so it stays."
		fi
		say "Atlas is removed, with its settings, key and data."
	else
		systemctl daemon-reload
		say "Atlas is removed. Its settings and key ($ETC) and data ($DATA) stay; --purge removes them."
	fi
	exit 0
fi

# --- pre-flight -----------------------------------------------------------------

# Checks that stop the run before anything is built, installed or changed.
# The settings file must be in the plain forms get_setting reads as systemd
# does (plain_settings): every decision on the keys rests on it. With
# encrypted credentials: a credential that is a link to nothing, or not a
# regular file, would read as no key at all, and a new one would replace
# it; a key in $SECRETS that is a link, or not a regular file, with no
# credential of its name yet cannot be moved into one (and no second
# master key is ever made beside it); and the clean-up of key files left
# beside credentials compares keys with sha256sum. A setting naming the
# read token this script keeps needs a token to name, and one secret must
# never be both the master key and the read token. With --terminal:
# passwd must be able to run as the atlas user, away from this terminal
# (can_run_as_atlas).
if ! why=$(plain_settings); then
	die "$ENVF: $why, which systemd reads in a way this script does not. Write each setting on a line of its own as NAME=value, with no backslash, and with quotes, if any, only around the whole value; then run this again. Nothing was changed"
fi
# ATLAS_MASTER_KEY_FILE and ATLAS_READ_TOKEN_FILE as Atlas reads them
# (credentialPath in cmd/atlas/main.go): a full path, or a name without a
# "/" that names a systemd credential the drop-in hands over. With
# credentials that is master_key for the master key, read_token for the
# read token, and any other name a credential in $CREDS has. Atlas refuses
# every other value: a relative path, or a name with no such credential
# (without credentials, any name). The run stops on one here, and names
# only the setting: the value could be a key or token pasted in place of
# a path. ATLAS_READ_TOKEN_FILE=read_token is let through here without
# credentials too (manage_read_token sets it to the file); the check below
# stops the run when there is no read token for it to name. A full path
# that goes through /proc or /dev/fd, as written or once canon has
# followed the links on it, stops the run too (proc_path): Atlas never
# needs one, and what it names depends on the process that opens it
# (/proc/self/root, /proc/thread-self/root, /proc/self/cwd, /dev/fd/N), so
# the check of one secret in both roles below cannot see the file it is.
# So does a full path whose way canon cannot check, once its links make
# it longer than the system lets one path be (R10R-1): Atlas refuses it
# as one it cannot check, whatever it leads to, and the check of one
# secret in both roles cannot follow it before its file is there.
for name in ATLAS_MASTER_KEY_FILE ATLAS_READ_TOKEN_FILE; do
	v=$(get_setting "$name")
	case $v in
	"") continue ;;
	/*)
		rc=0
		proc_path "$v" || rc=$?
		case $rc in
		0) die "$name in $ENVF names a file through /proc or /dev/fd, which Atlas never needs and this script cannot check (the value is not shown, since it could be the key or token itself): give the file's own full path, or remove that line, then run this again. Nothing was changed" ;;
		2) die "$name in $ENVF names a path that, once the links on it are followed, is longer than the system lets one path be, which Atlas refuses as one it cannot check, and so does this script (the value is not shown, since it could be the key or token itself): give the file's own full path, or remove that line, then run this again. Nothing was changed" ;;
		esac
		continue
		;;
	*/*) die "$name in $ENVF is a relative path, which Atlas refuses: it must start with / (the value is not shown, since it could be the key or token itself). Fix that line or remove it, then run this again. Nothing was changed" ;;
	esac
	case $name:$v in
	ATLAS_READ_TOKEN_FILE:read_token) continue ;;
	ATLAS_MASTER_KEY_FILE:master_key) handed=1 ;;
	*)
		handed=0
		if valid_name "$v" && [ -f "$CREDS/$v.cred" ]; then handed=1; fi
		;;
	esac
	[ "$creds" -eq 0 ] || [ "$handed" -eq 0 ] || continue
	die "$name in $ENVF names no folder, and no systemd credential of that name is handed to Atlas here, so Atlas would refuse it: give the full path of the file (one that starts with /), or remove that line (the value is not shown, since it could be the key or token itself). Then run this again. Nothing was changed"
done
if [ "$creds" -eq 1 ]; then
	for name in master_key read_token; do
		if { [ -L "$CREDS/$name.cred" ] || [ -e "$CREDS/$name.cred" ]; } && [ ! -f "$CREDS/$name.cred" ]; then
			die "$CREDS/$name.cred is a link to nothing (or not a regular file), so this script would take it for no key and make a new one in its place. Put the encrypted credential itself there, then run this again. Nothing was changed"
		fi
	done
	for name in master_key read_token; do
		if { [ -L "$SECRETS/$name" ] || { [ -e "$SECRETS/$name" ] && [ ! -f "$SECRETS/$name" ]; }; } && [ ! -e "$CREDS/$name.cred" ]; then
			die "$SECRETS/$name is a link (or not a regular file), and there is no encrypted credential $CREDS/$name.cred yet, so this script cannot move it into one. Replace the link with the file it points to, then run this again. Nothing was changed"
		fi
	done
	command -v sha256sum >/dev/null 2>&1 ||
		die "sha256sum (from coreutils) is not installed: with encrypted credentials this script compares a key file left in $SECRETS with its credential using it. Install it, then run this again. Nothing was changed"
fi
# ATLAS_READ_TOKEN_FILE naming the read token this script keeps (own_token:
# read_token, the file by any path, or with credentials the credential's
# path in /run/credentials/atlas.service), when there is none and this run makes
# none (no --read-token or --new-read-token), would keep Atlas from
# starting: the run stops here, not after the account, the program and the
# master key. A token is there when key_exists finds it, or, with
# credentials, as a file in $SECRETS that move_keys turns into one (a link
# or anything else that is not a regular file stopped the run above).
# manage_read_token keeps the same stop, for a token that goes during the
# run.
if [ "$read_token" -eq 0 ] && own_token "$(get_setting ATLAS_READ_TOKEN_FILE)"; then
	if ! key_exists read_token && ! { [ "$creds" -eq 1 ] && [ -f "$SECRETS/read_token" ]; }; then
		die "ATLAS_READ_TOKEN_FILE in $ENVF names the read token this script keeps, but there is none, so Atlas could not start. Run this again with --read-token to make a new one (then give it to the scrapers), or remove that line to turn /metrics off. Nothing was changed"
	fi
fi
# One secret in both roles (both_roles): the run stops here on any, whatever
# the options, and names only the settings. A file is named by any path,
# also before it is there: a "//", "." or ".." part, or a link made ahead,
# names the key this run makes. A credential is named by its name or its
# path in the folder systemd hands it in, and, while the service has it
# there, by any full path that is that file ([ -ef ]: another mount's view
# of the folder). both_roles runs again once the keys are there (below),
# for what only a file that is there shows.
both_roles
if [ -n "$both" ]; then
	die "$both: the read token is handed to every scraper, so it must never be the master key (and replacing one would replace the other). Give each its own file, or $fix, then run this again. Nothing was changed"
fi
# The master key and the read token this script keeps must be two files
# (with credentials, two credentials), whatever the settings name: a link
# or a hard link that makes them one would hand the master key to every
# scraper, and --new-read-token, which replaces the read token in its
# place, would replace the master key with it (every setting saved in the
# web UI lost). A file is compared by any path, also before it is there
# (same_file: a link made ahead). This sees what is there when the run
# starts; the check after the keys sees a file made later only as the
# settings name it.
one_file=""
if same_file "$SECRETS/master_key" "$SECRETS/read_token"; then
	one_file="$SECRETS/master_key and $SECRETS/read_token"
elif same_file "$CREDS/master_key.cred" "$CREDS/read_token.cred"; then
	one_file="$CREDS/master_key.cred and $CREDS/read_token.cred"
fi
[ -z "$one_file" ] ||
	die "$one_file are one file (a link or a hard link joins them): the read token is handed to every scraper, so it must never be the master key, and replacing it (--new-read-token) would replace the master key too. Give each a file of its own, then run this again. Nothing was changed"
if [ "$mode" = terminal ] && ! can_run_as_atlas; then
	die "--terminal cannot set the password on this machine (see above): install util-linux's setsid (2.24 or newer) and runuser or setpriv, then run this again, or use --gui for browser setup. Nothing was changed"
fi

# --- questions ---------------------------------------------------------------

# Asked before anything is built, installed or changed, so the "here"
# answer is checked (can_run_as_atlas) before useradd, as --terminal is in
# the pre-flight. A first install has no settings file yet. The answers are
# kept here and written into the settings file once it is installed, after
# the password step, so a run that stops there has changed no setting.
new=0
[ -f "$ENVF" ] || new=1

# Where to choose the admin password: asked once, on a first install with a
# terminal.
if [ -z "$mode" ]; then
	mode=gui
	if [ "$new" -eq 1 ] && [ "$prompt" -eq 1 ]; then
		say ""
		while :; do
			answer=$(ask "Choose the admin password in the browser with a setup code (recommended) or here? [browser/here]")
			case $answer in
			"" | [bB]*) break ;;
			[hH]*)
				# Only where passwd can run as the atlas user: else
				# the run would stop at the password step.
				if can_run_as_atlas; then
					mode=terminal
					break
				fi
				say "  Then answer browser, or install util-linux's setsid (2.24 or newer) and runuser or setpriv and run this again."
				;;
			*) say "  Answer browser or here." ;;
			esac
		done
	fi
fi

# How browsers reach Atlas: asked on a first install with a terminal.
proxy=""
allow_http=0
if [ "$new" -eq 1 ] && [ "$prompt" -eq 1 ]; then
	say ""
	while :; do
		proxy=$(ask "Your reverse proxy's address, if Atlas will be behind one (empty if not)")
		# Addresses and ranges only: the answer becomes a line of the
		# settings file (setting), where a quote or a backslash would
		# change how systemd reads that line and the ones after it.
		case $proxy in
		*[![:alnum:].:/,%_\ -]*) say "  Give the address, or addresses and ranges with commas between them (192.0.2.10, 2001:db8::/64), or nothing." ;;
		*) break ;;
		esac
	done
	if [ -z "$proxy" ]; then
		answer=$(ask "No reverse proxy: allow signing in over plain HTTP? Only on a network you trust [y/N]")
		case $answer in
		[yY]*) allow_http=1 ;;
		*) say "  Then give Atlas a certificate: set ATLAS_TLS_CERT_FILE and ATLAS_TLS_KEY_FILE in $ENVF." ;;
		esac
	fi
fi

# --- build -----------------------------------------------------------------

# go_new_enough asks the Go found here, in this repository and with
# GOTOOLCHAIN=local as the build below runs it, so an older Go never fetches
# the newer toolchain go.mod names just to pass this check. That Go must be
# 1.27.4 or newer, by major, minor and patch (go1.27.10 is newer than
# go1.27.4): Go 1.27.3 has GO-2026-6859, a crash in the HTTP/1 server, and
# Atlas serves HTTP. After the version may come a blank and more (" X:" and
# the experiments the toolchain was built with, or a distribution's own
# note); a release candidate or beta (go1.28rc1) counts as its .0. Any
# other version (a development build) is refused: build with that Go
# yourself and pass the program with --binary.
go_version() { (cd "$HERE" && GOTOOLCHAIN=local go env GOVERSION 2>/dev/null); }
go_new_enough() {
	local v
	v=$(go_version) || return 1
	# Go toolchains permit a vendor suffix; compare the base version.
	v=${v%%-*}
	[[ $v =~ ^go([0-9]{1,4})\.([0-9]{1,4})(\.([0-9]{1,4})|(rc|beta)[0-9]{1,4})?(\ .*)?$ ]] || return 1
	local major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]} patch=${BASH_REMATCH[4]:-0}
	[ "$major" -gt 1 ] || { [ "$major" -eq 1 ] && { [ "$minor" -gt 27 ] || { [ "$minor" -eq 27 ] && [ "$patch" -ge 4 ]; }; }; }
}

version=$(git -C "$HERE" describe --always --dirty 2>/dev/null || echo dev)
ldflags="-s -w -X main.version=$version"
if [ -n "$binary" ]; then
	[ -f "$binary" ] || die "no such file: $binary"
	cp -- "$binary" "$tmp/atlas"
elif [ -f "$HERE/go.mod" ] && command -v go >/dev/null && go_new_enough; then
	say "Building Atlas $version with $(go_version)..."
	(cd "$HERE" && CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local GOCACHE="$tmp/cache" GOPATH="$tmp/gopath" \
		go build -ldflags "$ldflags" -o "$tmp/atlas" ./cmd/atlas)
elif [ -f "$HERE/go.mod" ] && command -v docker >/dev/null; then
	image=$(awk '/^FROM / {for (i = 2; i <= NF; i++) if ($i ~ /^golang/) {print $i; exit}}' "$HERE/Dockerfile")
	[ -n "$image" ] || die "cannot find the Go image in the Dockerfile"
	say "Building Atlas $version in $image..."
	docker run --rm -v "$HERE:/src:ro" -v "$tmp:/out" -w /src -e CGO_ENABLED=0 -e GOFLAGS=-trimpath \
		-e GOCACHE=/tmp/cache "$image" go build -ldflags "$ldflags" -o /out/atlas ./cmd/atlas
else
	die "install Go 1.27.4 or newer (Go 1.27.3 has GO-2026-6859, a crash in the HTTP/1 server), or Docker, and run this again. Or use the container (docs/install.md)."
fi
# A noexec temporary folder stops here: running the program fails (126).
"$tmp/atlas" help >/dev/null 2>&1 ||
	die "the program does not run from $tmp: it was built for another machine, or that folder does not allow running programs (noexec). Then run this again with TMPDIR given after sudo, for example: sudo TMPDIR=/var/tmp $self (with the same options); a TMPDIR set or exported before sudo is dropped. The folder must allow running programs, be owned by root and not be writable by other users (or be sticky, like /var/tmp), and, with --terminal, the atlas user must be able to reach it"
version=$("$tmp/atlas" version 2>/dev/null || printf '%s' "$version")

# --- user and folders ---------------------------------------------------------

# primary_members GID prints, comma-separated, the accounts other than atlas
# whose primary group is GID. getent group lists only supplementary members,
# so these are read from the passwd database (or /etc/passwd).
primary_members() {
	{ getent passwd 2>/dev/null || cat /etc/passwd; } |
		awk -F: -v g="$1" '$4 == g && $1 != "atlas" { printf "%s%s", sep, $1; sep = "," }'
}

# atlas_entry prints the atlas account's passwd entry.
atlas_entry() { getent passwd atlas 2>/dev/null || awk -F: '$1 == "atlas"' /etc/passwd; }

# defs_value NAME FILE prints "=" and the value that the last line of FILE
# (login.defs) that sets NAME gives it: all of that line after the name,
# but for the blanks before and after the name and the blanks and carriage
# return at its end. It prints nothing when no line sets NAME, or when FILE
# cannot be read.
defs_value() {
	awk -v k="$1" '{ sub(/[ \t\r]+$/, "") } $1 == k { v = $0; sub(/^[ \t]+/, "", v); v = substr(v, length(k) + 1); sub(/^[ \t]+/, "", v); f = 1 } END { if (f) print "=" v }' "$2" 2>/dev/null
}

# plain_number VALUE reports whether VALUE is a number as this script reads
# one in login.defs: decimal digits alone, with no leading 0 (0 alone is
# one), and small enough for [ to compare (an error from [ is a no).
plain_number() {
	case $1 in "" | *[!0-9]* | 0?*) return 1 ;; esac
	[ "$1" -ge 0 ] 2>/dev/null
}

# check_existing_user accepts an existing atlas account only if it is a
# system account with no login shell: the account's shell could otherwise
# read Atlas's data. check_atlas_ids then checks who shares its IDs. The
# highest system user ID is SYS_UID_MAX in login.defs: the last line that
# sets it, and all of that line after the name, but for blanks and a
# carriage return at its end, as plain decimal digits. With no such line,
# it is UID_MIN - 1 when the last UID_MIN line, read the same way, is at
# most 1000 (shadow's useradd is recalled to default SYS_UID_MAX to
# UID_MIN - 1; not checked against shadow's source), and 999, the usual
# value, when UID_MIN is higher or there is no UID_MIN line either: never
# more than 999, so never looser than 999 alone. That is all this script
# reads: it does not claim to read the file as shadow's tools do. Any other
# value of the line it reads stops the run before it changes anything: one
# that is not plain decimal digits (0x3E7 or 0777, which a C number parse
# would read in hex or octal; +999; quotes; a comment after the number;
# none at all) or one too large for [ to compare. So does any error from [
# in the comparison itself (a user ID too large for it): that is written so
# that only a plain yes lets the run go on.
check_existing_user() {
	local entry uid shell sys_max uid_min defs=/etc/login.defs
	entry=$(atlas_entry)
	uid=$(printf '%s' "$entry" | cut -d: -f3)
	shell=$(printf '%s' "$entry" | cut -d: -f7)
	sys_max=$(defs_value SYS_UID_MAX "$defs") || sys_max=""
	if [ -n "$sys_max" ]; then
		plain_number "${sys_max#=}" ||
			die "SYS_UID_MAX in $defs is not a number this script can read (decimal digits alone after the name, with no leading 0 and no comment, and not too large), so it cannot tell whether the existing atlas account is a system account: write it as one (999 on most systems), then run this again. Nothing was changed"
		sys_max=${sys_max#=}
	else
		uid_min=$(defs_value UID_MIN "$defs") || uid_min=""
		sys_max=999
		if [ -n "$uid_min" ]; then
			plain_number "${uid_min#=}" ||
				die "UID_MIN in $defs is not a number this script can read (decimal digits alone after the name, with no leading 0 and no comment, and not too large), and there is no SYS_UID_MAX line, so it cannot tell whether the existing atlas account is a system account: write it as one (1000 on most systems), or add a SYS_UID_MAX line (999 on most systems), then run this again. Nothing was changed"
			uid_min=${uid_min#=}
			if [ "$uid_min" -le 1000 ]; then sys_max=$((uid_min - 1)); fi
		fi
	fi
	case $uid in "" | *[!0-9]*) die "cannot read the existing atlas account; remove it or rename it, then run this again" ;; esac
	{ [ "$uid" -ne 0 ] && [ "$uid" -le "$sys_max" ]; } 2>/dev/null ||
		die "an account named atlas already exists and is not a system account (uid $uid); remove it or rename it, then run this again"
	case $shell in
	*/nologin | */false) ;;
	*) die "the existing atlas account has a login shell ($shell); Atlas's account must have none. Remove it or set its shell to nologin, then run this again" ;;
	esac
}

# check_atlas_ids accepts the atlas account, new or existing, only if it
# shares its IDs with no one: its group is atlas, no other group has that
# group's ID, no account other than atlas is in the group (supplementary or
# primary), and no other account has its user ID. The group can read the
# master key file, and an account with Atlas's user ID is Atlas.
check_atlas_ids() {
	local entry uid gid groups others
	entry=$(atlas_entry)
	uid=$(printf '%s' "$entry" | cut -d: -f3)
	gid=$(printf '%s' "$entry" | cut -d: -f4)
	case $uid:$gid in *[!0-9:]* | :* | *:) die "cannot read the atlas account; remove it or rename it, then run this again" ;; esac
	[ "$(id -gn atlas)" = atlas ] || die "the atlas account's group is not atlas; remove the account, then run this again"
	groups=$(getent group 2>/dev/null || cat /etc/group) || die "cannot read the group database"
	others=$(printf '%s\n' "$groups" | awk -F: -v g="$gid" '$3 == g && $1 != "atlas" { printf "%s%s", sep, $1; sep = "," }')
	[ -z "$others" ] || die "other groups have the atlas group's ID $gid ($others), so their members could read Atlas's master key; remove them or give them another ID, then run this again"
	others=$(printf '%s\n' "$groups" | awk -F: -v g="$gid" '$3 == g {
		n = split($4, m, ",")
		for (i = 1; i <= n; i++) if (m[i] != "" && m[i] != "atlas") { printf "%s%s", sep, m[i]; sep = "," }
	}')
	[ -z "$others" ] || die "the atlas group has other members ($others), who could read Atlas's master key; remove them, then run this again"
	others=$(primary_members "$gid")
	[ -z "$others" ] || die "other accounts have the atlas group as their primary group ($others), so they could read Atlas's master key; give them another group, then run this again"
	others=$({ getent passwd 2>/dev/null || cat /etc/passwd; } |
		awk -F: -v u="$uid" '$3 == u && $1 != "atlas" { printf "%s%s", sep, $1; sep = "," }')
	[ -z "$others" ] || die "other accounts have the atlas account's user ID $uid ($others), so they are Atlas; remove them or give them another ID, then run this again"
}

nologin=$(command -v nologin || echo /usr/sbin/nologin)
made_user=0
if id atlas >/dev/null 2>&1; then
	check_existing_user
elif getent group atlas >/dev/null 2>&1; then
	die "a group named atlas exists without an atlas account; remove it (it would be able to read the master key), then run this again"
else
	useradd --system --user-group --home-dir "$DATA" --no-create-home --shell "$nologin" atlas
	made_user=1
fi
install -d -m 0750 -o root -g atlas "$ETC"
if [ "$made_user" -eq 1 ]; then
	: >"$MADE_USER"
	chmod 0600 "$MADE_USER"
fi
# A new account too: useradd may give it IDs that other entries already
# use (a primary group with no group entry, for example).
check_atlas_ids
install -d -m 0700 -o atlas -g atlas "$DATA"

# --- the admin password, here, before anything is installed -------------------

# With --terminal this script, as root, reads the admin password from the
# terminal, twice and with echo off, and hands it to `atlas passwd` on a
# pipe. passwd runs as the atlas user (runuser, or setpriv where runuser is
# missing), so the file it writes is Atlas's own and no chown follows, and
# in a session of its own (setsid) with its standard input, output and
# error all pipes to this script: no process of the atlas user ever holds
# the admin's terminal, as an open file or as its controlling terminal, and
# what passwd says reaches the terminal with its control characters
# removed, so a compromised Atlas service cannot reach the terminal through
# passwd. The password goes only through shell variables and bash's builtin
# printf into that pipe, untraced (no_trace): never argv, the environment,
# the output or a file.

# passwd_when prints when --terminal sets the password: before anything is
# installed when no password file exists yet, so browser setup never opens
# (and no setup code is made); after the service starts on an upgrade that
# has one. Nothing without --terminal.
passwd_when() {
	[ "$mode" = terminal ] || return 0
	if [ -e "$DATA/admin.json" ] || [ -L "$DATA/admin.json" ]; then echo after; else echo before; fi
}
pw_when=$(passwd_when)

# pw_stop CODE ends the run at the password step with CODE (1, or 129 for
# a SIGHUP, 130 for Ctrl-C, 131 for Ctrl-\, 143 for a SIGTERM), with the
# terminal's echo back on, and says what was and was not done.
pw_stop() {
	restore_tty
	if [ "$pw_when" = after ]; then
		printf 'atlas install: %s\n' "stopped at the password step. Atlas $version is installed and running; the password set before still works, unless passwd said above that it saved a new one" >&2
		exit "$1"
	fi
	[ ! -e "$UNIT" ] || say "The Atlas service an earlier run installed was left as it was: its program, settings and keys are unchanged, and it was not restarted." >&2
	if [ -e "$DATA/admin.json" ]; then
		printf 'atlas install: %s\n' "stopped after the password was saved, so the program, settings, keys and service were not installed or changed, and Atlas was not started; run this again to install it (the password is kept)" >&2
	else
		printf 'atlas install: %s\n' "no password set, so the program, settings, keys and service were not installed or changed, and Atlas was not started; run this again with --terminal, or with --gui for browser setup" >&2
	fi
	exit "$1"
}

# pw_traps: Ctrl-C (130), Ctrl-\ (131) or a SIGTERM (143) at a prompt ends
# the run at once and says what was done. A SIGHUP (the terminal is gone,
# so no one reads a word) ends it with 129 through the EXIT trap, which
# sets the terminal back and removes the temporary folder.
pw_traps() {
	trap 'printf "\n" >&2; pw_stop 130' INT
	trap 'printf "\n" >&2; pw_stop 131' QUIT
	trap 'printf "\n" >&2; pw_stop 143' TERM
	trap 'exit 129' HUP
}

# pw_try PROGRAM asks once: the password, then the same again, and on a
# match hands it to PROGRAM passwd and shows what passwd said. It returns
# passwd's exit code, or 1 for an empty password or a mismatch; at the end
# of the terminal's input it sets pw_eof=1. read has no time limit, so a
# line typed only in part is never taken.
pw_try() {
	local pw="" again="" out="" rc=0
	printf 'New admin password (at least 12 characters): ' >&2
	if ! IFS= read -rs pw </dev/tty; then
		printf '\n' >&2
		pw=""
		unset pw
		pw_eof=1
		return 1
	fi
	printf '\n' >&2
	if [ -z "$pw" ]; then
		say "The password is empty." >&2
		return 1
	fi
	printf 'Same password again: ' >&2
	if ! IFS= read -rs again </dev/tty; then
		printf '\n' >&2
		pw="" again=""
		unset pw again
		pw_eof=1
		return 1
	fi
	printf '\n' >&2
	if [ "$pw" != "$again" ]; then
		pw="" again=""
		unset pw again
		say "The two passwords do not match." >&2
		return 1
	fi
	again=""
	unset again
	# passwd has the password from here on: Ctrl-C, Ctrl-\, a SIGTERM or a
	# SIGHUP now waits for it to end, and set_password then ends the run,
	# after what passwd said. (passwd, in a session of its own, gets no
	# signal from the terminal: one that hangs is stopped with
	# sudo pkill -u atlas -f 'atlas passwd'.) passwd gets only the data
	# folder and a system PATH from the environment (env -i, after as_atlas
	# emptied it before the switch to the atlas user), and of this script's
	# descriptors beyond its standard input, output and error, none from 3
	# to 9 (sudo closes any others the caller had open).
	trap 'pw_sig=130' INT
	trap 'pw_sig=131' QUIT
	trap 'pw_sig=143' TERM
	trap 'pw_sig=129' HUP
	# env reads every word with a "=" before the program as a setting, so
	# the program is handed to sh as $0, never to env: a temporary folder
	# with "=" in its path would otherwise run the system's passwd.
	# shellcheck disable=SC2016 # $0 is for sh, not this shell
	out=$(builtin printf '%s\n' "$pw" 2>/dev/null |
		as_atlas env -i ATLAS_DATA_DIR="$DATA" PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/sh -c 'exec "$0" passwd' "$1" \
			2>&1 3<&- 4<&- 5<&- 6<&- 7<&- 8<&- 9<&-) || rc=$?
	pw=""
	unset pw
	pw_traps
	# What passwd said, as printable ASCII, tab and newline only: an escape
	# sequence (7-bit, or 8-bit C1 such as CSI 0x9b, raw or in UTF-8) could
	# retitle, rewrite or query the admin's terminal.
	if [ -n "$out" ]; then
		if [ "$rc" -eq 0 ]; then
			printf '%s\n' "$out" | LC_ALL=C tr -cd '\011\012\040-\176'
		else
			printf '%s\n' "$out" | LC_ALL=C tr -cd '\011\012\040-\176' >&2
		fi
	fi
	out=""
	return "$rc"
}

# set_password PROGRAM sets the admin password with PROGRAM passwd: the
# program this run installs, from the script's temporary folder before it
# is installed, or once it is. Up to 3 tries: a mismatch, an empty password
# or one passwd refuses (it says why) each use one. It returns 0 once
# passwd took one; 1 after 3 tries, or at once when the terminal's input
# ends; 127 when passwd cannot run as the atlas user; and passwd's 126,
# 127, 130, 131 or 143 at once. Ctrl-C, Ctrl-\, a SIGTERM or a SIGHUP ends
# the run: at once at a prompt, and once passwd is done while it runs.
set_password() {
	local tries=0 rc=1
	# The password is never traced: xtrace, functrace and a DEBUG trap (from
	# bash -x, SHELLOPTS or BASH_ENV) go off here (no_trace), and xtrace
	# comes back once the password is gone.
	no_trace
	if ! can_run_as_atlas; then
		trace_back
		return 127
	fi
	tty_saved=$(stty -g </dev/tty 2>/dev/null) || tty_saved=""
	pw_eof=0
	pw_sig=0
	pw_traps
	while [ "$tries" -lt 3 ]; do
		tries=$((tries + 1))
		rc=0
		pw_try "$1" || rc=$?
		[ "$pw_sig" -eq 0 ] || pw_stop "$pw_sig"
		if [ "$pw_eof" -eq 1 ]; then
			say "The terminal's input ended." >&2
			break
		fi
		case $rc in 0 | 126 | 127 | 130 | 131 | 143) break ;; esac
		[ "$tries" -ge 3 ] || say "No password was set; try again ($((tries + 1)) of 3)."
	done
	trap - INT TERM HUP
	trap 'exit 131' QUIT
	restore_tty
	trace_back
	return "$rc"
}

# Before: the new program, still in the script's temporary folder (which
# the atlas user may pass through, not list), sets the password. With no
# password set (3 failed tries; Ctrl-C, Ctrl-\, a SIGTERM, the end of the
# terminal's input, no way to run it as the atlas user (127) or a program
# it cannot run (126) stop at once), the script stops here, before the
# program, the settings, the keys or the unit are installed or changed, so
# nothing it installs can start later on its own, and a service an earlier
# run installed keeps running as it was.
if [ "$pw_when" = before ]; then
	chmod 0711 "$tmp"
	chmod 0755 "$tmp/atlas"
	say ""
	rc=0
	set_password "$tmp/atlas" || rc=$?
	if [ "$rc" -ne 0 ] || [ ! -e "$DATA/admin.json" ]; then
		[ "$rc" -ne 126 ] || say "The new program could not run from $tmp as the atlas user: the atlas user cannot reach that folder, or it does not allow running programs (noexec). Run this again with TMPDIR given after sudo, set to a folder the atlas user can reach and that allows running programs, for example: sudo TMPDIR=/var/tmp $self --terminal (with the same options); a TMPDIR set or exported before sudo is dropped. The folder must be owned by root and not be writable by other users (or be sticky, like /var/tmp). Or use --gui for browser setup." >&2
		case $rc in 129 | 130 | 131 | 143) ;; *) rc=1 ;; esac
		pw_stop "$rc"
	fi
fi

# --- program, settings, keys --------------------------------------------------

install -m 0755 -o root -g root "$tmp/atlas" "$BIN"

if [ "$new" -eq 1 ]; then
	install -m 0640 -o root -g atlas "$HERE/packaging/atlas.env" "$ENVF"
	[ -z "$proxy" ] || setting ATLAS_TRUSTED_PROXIES "$proxy"
	[ "$allow_http" -eq 0 ] || setting ATLAS_ALLOW_HTTP 1
fi
prepare_keys
manage_read_token
# The pre-flight's check again, now that the keys are there: [ -ef ] finds
# a file this run made by any path the kernel takes to it, which comparing
# paths cannot see (a bind mount, a file system that ignores case, a link
# made while the run went on). It stops before the service is installed
# and Atlas restarts, but the settings file is read at Atlas's next start
# (a restart, a reboot, Restart=on-failure), so the stop says what the
# settings as left do. When this run changed ATLAS_READ_TOKEN_FILE
# (token_line) and the line as it was before puts no secret in both roles,
# that line is put back, so that the run itself never leaves Atlas a reason
# to refuse to start. When the line as it was puts one secret in both roles
# too (ATLAS_MASTER_KEY_FILE names the read token), the change stays:
# without it Atlas could load the read token as its master key, where with
# it Atlas refuses to start (it refuses a master key and a read token that
# are one file or one key). Only that change is ever put back: the move of
# a token file into a credential (move_keys) removed the file its old line
# named.
both_roles
if [ -n "$both" ]; then
	stop_both=$both stop_fix=$fix
	if [ "$token_line" -eq 1 ]; then
		cat "$ENVF" >"$tmp/env-with-token"
		cat "$tmp/env-before-token" >"$ENVF"
		both_roles
		if [ -z "$both" ]; then
			# No setting names a token made in this run now, so none takes
			# over at a restart (token_note).
			token_pending=0
			die "$stop_both: the read token is handed to every scraper, so it must never be the master key (and replacing one would replace the other). This run stopped before it installed the service and restarted Atlas, and put the ATLAS_READ_TOKEN_FILE line in $ENVF back as it was before the run, so the settings as left put no secret in both roles: give the read token a file of its own (the one named is the master key's by another path, such as a hard link or a bind mount), then run this again"
		fi
		cat "$tmp/env-with-token" >"$ENVF"
	fi
	stop_then="Atlas refuses to start when its master key and its read token are one file or one key"
	[ -n "$(get_setting ATLAS_READ_TOKEN_FILE)" ] ||
		stop_then="$stop_then; with no ATLAS_READ_TOKEN_FILE, it would load the read token this script keeps as its master key"
	# The note on the way out (token_note) would say the old read token
	# works until a restart, and to restart: with the settings as left,
	# Atlas refuses to start, as this stop says, so it is not given.
	token_pending=0
	die "$stop_both: the read token is handed to every scraper, so it must never be the master key (and replacing one would replace the other). This run stopped before it installed the service and restarted Atlas, but the settings as left in $ENVF put one secret in both roles, and $stop_then: give each its own file, or $stop_fix, before Atlas next starts (a restart or a reboot), then run this again"
fi
# From here on the drop-in matches the keys.
write_dropin
# ATLAS_MASTER_KEY_FILE in the settings overrides the drop-in: Atlas loads
# the key it names. master_elsewhere is how messages name it when it is not
# the key this script keeps: its path when something is there, else words
# that name the setting (file_shown), or, for another systemd credential (a
# name without a "/", which the pre-flight let through only with
# credentials, or a full path to one in the folder systemd hands it in),
# words that never hold the value. With credentials, master_key by its name
# or by that path (the drop-in's own %d/master_key) is this script's key.
master_elsewhere=""
master_setting=$(get_setting ATLAS_MASTER_KEY_FILE)
master_cred=""
[ "$creds" -eq 0 ] || master_cred=$(cred_name "$master_setting") || master_cred=""
if [ -n "$master_setting" ]; then
	if [ "$pinned_master" -eq 1 ]; then
		say "Warning: ATLAS_MASTER_KEY_FILE in $ENVF names $SECRETS/master_key, so that key stays a file Atlas loads; remove that line and run this again to encrypt it."
	elif [ "$creds" -eq 0 ] && path_is "$master_setting" "$SECRETS/master_key"; then
		say "Warning: ATLAS_MASTER_KEY_FILE in $ENVF names the master key this script keeps, which the service is given anyway; remove that line."
	elif [ "$master_cred" = master_key ]; then
		# The credential the drop-in hands over: this script's own key.
		:
	elif [ -n "$master_cred" ] && valid_name "$master_cred" && [ -f "$CREDS/$master_cred.cred" ]; then
		master_elsewhere="another systemd credential"
		say "Warning: ATLAS_MASTER_KEY_FILE in $ENVF names another systemd credential (its name is not shown), so Atlas loads the master key from it, not the one this script keeps (encrypted in $CREDS). Removing that line switches Atlas to this script's key: the settings saved in the web UI with the other key would then no longer open, unless the two are the same key."
		say "  To keep using the other key instead, write it (systemd-creds decrypt) to a file at $SECRETS/master_key, remove $CREDS/master_key.cred and that line, and run this again: the file then becomes the credential."
	else
		master_elsewhere=$(file_shown ATLAS_MASTER_KEY_FILE "$master_setting")
		if [ "$creds" -eq 1 ]; then own="encrypted in $CREDS"; else own="in $SECRETS/master_key"; fi
		if [ "$master_elsewhere" != "$master_setting" ]; then
			# Nothing there: no key to keep using, and no path to show.
			say "Warning: ATLAS_MASTER_KEY_FILE in $ENVF names a file that does not exist (the value is not shown, since it could be a key pasted in place of a path), so Atlas does not use the master key this script keeps ($own). Write the full path of the key file on that line, or remove that line to switch Atlas to this script's key."
		else
			say "Warning: ATLAS_MASTER_KEY_FILE in $ENVF names $master_elsewhere, so Atlas loads the master key from that file, not the one this script keeps ($own). Removing that line switches Atlas to this script's key: the settings saved in the web UI with the key in $master_elsewhere would then no longer open, unless the two are the same key."
			if [ "$creds" -eq 1 ]; then
				say "  To keep using the key in $master_elsewhere instead, put that file at $SECRETS/master_key, remove $CREDS/master_key.cred and that line, and run this again: the file then becomes the credential."
			else
				say "  To keep using the key in $master_elsewhere instead, put that file at $SECRETS/master_key in place of the one there (keep a copy of that one), remove that line, and run this again."
			fi
		fi
	fi
fi

# --- service -----------------------------------------------------------------

install -m 0644 -o root -g root "$HERE/packaging/atlas.service" "$UNIT"
systemctl daemon-reload
# systemd now has the drop-in that names the credentials: key files left
# beside them can go.
drop_key_files
systemctl enable atlas.service >/dev/null 2>&1
systemctl restart atlas.service
if [ "$token_pending" -eq 1 ]; then
	token_pending=0
	say "The old read token stopped working when Atlas restarted. Give the new one to every scraper (Uptime Goblin, Prometheus)."
fi

listen=$(get_setting ATLAS_LISTEN)
ok=0
for _ in $(seq 1 20); do
	if ATLAS_LISTEN=${listen:-:8485} ATLAS_TLS_CERT_FILE=$(get_setting ATLAS_TLS_CERT_FILE) \
		"$BIN" healthcheck >/dev/null 2>&1; then
		ok=1
		break
	fi
	sleep 1
done
if [ "$ok" -ne 1 ]; then
	journalctl -u atlas.service -n 20 --no-pager >&2 || true
	die "Atlas did not start; the log is above. Fix $ENVF, then: sudo systemctl restart atlas"
fi

if [ "$pw_when" = after ]; then
	say ""
	rc=0
	set_password "$BIN" || rc=$?
	case $rc in
	0) ;;
	126) say "The password was not changed; the one set before still works. $BIN could not be run as the atlas user (the reason is above: a noexec mount, or its permissions or those of a folder above it). Fix that, then run this again with --terminal." ;;
	127) say "The password was not changed; the one set before still works. passwd cannot run as the atlas user here (the reason is above): install util-linux's setsid (2.24 or newer) and runuser or setpriv, then run this again with --terminal." ;;
	*) say "The password was not changed; the one set before still works. Run this again with --terminal to try again." ;;
	esac
fi

port=${listen##*:}
port=${port:-8485}
scheme=http
[ -z "$(get_setting ATLAS_TLS_CERT_FILE)" ] || scheme=https
# Never fatal: a missing hostname, or one without -I, leaves the fallback.
host=$({ hostname -I 2>/dev/null || true; } | awk '{print $1}')
# An IPv6 address goes in brackets in a URL.
case $host in
*:*) urlhost="[$host]" ;;
*) urlhost=${host:-this-machine} ;;
esac
say ""
say "Atlas $version is running."
say "  Open:       $scheme://$urlhost:$port"
if [ ! -e "$DATA/admin.json" ]; then
	say "  Setup code: sudo cat $DATA/setup-code"
	say "              (or: sudo -u atlas env ATLAS_DATA_DIR=$DATA $BIN setup-code)"
	say "              Open Atlas, enter the code and choose the admin password. The code"
	say "              is never logged; a new one replaces it 60 minutes after it was written."
fi
# Sign-in works from elsewhere with ATLAS_ALLOW_HTTP on (as Atlas reads it:
# 1, true, yes or on, in any case), a reverse proxy or a certificate.
case $(get_setting ATLAS_ALLOW_HTTP | tr '[:upper:]' '[:lower:]') in
1 | true | yes | on) remote=1 ;;
*) remote=0 ;;
esac
[ -z "$(get_setting ATLAS_TRUSTED_PROXIES)" ] && [ -z "$(get_setting ATLAS_TLS_CERT_FILE)" ] || remote=1
if [ "$remote" -eq 0 ]; then
	say "  Sign-in:    over plain HTTP only from this machine. From another, use"
	say "              ssh -L $port:127.0.0.1:$port you@${host:-this-machine}, then open http://127.0.0.1:$port"
	say "              (or put Atlas behind HTTPS: see $ENVF)."
fi
# What drop_key_files kept beside a credential (a different key, a link,
# a file it could not compare) is named here too: left_master, left_token.
if [ "$pinned_master" -eq 1 ]; then
	say "  Master key: in $SECRETS/master_key, not encrypted (ATLAS_MASTER_KEY_FILE in $ENVF names it)"
elif [ -n "$master_elsewhere" ]; then
	if [ "$creds" -eq 1 ]; then own="encrypted in $CREDS"; else own="in $SECRETS"; fi
	say "  Master key: Atlas loads $master_elsewhere (ATLAS_MASTER_KEY_FILE in $ENVF; see the warning above); the key this script keeps is $own$left_master"
elif [ "$creds" -eq 1 ]; then
	say "  Master key: encrypted in $CREDS$left_master"
else
	say "  Master key: in $SECRETS (systemd here cannot hand it to Atlas encrypted)"
fi
# The read token itself is never printed here: only how to read it.
if key_exists read_token && [ "$(get_setting ATLAS_READ_TOKEN_FILE)" = "$(managed_token)" ]; then
	if [ "$creds" -eq 1 ]; then
		say "  Read token: encrypted in $CREDS/read_token.cred$left_token; read it for Uptime Goblin or Prometheus with"
		say "              sudo systemd-creds decrypt --name=read_token $CREDS/read_token.cred -"
	else
		say "  Read token: in $SECRETS/read_token; read it for Uptime Goblin or Prometheus with"
		say "              sudo cat $SECRETS/read_token"
	fi
	say "              /metrics takes it over HTTPS, from this machine, or with ATLAS_ALLOW_HTTP=1."
elif [ "$pinned_token" -eq 1 ]; then
	say "  Read token: in $SECRETS/read_token, not encrypted (ATLAS_READ_TOKEN_FILE in $ENVF names it by another path)"
elif [ -n "$left_token" ]; then
	say "  Read token: not used by this script's settings${left_token}"
fi
say "  Settings:   $ENVF (then: sudo systemctl restart atlas)"
say "  Logs:       journalctl -u atlas -f"
