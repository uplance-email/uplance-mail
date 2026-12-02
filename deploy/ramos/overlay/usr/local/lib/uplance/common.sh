# Shared functions of the uplance-* commands (deploy/ramos, docs/RAMOS.md).
# POSIX sh (busybox ash). Sourced, never run.
#
# Layout:
#   /etc/uplance/          OS config from the apkovl (no secrets)
#   /data                  the encrypted volume (LUKS2), mounted by uplance-unlock
#   /data/host/            this host's settings + secrets: uplancemail.env,
#                          release.conf, github-token, releases/ (verified copies)
#   /data/mail/            UPLANCEMAIL_DATA_DIR (database, blobs, acme, ...)
#   /run/uplancemail/      RAM only: bin/uplancemail and the generated env

UPLANCE_CONF=${UPLANCE_CONF:-/etc/uplance/host.conf}
# shellcheck disable=SC1090
[ -r "$UPLANCE_CONF" ] && . "$UPLANCE_CONF"

: "${BOOT_LABEL:=UPLANCEBOOT}"
: "${DATA_MAPPER:=uplance-data}"
: "${DATA_MNT:=/data}"
: "${RELEASE_REPO:=uplance-email/uplance-mail}"
: "${RELEASE_SIGNER:=release@uplance}"
: "${RELEASE_NAMESPACE:=uplance-release}"
: "${ALLOWED_SIGNERS:=/etc/uplance/allowed_signers}"
: "${SERVICE_USER:=uplancemail}"
: "${TAMPER_SYSFS:=/sys}" # tests only

HOST_DIR=$DATA_MNT/host
MAIL_DIR=$DATA_MNT/mail
RELEASES_DIR=$HOST_DIR/releases
RUN_DIR=/run/uplancemail
BIN=$RUN_DIR/bin/uplancemail
ENV_FILE=$RUN_DIR/env
BASE_ENV=/etc/uplance/uplancemail.env
SITE_ENV=$HOST_DIR/uplancemail.env
LOCK_FILE=/run/uplance.lock
TAMPER_DIR=/run/uplance-tamper

say() { printf '%s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

# usage_header FILE prints the comment block at the top of a script.
usage_header() {
	awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$1"
}

need_root() {
	[ "$(id -u)" = 0 ] || die "run as root"
}

# lock: one uplance-* command at a time (unlock, update, lock).
lock() {
	exec 9>"$LOCK_FILE" || die "cannot open $LOCK_FILE"
	flock -n 9 || die "another uplance-* command is running"
}

data_mounted() { mountpoint -q "$DATA_MNT"; }

# data_suspended: the volume's mapping exists and is suspended (the tamper
# watcher ran cryptsetup luksSuspend: the key is gone from RAM and every
# access to /data blocks until luksResume).
data_suspended() {
	for d in /sys/block/dm-*; do
		[ -r "$d/dm/name" ] || continue
		[ "$(cat "$d/dm/name")" = "$DATA_MAPPER" ] || continue
		[ "$(cat "$d/dm/suspended" 2>/dev/null)" = 1 ]
		return
	done
	return 1
}

# ---------------------------------------------------------------- tamper watcher

# tamper_restart [start]: restart the uplance-tamper service if it runs; with
# "start", also start it when it is enabled in the default runlevel.
tamper_restart() {
	[ -x /etc/init.d/uplance-tamper ] || return 0
	if rc-service uplance-tamper status >/dev/null 2>&1 9>&-; then
		rc-service uplance-tamper restart >/dev/null 2>&1 9>&- || warn "could not restart uplance-tamper (rc-service uplance-tamper status)"
	elif [ "${1:-}" = start ] && [ -e /etc/runlevels/default/uplance-tamper ]; then
		rc-service uplance-tamper start >/dev/null 2>&1 9>&- || warn "could not start uplance-tamper (rc-service uplance-tamper status)"
	fi
}

# tamper_snapshot: record the devices present now in
# /run/uplance-tamper/devices.start, unless there is such a list already
# (uplance-tamper-run takes it when the service starts at boot, before the
# unlock; a resume seeds it from the baseline). When the watcher takes its
# baseline after the grace period, it reports watched devices that are not
# in this list, and devices whose identity differs from the one recorded
# here, to the owner. With the binary (uplancemail tamper snapshot) the list
# records identities like the baseline (USB vid:pid:serial, PCI ids, the
# medium); without it (at boot it is not installed yet) only the paths,
# marked "# paths only". Such a list gets the identities of its devices as
# soon as the binary is there (uplance-unlock calls this right after
# installing it); devices it does not list stay out.
tamper_snapshot() {
	mkdir -p "$TAMPER_DIR"
	chmod 0700 "$TAMPER_DIR"
	if [ -e "$TAMPER_DIR/devices.start" ]; then
		if [ "$(head -n 1 "$TAMPER_DIR/devices.start")" = "# paths only" ] && [ -x "$BIN" ]; then
			"$BIN" tamper snapshot -merge -sysfs "$TAMPER_SYSFS" -out "$TAMPER_DIR/devices.start" 2>/dev/null ||
				warn "could not add the device identities to the tamper watcher's list (an old release?); the grace window compares paths only"
		fi
		return 0
	fi
	if [ -x "$BIN" ] && "$BIN" tamper snapshot -sysfs "$TAMPER_SYSFS" -out "$TAMPER_DIR/devices.start" 2>/dev/null; then
		return 0
	fi
	{
		echo "# paths only"
		find "$TAMPER_SYSFS/devices" -name uevent -type f 2>/dev/null |
			sed -e "s,^$TAMPER_SYSFS,," -e 's,/uevent$,,' | sort
	} >"$TAMPER_DIR/devices.start.new" &&
		mv -f "$TAMPER_DIR/devices.start.new" "$TAMPER_DIR/devices.start"
}

# tamper_arm: after a successful unlock: forget the old baseline and any
# "off" or "tripped" state; the watcher takes a new baseline after its grace
# period (TAMPER_GRACE in /etc/conf.d/uplance-tamper).
tamper_arm() {
	mkdir -p "$TAMPER_DIR"
	chmod 0700 "$TAMPER_DIR"
	rm -f "$TAMPER_DIR/baseline" "$TAMPER_DIR/disarmed" "$TAMPER_DIR/tripped"
	tamper_snapshot || warn "could not list the devices for the tamper watcher's grace window"
	date -u +%Y-%m-%dT%H:%M:%SZ >"$TAMPER_DIR/unlocked"
	tamper_restart start
	if [ -e /etc/runlevels/default/uplance-tamper ]; then
		say "Tamper watcher: arms after its grace period (uplance-tamper status)."
	fi
}

# tamper_disarm: before the volume is locked on purpose (uplance-lock).
tamper_disarm() {
	rm -f "$TAMPER_DIR/unlocked" "$TAMPER_DIR/baseline" "$TAMPER_DIR/disarmed" "$TAMPER_DIR/tripped"
	tamper_restart
}

# tamper_check: compare the devices attached now with the watcher's baseline
# (uplancemail tamper check). Sets rc (0 = all in the baseline, 3 = some are
# not: listed in $foreign, one per line "<name> TAB <devpath> TAB <why>",
# anything else = cannot compare: the reason in check.err).
tamper_check() {
	rc=0
	foreign=
	if [ -x "$BIN" ]; then
		foreign=$("$BIN" tamper check -sysfs "$TAMPER_SYSFS" -state-dir "$TAMPER_DIR" 2>"$TAMPER_DIR/check.err") || rc=$?
	else
		rc=1
		echo "no Uplance Mail binary in RAM ($BIN)" >"$TAMPER_DIR/check.err"
	fi
	if [ "$rc" = 2 ]; then
		echo "the installed release has no 'uplancemail tamper check'" >"$TAMPER_DIR/check.err"
	fi
	return 0
}

# tamper_list FINDINGS: print tamper check's lines.
tamper_list() {
	printf '%s\n' "$1" | while IFS='	' read -r name devpath why; do
		if [ -n "$name" ]; then say "  $name: $why ($devpath)"; fi
	done
}

# tamper_names FINDINGS: the device names, comma separated (for a message).
tamper_names() {
	printf '%s\n' "$1" | cut -f1 | sed '/^$/d' | tr '\n' ',' | sed -e 's/,$//' -e 's/,/, /g'
}

# tamper_tell CMD: send a control command to the running watcher, which
# holds the bot token and sends the owner's Telegram message.
tamper_tell() {
	reply=
	if [ -S "$TAMPER_DIR/ctl" ] && [ -x "$BIN" ] &&
		reply=$("$BIN" tamper ctl -socket "$TAMPER_DIR/ctl" "$(printf '%s' "$1" | cut -c1-220)" 2>&1); then
		say "Telegram: $reply"
	else
		warn "could not send the Telegram message (watcher not answering or no bot): ${reply:-no answer}"
	fi
}

# tamper_resume [KEEP]: the volume was suspended by the watcher. Compare the
# devices attached now with the watcher's baseline (uplancemail tamper check:
# the watched subsystems, USB/PCI identities, the medium in sr0) and refuse
# while any device is not accounted for: the one that tripped it, a decoy
# added after it, a different device on a known port, a medium left in the
# drive. The new baseline would accept them. With KEEP (--keep-devices) list
# them, log them, ask for "JA" and tell the owner on Telegram. Then
# luksResume (passphrase as for cryptsetup open) and check again: a device
# plugged in while luksResume waited for the passphrase (and with KEEP one
# that was not confirmed) suspends the volume again at once (tamper_refuse).
# Only then the grace window is seeded with the baseline that passed (the
# tripped state stays until tamper_arm), and what is left of the server is
# stopped so that it starts cleanly.
tamper_resume() {
	keep=${1:-}
	say "The encrypted volume is SUSPENDED: the tamper watcher locked it."
	mkdir -p "$TAMPER_DIR"
	chmod 0700 "$TAMPER_DIR"
	if [ -r "$TAMPER_DIR/tripped" ]; then
		while read -r kind devpath desc; do
			say "  seen: ${desc:-unknown} (${kind:-?} ${devpath:-?})"
		done <"$TAMPER_DIR/tripped"
	fi
	tamper_check
	first=$rc
	confirmed=$foreign
	case $rc in
	0) say "  devices: all in the baseline" ;;
	3)
		say "Devices that are not in the baseline (attached now):"
		tamper_list "$foreign"
		[ -n "$keep" ] || die "remove these devices (or reboot), then run uplance-unlock again. If they are expected: uplance-unlock --keep-devices (they become part of the new baseline)."
		tamper_keep "$(tamper_names "$foreign")"
		;;
	*)
		say "Cannot compare the devices with the tamper watcher's baseline: $(head -n 3 "$TAMPER_DIR/check.err" 2>/dev/null)"
		[ -n "$keep" ] || die "reboot (then uplance-unlock), or uplance-unlock --keep-devices to resume without the check."
		tamper_keep "unbekannt (Prüfung fehlgeschlagen)"
		;;
	esac
	say "Resuming the volume (passphrase)... To start from scratch instead: reboot, then uplance-unlock."
	cryptsetup luksResume --tries 3 "$DATA_MAPPER" ||
		die "could not resume $DATA_MAPPER: reboot the server (reboot), then run uplance-unlock"

	# The same check again: luksResume waited for the passphrase, and a
	# device plugged in meanwhile would otherwise join the new baseline.
	tamper_check
	new=
	case $rc in
	0) ;;
	3)
		# With --keep-devices, the devices confirmed with JA may stay.
		new=$(printf '%s\n' "$foreign" | awk -v ok="$confirmed" '
			BEGIN { n = split(ok, a, "\n"); for (i = 1; i <= n; i++) seen[a[i]] = 1 }
			NF && !($0 in seen)')
		;;
	*)
		# Could not compare: fine only if it could not before either and
		# the owner confirmed that (--keep-devices).
		if [ "$first" = 0 ] || [ "$first" = 3 ]; then
			new=$(printf '?\t?\tthe check after the resume failed: %s' "$(head -n 1 "$TAMPER_DIR/check.err" 2>/dev/null)")
		fi
		;;
	esac
	[ -z "$new" ] || tamper_refuse "$new"
	rm -f "$TAMPER_DIR/check.err"

	# The grace window after this resume compares with the baseline that
	# passed the check (with identities), not with the devices attached
	# now: whatever appears from here on is reported when the watcher arms.
	if [ -s "$TAMPER_DIR/baseline" ]; then
		cp "$TAMPER_DIR/baseline" "$TAMPER_DIR/devices.start.new" &&
			mv -f "$TAMPER_DIR/devices.start.new" "$TAMPER_DIR/devices.start"
	else
		rm -f "$TAMPER_DIR/devices.start"
	fi
	# Processes the watcher killed were blocked on the volume; they exit now.
	tor_stop
	if ! rc-service uplancemail stop >/dev/null 2>&1 9>&-; then
		rc-service uplancemail zap >/dev/null 2>&1 9>&- || true
	fi
	sleep 2
	say "Resumed; restarting the server."
}

# tamper_refuse FINDINGS: after luksResume, devices that the baseline does
# not account for (and that were not confirmed with --keep-devices) are
# attached: suspend the volume again at once, keep the tripped state, list
# them, tell the owner and fail. If the suspend fails the key is in RAM:
# power off hard, like the watcher.
tamper_refuse() {
	if cryptsetup luksSuspend "$DATA_MAPPER" 9>&-; then
		say "SUSPENDED AGAIN: devices appeared while luksResume waited for the passphrase (not in the baseline$([ -n "$keep" ] && echo ', not confirmed with JA')):"
		tamper_list "$1"
		logger -t uplance-tamper -p auth.notice "uplance-unlock: devices appeared after luksResume, suspended again: $(tamper_names "$1")" 2>/dev/null || true
		tamper_tell "refused $(tamper_names "$1")"
		if [ -n "$keep" ]; then
			die "nothing resumed. Remove them (or reboot), or confirm them: uplance-unlock --keep-devices again (JA)."
		fi
		die "nothing resumed. Remove these devices (or reboot), then run uplance-unlock again."
	fi
	say "DEVICES APPEARED after luksResume and luksSuspend FAILED: the volume key is in RAM. Powering off (poweroff -f)."
	tamper_list "$1"
	logger -t uplance-tamper -p auth.crit "uplance-unlock: devices appeared after luksResume, luksSuspend FAILED, powering off: $(tamper_names "$1")" 2>/dev/null || true
	# The key is still in RAM: give the message at most ~3 s (the watcher
	# sends it with a 2 s limit), then power off whatever happened.
	tamper_tell "refused-failed $(tamper_names "$1")" &
	tell=$!
	n=0
	while [ "$n" -lt 3 ] && kill -0 "$tell" 2>/dev/null; do sleep 1; n=$((n + 1)); done
	kill "$tell" 2>/dev/null || true
	poweroff -f
	die "poweroff -f failed: power the server off in the hoster panel"
}

# tamper_keep LIST: uplance-unlock --keep-devices with devices outside the
# baseline: log them, require "JA" (read from stdin: on a terminal, or the
# first line when the input is piped), and send the owner a Telegram message
# through the running watcher (it holds the bot token).
tamper_keep() {
	logger -t uplance-tamper -p auth.notice "uplance-unlock --keep-devices: devices not in the baseline: $1" 2>/dev/null || true
	say "--keep-devices: these devices stay attached and become part of the new baseline; the owner is told on Telegram."
	printf 'Type JA to resume anyway: ' >&2
	answer=
	read -r answer || true
	[ "$answer" = JA ] || die "not confirmed (JA); nothing resumed"
	tamper_tell "keep $(printf '%s' "$1" | cut -c1-200)"
}

# data_device prints the encrypted partition: DATA_DEVICE from host.conf, or
# partition 2 on the disk whose partition 1 is the boot partition
# (LABEL=$BOOT_LABEL). sda1 -> sda2, vda1 -> vda2, nvme0n1p1 -> nvme0n1p2.
data_device() {
	if [ -n "${DATA_DEVICE:-}" ]; then
		printf '%s\n' "$DATA_DEVICE"
		return
	fi
	boot=$(findfs "LABEL=$BOOT_LABEL" 2>/dev/null) || die "no partition labelled $BOOT_LABEL (set DATA_DEVICE in $UPLANCE_CONF)"
	case $boot in
	*[a-z]1) ;; # sda1, vda1, nvme0n1p1
	*) die "boot partition $boot is not partition 1 (set DATA_DEVICE in $UPLANCE_CONF)" ;;
	esac
	dev=${boot%1}2
	[ -b "$dev" ] || die "data partition $dev does not exist (set DATA_DEVICE in $UPLANCE_CONF)"
	printf '%s\n' "$dev"
}

# go_arch maps uname -m to the release asset suffix.
go_arch() {
	case $(uname -m) in
	x86_64) echo amd64 ;;
	aarch64) echo arm64 ;;
	*) die "unsupported architecture $(uname -m)" ;;
	esac
}

asset_name() { echo "uplancemail-linux-$(go_arch)"; }

# vercmp A B prints -1, 0 or 1 for release tags vMAJOR.MINOR.PATCH[-pre]
# (a pre-release sorts before its release; pre-release labels compare as
# strings).
vercmp() {
	awk -v a="${1#v}" -v b="${2#v}" 'BEGIN {
		ia = index(a, "-"); ra = ia ? substr(a, 1, ia - 1) : a; pa = ia ? substr(a, ia + 1) : ""
		ib = index(b, "-"); rb = ib ? substr(b, 1, ib - 1) : b; pb = ib ? substr(b, ib + 1) : ""
		split(ra, A, "."); split(rb, B, ".")
		for (i = 1; i <= 3; i++) {
			if (A[i] + 0 < B[i] + 0) { print -1; exit }
			if (A[i] + 0 > B[i] + 0) { print 1; exit }
		}
		if (pa == pb) { print 0; exit }
		if (pa == "") { print 1; exit }
		if (pb == "") { print -1; exit }
		print (pa < pb) ? -1 : 1
	}'
}

valid_tag() {
	case $1 in
	v[0-9]*.[0-9]*.[0-9]*) ;;
	*) return 1 ;;
	esac
	case $1 in
	*[!A-Za-z0-9._-]*) return 1 ;;
	esac
	return 0
}

# pinned_version prints the version from /data/host/release.conf
# (UPLANCE_VERSION=latest | vX.Y.Z), default "latest".
pinned_version() {
	v=
	if [ -r "$HOST_DIR/release.conf" ]; then
		v=$(sed -n 's/^UPLANCE_VERSION=//p' "$HOST_DIR/release.conf" | tail -n 1 | tr -d '"'"'"' \r')
	fi
	echo "${v:-latest}"
}

current_version() { cat "$RELEASES_DIR/current" 2>/dev/null || true; }

# ---------------------------------------------------------------- GitHub

# gh_curl URL [curl args...]: HTTPS only; with /data/host/github-token (a
# read-only fine-grained token, needed when the repository is private) the
# token goes in a header file, never on the command line.
gh_curl() {
	url=$1
	shift
	hdr=
	if [ -s "$HOST_DIR/github-token" ]; then
		hdr=$(mktemp /run/uplance-gh.XXXXXX) || return 1
		chmod 0600 "$hdr"
		printf 'Authorization: Bearer %s\n' "$(tr -d ' \r\n' <"$HOST_DIR/github-token")" >"$hdr"
	fi
	rc=0
	curl -fsSL --proto =https --tlsv1.2 --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 600 \
		-H 'X-GitHub-Api-Version: 2022-11-28' ${hdr:+-H "@$hdr"} "$@" "$url" || rc=$?
	[ -n "$hdr" ] && rm -f "$hdr"
	return $rc
}

# release_json VERSION prints the GitHub release object ("latest" = the
# newest non-prerelease).
release_json() {
	if [ "$1" = latest ]; then
		path=releases/latest
	else
		path=releases/tags/$1
	fi
	gh_curl "https://api.github.com/repos/$RELEASE_REPO/$path" -H 'Accept: application/vnd.github+json'
}

# download_release VERSION DIR: fetch the binary for this machine,
# SHA256SUMS and SHA256SUMS.sig of VERSION into DIR; prints the tag.
download_release() {
	json=$(release_json "$1") || {
		warn "cannot read release $1 of $RELEASE_REPO from GitHub (private repository without /data/host/github-token? network?)"
		return 1
	}
	tag=$(printf '%s' "$json" | jq -r '.tag_name // empty')
	valid_tag "$tag" || {
		warn "GitHub returned an unexpected tag '$tag'"
		return 1
	}
	for name in "$(asset_name)" SHA256SUMS SHA256SUMS.sig; do
		url=$(printf '%s' "$json" | jq -r --arg n "$name" '.assets[] | select(.name == $n) | .url' | head -n 1)
		[ -n "$url" ] || {
			warn "release $tag has no asset $name"
			return 1
		}
		gh_curl "$url" -H 'Accept: application/octet-stream' -o "$2/$name" || {
			warn "download of $name ($tag) failed"
			return 1
		}
	done
	echo "$tag"
}

# verify_release DIR TAG: signature of SHA256SUMS (allowed_signers from the
# OS config), the binary's hash, and that the binary reports TAG.
verify_release() {
	dir=$1
	tag=$2
	asset=$(asset_name)
	grep -q '^[^#]*ssh-ed25519 ' "$ALLOWED_SIGNERS" 2>/dev/null ||
		die "$ALLOWED_SIGNERS holds no release key yet (docs/RAMOS.md, Release signing key)"
	ssh-keygen -Y verify -f "$ALLOWED_SIGNERS" -I "$RELEASE_SIGNER" -n "$RELEASE_NAMESPACE" \
		-s "$dir/SHA256SUMS.sig" <"$dir/SHA256SUMS" >/dev/null 2>&1 || {
		warn "SIGNATURE CHECK FAILED for $tag: SHA256SUMS is not signed by $RELEASE_SIGNER"
		return 1
	}
	line=$(grep -E "^[0-9a-f]{64}  $asset\$" "$dir/SHA256SUMS" | head -n 1)
	[ -n "$line" ] || {
		warn "SHA256SUMS of $tag lists no $asset"
		return 1
	}
	(cd "$dir" && printf '%s\n' "$line" | sha256sum -c -s -) || {
		warn "CHECKSUM MISMATCH for $asset of $tag"
		return 1
	}
	chmod 0755 "$dir/$asset"
	got=$(su-exec nobody "$dir/$asset" version 2>/dev/null) || got=
	[ "$got" = "uplancemail $tag" ] || {
		warn "the binary of $tag reports '$got'"
		return 1
	}
	return 0
}

# fetch_release WANT [ALLOW_DOWNGRADE]: get WANT (latest | vX.Y.Z) verified
# into /data/host/releases/<tag>/ (re-verifying a cached copy instead of
# downloading when it is already there; falling back to the current cached
# release when GitHub is unreachable). Prints the tag.
fetch_release() {
	want=$1
	allow_down=${2:-}
	mkdir -p "$RELEASES_DIR"
	chmod 0700 "$HOST_DIR" "$RELEASES_DIR"
	cur=$(current_version)
	tmp=$(mktemp -d /run/uplance-dl.XXXXXX) || die "mktemp failed"
	chmod 0755 "$tmp"
	tag=
	if [ "$want" != latest ] && [ -f "$RELEASES_DIR/$want/SHA256SUMS.sig" ]; then
		tag=$want
		cp "$RELEASES_DIR/$want/"* "$tmp/"
	elif tag=$(download_release "$want" "$tmp"); then
		:
	elif [ -n "$cur" ] && [ -d "$RELEASES_DIR/$cur" ] && { [ "$want" = latest ] || [ "$want" = "$cur" ]; }; then
		warn "GitHub unreachable: using the cached release $cur"
		tag=$cur
		cp "$RELEASES_DIR/$cur/"* "$tmp/"
	else
		rm -rf "$tmp"
		die "no release available (GitHub unreachable and nothing cached)"
	fi
	if ! verify_release "$tmp" "$tag"; then
		rm -rf "$tmp"
		die "release $tag failed verification; nothing installed"
	fi
	if [ -n "$cur" ] && [ "$(vercmp "$tag" "$cur")" = -1 ] && [ -z "$allow_down" ]; then
		rm -rf "$tmp"
		die "release $tag is older than the installed $cur (downgrade attack or rollback?). Use --allow-downgrade to install it on purpose."
	fi
	if [ ! -d "$RELEASES_DIR/$tag" ]; then
		mkdir -p "$RELEASES_DIR/$tag.new"
		cp "$tmp/$(asset_name)" "$tmp/SHA256SUMS" "$tmp/SHA256SUMS.sig" "$RELEASES_DIR/$tag.new/"
		mv "$RELEASES_DIR/$tag.new" "$RELEASES_DIR/$tag"
	fi
	rm -rf "$tmp"
	echo "$tag"
}

# install_binary TAG: copy the verified binary of TAG to /run (RAM), keeping
# the previous one as uplancemail.prev, and record TAG as current.
install_binary() {
	tag=$1
	src=$RELEASES_DIR/$tag/$(asset_name)
	mkdir -p "$RUN_DIR/bin"
	chmod 0755 "$RUN_DIR/bin"
	install -m 0755 -o root -g root "$src" "$BIN.new"
	[ -f "$BIN" ] && mv -f "$BIN" "$BIN.prev"
	mv -f "$BIN.new" "$BIN"
	echo "$tag" >"$RELEASES_DIR/current"
	prune_releases "$tag"
}

# prune_releases KEEP: keep KEEP and the two newest other releases.
prune_releases() {
	keep=$1
	ls -1 "$RELEASES_DIR" 2>/dev/null | grep '^v' | grep -v '\.new$' | grep -vxF "$keep" |
		awk '{ v = $0; sub(/^v/, "", v); split(v, p, /[.-]/); printf "%09d%09d%09d %s\n", p[1], p[2], p[3], $0 }' |
		sort -r | awk 'NR > 2 { print $2 }' | while read -r old; do
		rm -rf "${RELEASES_DIR:?}/$old"
	done
}

# ---------------------------------------------------------------- env

# write_env: /run/uplancemail/env = the OS defaults (/etc/uplance) followed
# by this host's settings and secrets (/data/host, later lines win). RAM only.
write_env() {
	[ -r "$SITE_ENV" ] || die "$SITE_ENV is missing (created by uplance-init-data; see docs/RAMOS.md)"
	mkdir -p "$RUN_DIR"
	chown root:"$SERVICE_USER" "$RUN_DIR"
	chmod 0750 "$RUN_DIR"
	umask 027
	{
		echo "# Generated by uplance-unlock from $BASE_ENV and $SITE_ENV. RAM only; do not edit."
		cat "$BASE_ENV"
		echo
		cat "$SITE_ENV"
	} | tr -d '\r' >"$ENV_FILE.new"
	chown root:"$SERVICE_USER" "$ENV_FILE.new"
	chmod 0640 "$ENV_FILE.new"
	mv -f "$ENV_FILE.new" "$ENV_FILE"
	umask 022
	for k in UPLANCEMAIL_HOSTNAME UPLANCEMAIL_PUBLIC_URL; do
		[ -n "$(env_get "$k")" ] || die "$k is not set in $SITE_ENV"
	done
	onion_env
}

# TOR_ONION_DIR holds the onion service's key and .onion name on the
# encrypted data volume (etc/tor/torrc, HiddenServiceDir).
TOR_ONION_DIR=/data/tor/onion

# onion_env: once tor has made the onion service, the app's onion listener
# and the .onion name join the generated env (unless the site env sets them).
onion_env() {
	[ -r "$TOR_ONION_DIR/hostname" ] || return 0
	host=$(tr -d ' \r\n' <"$TOR_ONION_DIR/hostname")
	case "$host" in *.onion) ;; *) return 0 ;; esac
	{
		[ -n "$(env_get UPLANCEMAIL_ONION_ADDR)" ] || echo "UPLANCEMAIL_ONION_ADDR=127.0.0.1:8088"
		[ -n "$(env_get UPLANCEMAIL_ONION_HOST)" ] || echo "UPLANCEMAIL_ONION_HOST=$host"
	} >>"$ENV_FILE"
}

# tor_start: start the onion service (if tor is installed and configured)
# now that the data volume holding its key is mounted. The first start
# makes the key and the .onion name; the env then gets them (onion_env).
tor_start() {
	[ -x /usr/bin/tor ] && [ -r /etc/tor/torrc ] || return 0
	mkdir -p "$TOR_ONION_DIR" "$(dirname "$TOR_ONION_DIR")/state"
	chown -R tor:tor "$(dirname "$TOR_ONION_DIR")"
	chmod 0700 "$(dirname "$TOR_ONION_DIR")" "$TOR_ONION_DIR" "$(dirname "$TOR_ONION_DIR")/state"
	# A running tor keeps running (updates do not drop its circuits).
	if ! rc-service tor status >/dev/null 2>&1 9>&-; then
		rc-service tor start >/dev/null 2>&1 9>&- || warn "tor did not start"
	fi
	i=0
	while [ ! -r "$TOR_ONION_DIR/hostname" ] && [ "$i" -lt 30 ]; do sleep 1; i=$((i + 1)); done
	[ -r "$TOR_ONION_DIR/hostname" ] && say "Onion service: http://$(tr -d ' \r\n' <"$TOR_ONION_DIR/hostname")"
}

# tor_stop: the onion service's key leaves RAM with the process.
tor_stop() {
	rc-service tor status >/dev/null 2>&1 9>&- && rc-service tor stop >/dev/null 2>&1 9>&-
	return 0
}

# env_get KEY prints the effective value of KEY in the generated env.
env_get() {
	sed -n "s/^$1=//p" "$ENV_FILE" 2>/dev/null | tail -n 1
}

# health: wait (up to $1 seconds, default 90) until GET /api/health answers
# 200 on the local HTTPS listener.
health() {
	host=$(env_get UPLANCEMAIL_HOSTNAME)
	i=0
	while [ "$i" -lt "${1:-90}" ]; do
		if curl -fsk --max-time 3 --resolve "$host:443:127.0.0.1" "https://$host/api/health" >/dev/null 2>&1; then
			return 0
		fi
		sleep 2
		i=$((i + 2))
	done
	return 1
}
