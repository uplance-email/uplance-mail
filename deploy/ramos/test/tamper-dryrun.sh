#!/bin/sh
# tamper-dryrun.sh: feed simulated kernel uevents to `uplancemail tamper
# watch -dry-run` and check the actions it prints (docs/RAMOS.md, "Tamper
# watcher"). Runs anywhere Go runs; touches nothing outside a temp dir.
#
#   sh deploy/ramos/test/tamper-dryrun.sh [path/to/uplancemail]
#
# Without an argument the binary is built from this checkout.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

if [ $# -ge 1 ]; then
	bin=$1
else
	bin=$tmp/uplancemail$(go env GOEXE)
	(cd "$repo" && go build -o "$bin" ./cmd/uplancemail)
fi

token=123456789:AAH-dry-run-secret-token-xyz
# fail is also called in $(...) subshells: failures are counted in a file.
fail() {
	echo "FAIL: $*" >&2
	echo x >>"$tmp/failed"
}

# A small sysfs: the host's devices at arm time. Colons are left out of the
# paths so that the tree can be created on any file system.
sys=$tmp/sys
pci=/devices/pci0000_00
dev() { # devpath subsystem
	mkdir -p "$sys$1"
	: >"$sys$1/uevent"
	# No symbolic links (Windows): a plain file with the target, which the
	# watcher accepts in place of the link.
	ln -s "../../bus/$2" "$sys$1/subsystem" 2>/dev/null || echo "../../bus/$2" >"$sys$1/subsystem"
}
dev "$pci/0000_00_01.2/usb1" usb
dev "$pci/0000_00_01.2/usb1/1-1" usb
dev "$pci/0000_00_01.1/ata1/host0/target0_0_0/0_0_0_0/block/sda" block
dev "$pci/0000_00_01.1/ata2/host1/target1_0_0/1_0_0_0/block/sr0" block
dev /devices/virtual/block/loop0 block
dev /devices/virtual/block/dm-0 block
# The CD drive is empty (removable, size 0): its medium is part of the baseline.
echo 1 >"$sys$pci/0000_00_01.1/ata2/host1/target1_0_0/1_0_0_0/block/sr0/removable"
echo 0 >"$sys$pci/0000_00_01.1/ata2/host1/target1_0_0/1_0_0_0/block/sr0/size"

printf 'UPLANCEMAIL_HOSTNAME=mail.example\nUPLANCEMAIL_TELEGRAM_BOT_TOKEN=%s\nUPLANCEMAIL_TELEGRAM_ADMIN_CHAT=4242\n' "$token" >"$tmp/env"

# Events.
harmless="add@$pci/0000_00_01.2/usb1/1-1
SUBSYSTEM=usb

remove@$pci/0000_00_01.2/usb1/1-1
SUBSYSTEM=usb

add@/devices/virtual/block/loop9
SUBSYSTEM=block
DEVNAME=loop9

change@/devices/virtual/block/loop9
SUBSYSTEM=block
DEVNAME=loop9
DISK_MEDIA_CHANGE=1

change@/devices/virtual/block/dm-0
SUBSYSTEM=block
DEVNAME=dm-0

add@/devices/virtual/net/veth0
SUBSYSTEM=net

remove@$pci/0000_00_01.2/usb1/1-2
SUBSYSTEM=usb
"
newusb="add@$pci/0000_00_01.2/usb1/1-2
SUBSYSTEM=usb
DEVTYPE=usb_device
PRODUCT=781/5567/100
"
media="change@$pci/0000_00_01.1/ata2/host1/target1_0_0/1_0_0_0/block/sr0
SUBSYSTEM=block
DEVNAME=sr0
DEVTYPE=disk
DISK_MEDIA_CHANGE=1
"

# run MODE EVENTS [flags]: a fresh watcher (own state dir) reads EVENTS;
# prints its output without log lines, temp paths normalised.
run() {
	d=$(mktemp -d "$tmp/case.XXXXXX")
	mode=$1
	printf '%s\n' "$2" >"$d/events"
	shift 2
	"$bin" tamper watch -dry-run -mode "$mode" -grace 0 -sysfs "$sys" -state-dir "$d/state" \
		-env-file "$tmp/env" -telegram-file "$tmp/none" -events "$d/events" "$@" >"$d/out" 2>&1 || fail "$mode run: exit $?"
	if grep -q -e "$token" -e AAH- "$d/out"; then
		fail "$mode run: the bot token appears in the output"
	fi
	grep -q '^log: ' "$d/out" || fail "$mode run: no log line"
	sed -e 's/^\(dry-run: remove\) .*/\1 ENV/' -e 's/^\(dry-run: exec fuser -m -k -KILL\) .*/\1 DATA/' "$d/out" | grep -v '^log: ' || true
}

# expect NAME EXPECTED ACTUAL
expect() {
	if [ "$2" = "$3" ]; then
		echo "ok:   $1"
	else
		fail "$1"
		printf -- '--- expected\n%s\n--- got\n%s\n' "$2" "$3" >&2
	fi
}

lock_actions='dry-run: exec cryptsetup luksSuspend uplance-data
dry-run: start rc-service uplancemail stop
dry-run: kill -KILL all processes of user uplancemail
dry-run: exec fuser -m -k -KILL DATA
dry-run: remove ENV
dry-run: exec sync
dry-run: write "3" to /proc/sys/vm/drop_caches'
alert='Server gesperrt. Zum Entsperren: Server neu starten und uplance-unlock.'

expect "lock: harmless events do nothing" "" "$(run lock "$harmless")"

expect "lock: new USB device locks, in order, then the message" "$lock_actions
dry-run: telegram chat=4242 text=⚠️ Uplance Mail: neues Gerät erkannt (usb 1-2). $alert" \
	"$(run lock "$harmless
$newusb
$media")"

expect "lock: medium inserted in sr0" "$lock_actions
dry-run: telegram chat=4242 text=⚠️ Uplance Mail: neues Gerät erkannt (block sr0). $alert" \
	"$(run lock "$media")"

expect "alert: message only" "dry-run: telegram chat=4242 text=⚠️ Uplance Mail: neues Gerät erkannt (usb 1-2). Nur Alarm (TAMPER_MODE=alert), der Server läuft weiter." \
	"$(run alert "$harmless
$newusb
$newusb")"

expect "poweroff: lock, message, power off" "$lock_actions
dry-run: telegram chat=4242 text=⚠️ Uplance Mail: neues Gerät erkannt (usb 1-2). $alert
dry-run: exec poweroff
dry-run: exec poweroff -f" \
	"$(run poweroff "$newusb")"

got=$(run lock "!status

!off

$newusb

!status

!test
")
expect "off: disarmed, no lock; test message" "ctl status: state=armed; mode=lock; baseline=6; since=X; telegram=yes
dry-run: telegram chat=4242 text=⚠️ Uplance Mail: Wächter deaktiviert (uplance-tamper off). Neue Geräte sperren den Server nicht, bis uplance-tamper on oder zum nächsten uplance-unlock.
ctl off: disarmed until uplance-tamper on or the next uplance-unlock
ctl status: state=disarmed; mode=lock; baseline=6; since=X; telegram=yes
dry-run: telegram chat=4242 text=[Test, nichts gesperrt] ⚠️ Uplance Mail: neues Gerät erkannt (test test). $alert
ctl test: dry run: no message sent" "$(printf '%s\n' "$got" | sed 's/since=[^;]*/since=X/')"

# TAMPER_DRYRUN=1 in the environment works like -dry-run; a restart keeps
# the baseline and its rescan finds a device added meanwhile (needs
# symbolic links for the subsystem).
printf '\n' >"$tmp/empty"
st=$tmp/state.restart
TAMPER_DRYRUN=1 "$bin" tamper watch -grace 0 -sysfs "$sys" -state-dir "$st" -env-file "$tmp/env" -telegram-file "$tmp/none" -events "$tmp/empty" >/dev/null 2>&1 ||
	fail "TAMPER_DRYRUN=1 run failed"
dev "$pci/0000_00_01.2/usb1/1-3" usb
got=$(TAMPER_DRYRUN=1 "$bin" tamper watch -grace 0 -sysfs "$sys" -state-dir "$st" -env-file "$tmp/env" -telegram-file "$tmp/none" -events "$tmp/empty" 2>&1 | grep '^dry-run: exec cryptsetup' || true)
expect "restart: rescan finds a device added meanwhile" "dry-run: exec cryptsetup luksSuspend uplance-data" "$got"

# The key is still in RAM: no stop/kill/sync/caches, the message (short
# timeout), then poweroff -f at once.
expect "lock: luksSuspend fails: the message at once, then poweroff -f" "dry-run: exec cryptsetup luksSuspend uplance-data (simulated failure)
dry-run: telegram chat=4242 text=🚨 Uplance Mail: neues Gerät erkannt (usb 1-2). SPERREN FEHLGESCHLAGEN (cryptsetup luksSuspend: Fehler), der Schlüssel war noch im RAM. Der Server wird hart ausgeschaltet. Danach: Server starten und uplance-unlock.
dry-run: exec poweroff -f" "$(run lock "$newusb" -dry-run-fail cryptsetup)"

# ---- uplance-unlock after a lock: tamper_resume (common.sh) compares the
# devices with the persisted baseline (uplancemail tamper check). cryptsetup,
# rc-service, logger, sleep, sync and poweroff are stubs that only print;
# cryptsetup luksResume also plugs in the device named in $tmp/race (the
# race: a device added while luksResume waits for the passphrase).
stub=$tmp/stub
mkdir -p "$stub"
for c in cryptsetup rc-service logger sleep sync poweroff; do
	printf '#!/bin/sh\necho "stub: %s $*"\n' "$c" >"$stub/$c"
	chmod +x "$stub/$c"
done
cat >>"$stub/cryptsetup" <<EOF
if [ "\$1" = luksResume ] && [ -s "$tmp/race" ]; then
	d=\$(cat "$tmp/race")
	mkdir -p "\$d"
	: >"\$d/uevent"
	echo ../../bus/usb >"\$d/subsystem"
	echo 1234 >"\$d/idVendor"
	echo 5678 >"\$d/idProduct"
fi
EOF

# resume STATE_DIR KEEP INPUT: prints tamper_resume's output and "rc=N".
# shellcheck disable=SC1091,SC2034 # the variables are read by common.sh
resume() {
	rc=0
	printf '%s\n' "$3" | (
		PATH=$stub:$PATH
		UPLANCE_CONF=$tmp/none
		. "$repo/deploy/ramos/overlay/usr/local/lib/uplance/common.sh"
		TAMPER_DIR=$1
		BIN=$bin
		TAMPER_SYSFS=$sys
		tamper_resume "$2"
	) >"$tmp/resume.out" 2>&1 || rc=$?
	cat "$tmp/resume.out"
	echo "rc=$rc"
}

# arm STATE_DIR: tamper_arm as uplance-unlock runs it after the resume.
# shellcheck disable=SC1091,SC2034 # the variables are read by common.sh
arm() {
	(
		PATH=$stub:$PATH
		UPLANCE_CONF=$tmp/none
		. "$repo/deploy/ramos/overlay/usr/local/lib/uplance/common.sh"
		TAMPER_DIR=$1
		BIN=$bin
		TAMPER_SYSFS=$sys
		tamper_arm
	) >/dev/null 2>&1 || fail "tamper_arm failed"
}

# has NAME OUTPUT WANT...: OUTPUT contains every WANT ("!X": does not contain X).
has() {
	name=$1
	out=$2
	shift 2
	for w; do
		case $w in
		!*) if printf '%s\n' "$out" | grep -qF -- "${w#!}"; then
			fail "$name: has '${w#!}'"
			printf '%s\n' "$out" >&2
			return
		fi ;;
		*) if ! printf '%s\n' "$out" | grep -qF -- "$w"; then
			fail "$name: lacks '$w'"
			printf '%s\n' "$out" >&2
			return
		fi ;;
		esac
	done
	echo "ok:   $name"
}

# The state of a watcher that locked: baseline of the devices present now,
# the tripped file names the device it saw (already unplugged again).
rs=$tmp/state.resume
TAMPER_DRYRUN=1 "$bin" tamper watch -grace 0 -sysfs "$sys" -state-dir "$rs" -env-file "$tmp/env" -telegram-file "$tmp/none" -events "$tmp/empty" >/dev/null 2>&1 ||
	fail "resume: arming run failed"
printf 'add %s usb 1-2\n' "$pci/0000_00_01.2/usb1/1-2" >"$rs/tripped"
resumed='stub: cryptsetup luksResume --tries 3 uplance-data'

has "resume: all devices in the baseline" "$(resume "$rs" "" "")" \
	"seen: usb 1-2" "devices: all in the baseline" "$resumed" "rc=0"

# A decoy plugged in after the lock, and an ISO left in the drive.
dev "$pci/0000_00_01.2/usb1/1-4" usb
echo 2048 >"$sys$pci/0000_00_01.1/ata2/host1/target1_0_0/1_0_0_0/block/sr0/size"
has "resume: refused while a decoy and a medium are attached" "$(resume "$rs" "" "")" \
	"usb 1-4: new device" "block sr0: medium changed (was media=none, now media=disc:2048)" \
	"error: remove these devices" "!$resumed" "rc=1"
has "resume: --keep-devices without JA" "$(resume "$rs" 1 "nein")" \
	"usb 1-4: new device" "stub: logger -t uplance-tamper -p auth.notice uplance-unlock --keep-devices: devices not in the baseline: block sr0, usb 1-4" \
	"Type JA" "error: not confirmed" "!$resumed" "rc=1"
has "resume: --keep-devices with JA" "$(resume "$rs" 1 "JA")" \
	"could not send the Telegram message" "$resumed" "rc=0"

rm -rf "$sys$pci/0000_00_01.2/usb1/1-4"
echo 0 >"$sys$pci/0000_00_01.1/ata2/host1/target1_0_0/1_0_0_0/block/sr0/size"
has "resume: after removing them" "$(resume "$rs" "" "")" "devices: all in the baseline" "$resumed" "rc=0"

mkdir -p "$tmp/state.nobase"
has "resume: refused without a baseline" "$(resume "$tmp/state.nobase" "" "")" \
	"Cannot compare the devices" "no baseline" "!$resumed" "rc=1"
has "resume: --keep-devices without a baseline (JA)" "$(resume "$tmp/state.nobase" 1 "JA")" \
	"Cannot compare the devices" "$resumed" "rc=0"

# ---- the race: a device plugged in while luksResume waits for the
# passphrase. The check after the resume suspends the volume again at once,
# keeps the tripped state and the grace-window list, and fails.
usb5=$pci/0000_00_01.2/usb1/1-5
usb6=$pci/0000_00_01.2/usb1/1-6
usb7=$pci/0000_00_01.2/usb1/1-7
printf '%s\n' "$sys$usb5" >"$tmp/race"
cp "$rs/devices.start" "$tmp/start.before"
out=$(resume "$rs" "" "")
has "resume race: suspended again and refused" "$out" \
	"devices: all in the baseline" "SUSPENDED AGAIN" "usb 1-5: new device ($usb5)" \
	"stub: logger -t uplance-tamper -p auth.notice uplance-unlock: devices appeared after luksResume, suspended again: usb 1-5" \
	"could not send the Telegram message" "error: nothing resumed" "!stub: rc-service" "!Resumed" "rc=1"
expect "resume race: luksResume, then luksSuspend at once" "stub: cryptsetup luksResume --tries 3 uplance-data
stub: cryptsetup luksSuspend uplance-data" "$(printf '%s\n' "$out" | grep '^stub: cryptsetup')"
grep -q 'usb 1-2' "$rs/tripped" || fail "resume race: the tripped state was removed"
cmp -s "$rs/devices.start" "$tmp/start.before" || fail "resume race: devices.start changed although refused"

# --keep-devices: JA confirms usb 1-5; usb 1-6 appears during luksResume
# and is refused all the same (it needs its own JA).
printf '%s\n' "$sys$usb6" >"$tmp/race"
out=$(resume "$rs" 1 "JA")
has "resume race --keep-devices: a device after the JA is refused" "$out" \
	"usb 1-5: new device" "Type JA" "SUSPENDED AGAIN" "usb 1-6: new device ($usb6)" \
	"--keep-devices again (JA)" "rc=1"
expect "resume race --keep-devices: only usb 1-6 is refused" "  usb 1-6: new device ($usb6)" \
	"$(printf '%s\n' "$out" | sed -n '/SUSPENDED AGAIN/,$p' | grep '^  usb')"
grep -q 'usb 1-2' "$rs/tripped" || fail "resume race --keep-devices: the tripped state was removed"
: >"$tmp/race"
has "resume --keep-devices: both confirmed" "$(resume "$rs" 1 "JA")" \
	"usb 1-5: new device" "usb 1-6: new device" "$resumed" "!SUSPENDED AGAIN" "Resumed; restarting" "rc=0"
cmp -s "$rs/devices.start" "$rs/baseline" || fail "resume: devices.start is not the baseline that passed"
rm -rf "${sys:?}$usb5" "${sys:?}$usb6"

# A clean resume seeds the grace window with the baseline that passed the
# check: a device plugged in after it (before the watcher arms) is reported
# when it arms, although tamper_arm removed tripped and the baseline.
has "resume: clean" "$(resume "$rs" "" "")" "devices: all in the baseline" "$resumed" "rc=0"
dev "$usb7" usb
arm "$rs"
[ -e "$rs/tripped" ] && fail "tamper_arm kept tripped"
got=$(TAMPER_DRYRUN=1 "$bin" tamper watch -grace 0 -sysfs "$sys" -state-dir "$rs" -env-file "$tmp/env" -telegram-file "$tmp/none" -events "$tmp/empty" 2>&1 | grep '^dry-run: telegram' || true)
has "resume, then a device before the watcher arms: reported" "$got" \
	"Gerät während der Scharfschaltung aufgetaucht: usb 1-7."
rm -rf "${sys:?}$usb7"

# ---- grace window by identity: devices.start written by the binary
# (uplancemail tamper snapshot) records identities; a different device on a
# known port during the window is reported. Without the binary
# (tamper_snapshot at boot) the list is paths only, and uplance-unlock adds
# the identities as soon as the binary is installed.
tablet=$pci/0000_00_01.2/usb1/1-1
echo 0627 >"$sys$tablet/idVendor"
echo 0001 >"$sys$tablet/idProduct"
gw=$tmp/state.window
mkdir -p "$gw"
"$bin" tamper snapshot -sysfs "$sys" -out "$gw/devices.start" || fail "tamper snapshot failed"
grep -q "1-1 usb=0627:0001:\$" "$gw/devices.start" || fail "tamper snapshot: no identity for usb 1-1"
echo 0781 >"$sys$tablet/idVendor"
echo 5567 >"$sys$tablet/idProduct"
got=$("$bin" tamper watch -dry-run -grace 0 -sysfs "$sys" -state-dir "$gw" -env-file "$tmp/env" -telegram-file "$tmp/none" -events "$tmp/empty" 2>&1)
has "grace window: a different device on a known port is reported" "$got" \
	"dry-run: telegram chat=4242 text=⚠️ Uplance Mail: anderes Gerät oder Medium am selben Anschluss während der Scharfschaltung: usb 1-1. " \
	"(different device on a known port (was usb=0627:0001:, now usb=0781:5567:))" "!luksSuspend"

# snapshot STATE_DIR BIN: tamper_snapshot with that binary (or none).
# shellcheck disable=SC1091,SC2034 # the variables are read by common.sh
snapshot() {
	(
		UPLANCE_CONF=$tmp/none
		. "$repo/deploy/ramos/overlay/usr/local/lib/uplance/common.sh"
		TAMPER_DIR=$1
		BIN=$2
		TAMPER_SYSFS=$sys
		tamper_snapshot
	) || fail "tamper_snapshot failed"
}
bs=$tmp/state.boot
snapshot "$bs" "$tmp/no-binary"
[ "$(head -n 1 "$bs/devices.start")" = "# paths only" ] || fail "boot snapshot without the binary: not marked paths only"
grep -q "1-1\$" "$bs/devices.start" || fail "boot snapshot: usb 1-1 missing"
dev "$usb7" usb
snapshot "$bs" "$bin"
has "boot snapshot: identities added once the binary is there, no new devices" "$(cat "$bs/devices.start")" \
	"$tablet usb=0781:5567:" "!# paths only" "!1-7"
rm -rf "${sys:?}$usb7"

if [ -s "$tmp/failed" ]; then
	echo "$(wc -l <"$tmp/failed") check(s) failed" >&2
	exit 1
fi
echo "all tamper dry-run checks passed"
