#!/usr/bin/env bash
# install-from-ubuntu-debian.sh - turn this Ubuntu (20.04+) / Debian (11+)
# server into the Uplance Mail RAM-only host: Alpine Linux in diskless mode
# (runs from RAM, config from an apkovl) + an empty partition for the LUKS2
# data volume. See docs/RAMOS.md.
#
#   bash install-from-ubuntu-debian.sh --dry-run    checks + the exact plan; changes nothing
#   bash install-from-ubuntu-debian.sh --prepare    also downloads, verifies and builds
#                                                   everything in /root/ramos-build; the
#                                                   disk is not touched
#   bash install-from-ubuntu-debian.sh              prepare, show the plan, ask for
#                                                   "ERASE <disk>", then rewrite the disk
#                                                   and reboot into Alpine
#
# Options: --config FILE (default: ramos.conf next to this script)
#          --disk NAME   (default: the disk holding /; must be given on an
#                         Alpine live system, where / is RAM)
#
# What the destructive step does (after typing the confirmation):
#   - the whole disk gets a new MBR partition table:
#       p1  BOOT_SIZE_MIB  FAT32 "UPLANCEBOOT", type EF, active: Alpine kernel,
#           initramfs, modloop, package cache, the apkovl (no secrets),
#           syslinux (BIOS) and GRUB EFI/BOOT/BOOTX64.EFI (UEFI)
#       p2  the rest, empty: uplance-init-data turns it into LUKS2 after boot
#   - the running system is wiped. All file systems are made read-only
#     first (sysrq u), the image is written by a static busybox from RAM,
#     read back and compared, then the machine reboots (sysrq b).
#
# Run it as root over SSH with a terminal (ssh -t). Needs about 1 GB of free
# space under /root and 400 MB of free RAM. Nothing from this machine is
# copied to the new system except what ramos.conf says (network, admin key).
#
# Fallback host (provider panel boots a custom ISO): an Alpine live system
# (alpine-virt ISO) with `apk add bash curl gnupg tar coreutils util-linux`,
# / enlarged (mount -o remount,size=1600m /) and --disk given.
set -Eeuo pipefail
umask 022
export LC_ALL=C

SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MODE=install
CONFIG=$SELF_DIR/ramos.conf
DISK_ARG=
WORK=/root/ramos-build
FINAL=/run/ramos-final
BOOT_LABEL=UPLANCEBOOT

# ---------------------------------------------------------------- helpers

say() { printf '%s\n' "$*"; }
info() { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33mWARNING: %s\033[0m\n' "$*" >&2; }
die() {
	printf '\033[31mERROR: %s\033[0m\n' "$*" >&2
	exit 1
}

usage() {
	awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
	exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
	case $1 in
	--dry-run) MODE=dry-run ;;
	--prepare) MODE=prepare ;;
	--config)
		[[ $# -ge 2 ]] || die "--config needs a file"
		CONFIG=$2
		shift
		;;
	--disk)
		[[ $# -ge 2 ]] || die "--disk needs a name (e.g. sda)"
		DISK_ARG=${2#/dev/}
		shift
		;;
	-h | --help) usage 0 ;;
	*)
		warn "unknown argument: $1"
		usage 2
		;;
	esac
	shift
done

have() { command -v "$1" >/dev/null 2>&1; }

fetch() { # URL FILE
	if have curl; then
		curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 20 -o "$2" "$1"
	else
		wget -q -O "$2" "$1"
	fi
}

# ---------------------------------------------------------------- config

[[ $EUID -eq 0 ]] || die "run as root"
# (CR stripped: the file may have been edited on Windows.)
if [[ -r $CONFIG ]]; then
	# shellcheck disable=SC1090
	. <(tr -d '\r' <"$CONFIG")
elif [[ $MODE == dry-run && -r $SELF_DIR/ramos.conf.example ]]; then
	warn "$CONFIG not found; the dry run uses ramos.conf.example"
	# shellcheck disable=SC1090
	. <(tr -d '\r' <"$SELF_DIR/ramos.conf.example")
else
	die "$CONFIG not found: cp $SELF_DIR/ramos.conf.example $SELF_DIR/ramos.conf and edit it"
fi
: "${HOST_NAME:?} ${HOST_FQDN:?} ${NET_IFACE:=eth0} ${IPV4_ADDRESS:=auto} ${IPV4_GATEWAY:=auto}"
: "${IPV6_ADDRESS:=auto} ${IPV6_GATEWAY:=auto} ${ADMIN_SSH_KEY:=} ${ADMIN_SSH_KEY_COMMENT:=uplance-mail-admin}"
: "${ROOT_CONSOLE_PASSWORD:=prompt} ${DISK:=auto} ${BOOT_SIZE_MIB:=1024}"
: "${ALPINE_MIRROR:=https://dl-cdn.alpinelinux.org/alpine} ${ALPINE_BRANCH:=v3.24}"
: "${ALPINE_GPG_FINGERPRINT:=0482D84022F52DF1C4E7CD43293ACD0907D9495A} ${RELEASE_REPO:=uplance-email/uplance-mail}"
[[ -n $DISK_ARG ]] && DISK=$DISK_ARG

[[ $HOST_NAME =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die "HOST_NAME '$HOST_NAME' is not a valid host name"
[[ $HOST_FQDN =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || die "HOST_FQDN '$HOST_FQDN' is not a valid FQDN"
[[ $NET_IFACE =~ ^[a-z][a-z0-9]{0,14}$ ]] || die "NET_IFACE '$NET_IFACE' is not an interface name"
[[ $BOOT_SIZE_MIB =~ ^[0-9]+$ ]] && ((BOOT_SIZE_MIB >= 256 && BOOT_SIZE_MIB <= 4096)) || die "BOOT_SIZE_MIB must be 256..4096"
[[ $ALPINE_BRANCH =~ ^(v[0-9]+\.[0-9]+|latest-stable)$ ]] || die "ALPINE_BRANCH must look like v3.24"
[[ $ALPINE_MIRROR =~ ^https:// ]] || die "ALPINE_MIRROR must be an https:// URL"
[[ $ALPINE_GPG_FINGERPRINT =~ ^[0-9A-F]{40}$ ]] || die "ALPINE_GPG_FINGERPRINT must be 40 upper-case hex digits"
[[ $RELEASE_REPO =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "RELEASE_REPO must be owner/name"
[[ $ROOT_CONSOLE_PASSWORD == prompt || $ROOT_CONSOLE_PASSWORD == locked ]] || die "ROOT_CONSOLE_PASSWORD must be prompt or locked"
[[ -d $SELF_DIR/overlay && -d $SELF_DIR/boot ]] || die "overlay/ and boot/ must be next to this script (copy all of deploy/ramos)"

# ---------------------------------------------------------------- detection

info "Checking this machine"

. /etc/os-release
OS_ID=${ID:-unknown}
OS_LIKE=${ID_LIKE:-}
case "$OS_ID $OS_LIKE" in
ubuntu* | debian* | *" debian"*) HOST_KIND=debian ;;
alpine*) HOST_KIND=alpine ;;
*) die "unsupported host OS '$OS_ID' (Ubuntu, Debian, or an Alpine live system)" ;;
esac
[[ $(uname -m) == x86_64 ]] || die "only x86_64 is supported (this is $(uname -m))"

VIRT=unknown
have systemd-detect-virt && VIRT=$(systemd-detect-virt 2>/dev/null || true)

if [[ -d /sys/firmware/efi ]]; then
	FIRMWARE=uefi
	sb=$(od -An -t u1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | awk '{ print $NF }' || true)
	[[ ${sb:-0} == 1 ]] && die "UEFI Secure Boot is on: our boot loader is not signed. Turn Secure Boot off in the provider panel first."
else
	FIRMWARE=bios
fi

MEM_MB=$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)
((MEM_MB >= 1500)) || die "only ${MEM_MB} MB RAM: the RAM-only host needs at least 2 GB"

# The disk holding /: from the root file system's device number via sysfs
# (works when /proc/mounts only says /dev/root, as on Ubuntu cloud images
# booted without an initramfs); through device-mapper (LVM) with lsblk.
ROOT_SRC=$(awk '$2 == "/" { print $1 }' /proc/mounts | tail -n 1)
ROOT_DISK=
ROOT_MAJMIN=$(mountpoint -d / 2>/dev/null || true)
if [[ -n $ROOT_MAJMIN && -e /sys/dev/block/$ROOT_MAJMIN ]]; then
	sysp=$(readlink -f "/sys/dev/block/$ROOT_MAJMIN")
	if [[ -e $sysp/partition ]]; then ROOT_DISK=${sysp%/*}; else ROOT_DISK=$sysp; fi
	ROOT_DISK=${ROOT_DISK##*/}
	if [[ $ROOT_DISK == dm-* ]] && have lsblk; then
		ROOT_DISK=$(lsblk -nrso NAME,TYPE "/dev/$ROOT_DISK" 2>/dev/null | awk '$2 == "disk" { print $1; exit }' || true)
	fi
fi
if [[ $DISK == auto ]]; then
	[[ -n $ROOT_DISK ]] || die "cannot tell which disk holds / ($ROOT_SRC); give it with --disk (e.g. --disk sda)"
	DISK=$ROOT_DISK
fi
DISK=${DISK#/dev/}
[[ $DISK =~ ^(sd[a-z]|vd[a-z]|xvd[a-z]|nvme[0-9]+n[0-9]+)$ ]] || die "'$DISK' does not look like a whole disk (sdX, vdX, xvdX, nvmeXnY)"
[[ -b /dev/$DISK && -d /sys/block/$DISK ]] || die "/dev/$DISK is not a block device"
[[ -n $ROOT_DISK && $ROOT_DISK != "$DISK" ]] && die "/ lives on $ROOT_DISK, not on $DISK: refusing (this script converts the disk it runs from)"
[[ $(cat "/sys/block/$DISK/ro") == 0 ]] || die "/dev/$DISK is read-only"
SECTOR_SIZE=$(cat "/sys/block/$DISK/queue/logical_block_size")
[[ $SECTOR_SIZE == 512 ]] || die "/dev/$DISK has $SECTOR_SIZE-byte sectors; only 512 is supported"
DISK_SECTORS=$(cat "/sys/block/$DISK/size")
DISK_BYTES=$((DISK_SECTORS * 512))
DISK_GIB=$((DISK_BYTES / 1024 / 1024 / 1024))
((DISK_GIB >= 8)) || die "/dev/$DISK is only ${DISK_GIB} GiB"
((DISK_SECTORS < 4294967295)) || die "/dev/$DISK is larger than 2 TiB: the MBR layout cannot address it (use GPT; not implemented)"
if [[ $DISK =~ [0-9]$ ]]; then PART=${DISK}p; else PART=$DISK; fi
BOOT_SECTORS=$((BOOT_SIZE_MIB * 2048))
P2_START=$((2048 + BOOT_SECTORS))
P2_START_MIB=$((P2_START / 2048))
DATA_GIB=$(((DISK_SECTORS - P2_START) / 2048 / 1024))

OTHER_DISKS=$(for d in /sys/block/*; do
	n=${d##*/}
	case $n in loop* | ram* | zram* | sr* | fd* | dm-* | md* | "$DISK") continue ;; esac
	echo "$n"
done | tr '\n' ' ')

# Network as configured now (reported, and used where ramos.conf says auto).
CUR_IFACE=$(ip -4 route show default 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }' || true)
CUR_V4=
CUR_GW4=
CUR_V6=
CUR_GW6=
if [[ -n $CUR_IFACE ]]; then
	CUR_V4=$(ip -4 -o addr show dev "$CUR_IFACE" scope global 2>/dev/null | awk '{ print $4; exit }' || true)
	CUR_GW4=$(ip -4 route show default 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) if ($i == "via") { print $(i + 1); exit } }' || true)
	CUR_V6=$(ip -6 -o addr show dev "$CUR_IFACE" scope global 2>/dev/null | grep -v -e temporary -e deprecated -e tentative | awk '{ print $4; exit }' || true)
	CUR_GW6=$(ip -6 route show default 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) if ($i == "via") { print $(i + 1); exit } }' || true)
fi
NICS=$(for n in /sys/class/net/*; do if [[ -e $n/device ]]; then echo "${n##*/}"; fi; done | tr '\n' ' ')
[[ $(wc -w <<<"$NICS") -le 1 ]] || warn "several network cards ($NICS): Alpine names them eth0, eth1, ... in probe order; check NET_IFACE"

[[ $IPV4_ADDRESS == auto ]] && IPV4_ADDRESS=$CUR_V4
[[ $IPV4_GATEWAY == auto ]] && IPV4_GATEWAY=$CUR_GW4
[[ $IPV6_ADDRESS == auto ]] && IPV6_ADDRESS=${CUR_V6:-none}
[[ $IPV6_GATEWAY == auto ]] && IPV6_GATEWAY=${CUR_GW6:-none}
[[ $IPV4_ADDRESS =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]] || die "IPV4_ADDRESS '$IPV4_ADDRESS' is not address/prefix (set it in ramos.conf)"
[[ $IPV4_GATEWAY =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "IPV4_GATEWAY '$IPV4_GATEWAY' is not an IPv4 address"
if [[ $IPV6_ADDRESS == none ]]; then
	IPV6_GATEWAY=none
else
	[[ $IPV6_ADDRESS =~ ^[0-9a-fA-F:]+/[0-9]{1,3}$ ]] || die "IPV6_ADDRESS '$IPV6_ADDRESS' is not address/prefix (or none)"
	[[ $IPV6_GATEWAY =~ ^[0-9a-fA-F:]+$ ]] || die "IPV6_GATEWAY '$IPV6_GATEWAY' is not an IPv6 address (or set IPV6_ADDRESS=none)"
fi
[[ -n $CUR_V4 && $CUR_V4 != "$IPV4_ADDRESS" ]] && warn "IPV4_ADDRESS $IPV4_ADDRESS differs from the running system's $CUR_V4"
[[ -n $CUR_GW4 && $CUR_GW4 != "$IPV4_GATEWAY" ]] && warn "IPV4_GATEWAY $IPV4_GATEWAY differs from the running system's $CUR_GW4"
[[ -n $CUR_V6 && $IPV6_ADDRESS != none && $CUR_V6 != "$IPV6_ADDRESS" ]] && warn "IPV6_ADDRESS $IPV6_ADDRESS differs from the running system's $CUR_V6"

# Admin key: from ramos.conf, else the authorized_keys line with the comment.
if [[ ! $ADMIN_SSH_KEY =~ ^ssh-ed25519\ AAAA ]]; then
	ADMIN_SSH_KEY=$(grep -E "^ssh-ed25519 AAAA[0-9A-Za-z+/=]+ ${ADMIN_SSH_KEY_COMMENT}\$" /root/.ssh/authorized_keys 2>/dev/null | head -n 1 || true)
	[[ -n $ADMIN_SSH_KEY ]] || die "set ADMIN_SSH_KEY in ramos.conf (the line from ~/.ssh/uplance-mail.pub); /root/.ssh/authorized_keys has no ssh-ed25519 key with the comment '$ADMIN_SSH_KEY_COMMENT'"
	ADMIN_KEY_SRC="/root/.ssh/authorized_keys (comment $ADMIN_SSH_KEY_COMMENT)"
else
	ADMIN_KEY_SRC=ramos.conf
fi
[[ $ADMIN_SSH_KEY =~ ^ssh-ed25519\ AAAA[0-9A-Za-z+/=]+(\ .*)?$ ]] || die "ADMIN_SSH_KEY is not a single ssh-ed25519 public key line"
ADMIN_KEY_FP=$(ssh-keygen -lf - <<<"$ADMIN_SSH_KEY" 2>/dev/null | awk '{ print $2 }' || true)

SIGNERS=$SELF_DIR/overlay/etc/uplance/allowed_signers
if grep -q '^[^#]*ssh-ed25519 AAAA' "$SIGNERS"; then
	SIGNER_STATE="release key present"
else
	SIGNER_STATE="NO release key yet (the server refuses every release until one is added and committed with lbu)"
	warn "overlay/etc/uplance/allowed_signers has no release key: uplance-unlock will refuse to install releases until you add it (docs/RAMOS.md)"
fi

# Outbound SMTP (informational: a hard prerequisite for the mail server,
# not for this conversion). A TCP connect only; nothing is sent.
if timeout 8 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25' 2>/dev/null; then
	PORT25=open
else
	PORT25=BLOCKED
	warn "outbound TCP port 25 is blocked: the provider must open it before the mail server can deliver (docs/RAMOS.md)"
fi

CMDLINE="modules=loop,squashfs,sd-mod,usb-storage,vfat,nls_cp437,nls_iso8859-1 console=ttyS0,115200 console=tty0 init_on_free=1 slab_nomerge"

# ---------------------------------------------------------------- plan

print_plan() {
	cat <<EOF

================================================================ PLAN
Host now:       $PRETTY_NAME ($HOST_KIND), kernel $(uname -r), virt: $VIRT, firmware: $FIRMWARE
RAM:            ${MEM_MB} MB$( ((MEM_MB < 3500)) && echo "  (2 GB class: works; 4 GB recommended)")
Disk:           /dev/$DISK, ${DISK_GIB} GiB ($DISK_SECTORS sectors), holds / ($ROOT_SRC)
Other disks:    ${OTHER_DISKS:-none} (not touched)
Current layout:
$(lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT "/dev/$DISK" 2>/dev/null | sed 's/^/    /')

New system:     Alpine Linux $ALPINE_BRANCH (latest point release, virt kernel), diskless:
                everything runs from RAM; config = $HOST_NAME.apkovl.tar.gz on the boot partition
Host name:      $HOST_NAME / $HOST_FQDN
Network:        $NET_IFACE  $IPV4_ADDRESS  via $IPV4_GATEWAY
                $NET_IFACE  $IPV6_ADDRESS  via $IPV6_GATEWAY (on-link route)
                (running system: ${CUR_IFACE:-?} ${CUR_V4:-?} via ${CUR_GW4:-?}; ${CUR_V6:-no IPv6} via ${CUR_GW6:-?})
DNS:            local unbound (127.0.0.1), DNSSEC-validating
SSH:            root, key only (no passwords): $ADMIN_KEY_FP
                from $ADMIN_KEY_SRC
                new Ed25519 host key, created now; fingerprint shown before the disk is written
Console:        root password: $ROOT_CONSOLE_PASSWORD (VNC only)
Firewall in:    22, 25, 80, 143, 443, 465, 587, 993 (nftables)
Release key:    $SIGNER_STATE
Outbound :25:   $PORT25$([[ $PORT25 == BLOCKED ]] && echo "  -> ask the provider to open it; the mail server cannot deliver without it")

New partition table on /dev/$DISK (MBR):
    ${PART}1  start 2048       ${BOOT_SIZE_MIB} MiB   type EF, active   FAT32 "$BOOT_LABEL": kernel, initramfs, modloop,
                                                   package cache, apkovl, syslinux (BIOS) + BOOTX64.EFI (UEFI)
    ${PART}2  start $P2_START  ~${DATA_GIB} GiB         type 83           empty; LUKS2 after boot (uplance-init-data)

Steps:
  1. download alpine-minirootfs + alpine-virt ISO ($ALPINE_BRANCH) from $ALPINE_MIRROR,
     verify their GPG signatures (key $ALPINE_GPG_FINGERPRINT) and SHA-256
  2. build in $WORK (this disk, deleted with it): Alpine chroot, package cache, the OS config
     (deploy/ramos/overlay), the boot partition image and the first MiB of the new disk
  3. [after typing ERASE $DISK] copy the images and a static busybox to RAM ($FINAL),
     make all file systems read-only (sysrq u), then:
       dd boot.img   -> /dev/$DISK at 1 MiB          (partition 1)
       dd zeros      -> /dev/$DISK at ${P2_START_MIB} MiB, 16 MiB  (start of partition 2)
       dd zeros      -> last MiB of /dev/$DISK      (old GPT backup header)
       dd head.img   -> /dev/$DISK at 0             (MBR boot code + partition table)
     read everything back, compare SHA-256, reboot (sysrq b)
  4. after ~1 minute: ssh -i ~/.ssh/uplance-mail root@${IPV4_ADDRESS%/*}
     then uplance-init-data (once) and uplance-unlock (after every boot)
================================================================
EOF
}

if [[ $MODE == dry-run ]]; then
	print_plan
	say "Dry run: nothing was downloaded or changed."
	exit 0
fi

# ---------------------------------------------------------------- prepare

info "Preparing in $WORK (nothing on the disk layout changes yet)"

if [[ $HOST_KIND == debian ]]; then
	missing=()
	have curl || have wget || missing+=(curl)
	have gpg || missing+=(gnupg)
	if ((${#missing[@]})); then
		info "Installing ${missing[*]} (apt)"
		DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${missing[@]}" >/dev/null
	fi
fi
have gpg || die "gpg is required (Alpine live: apk add gnupg)"
have curl || have wget || die "curl or wget is required"
for c in mount umount chroot tar gzip sha256sum awk sed timeout; do have "$c" || die "$c is required"; done

avail_kb=$(df -Pk /root | awk 'NR == 2 { print $4 }')
((avail_kb > 1000000)) || die "need ~1 GB free under /root for the build (have $((avail_kb / 1024)) MB)"

CH=$WORK/chroot
cleanup_mounts() {
	for m in "$WORK/mnt" "$WORK/iso" "$CH/dev" "$CH/proc" "$CH/sys"; do
		mountpoint -q "$m" 2>/dev/null && umount -l "$m" 2>/dev/null
	done
	return 0
}
trap cleanup_mounts EXIT

cleanup_mounts
# Never let rm walk into a bind mount of /dev left over from an earlier run.
if awk -v w="$WORK/" 'index($2, w) == 1 { found = 1 } END { exit !found }' /proc/mounts; then
	die "something is still mounted under $WORK (see /proc/mounts); unmount it first"
fi
rm -rf "$WORK"
mkdir -p "$WORK"/{dl,iso,mnt}
chmod 0700 "$WORK"

# 1. Alpine release files, verified.
info "Downloading Alpine $ALPINE_BRANCH release files"
base=$ALPINE_MIRROR/$ALPINE_BRANCH/releases/x86_64
fetch "$base/latest-releases.yaml" "$WORK/dl/latest-releases.yaml"
release_of() { # flavor -> "file sha256"
	awk -v want="$1" '
		/^-/ { if (fl == want && !done) { print file, sha; done = 1 } fl = ""; file = ""; sha = "" }
		$1 == "flavor:" { fl = $2 } $1 == "file:" { file = $2 } $1 == "sha256:" { sha = $2 }
		END { if (fl == want && !done) print file, sha }' "$WORK/dl/latest-releases.yaml"
}
read -r MINI_FILE MINI_SHA < <(release_of alpine-minirootfs)
read -r ISO_FILE ISO_SHA < <(release_of alpine-virt)
[[ $MINI_FILE == alpine-minirootfs-*-x86_64.tar.gz && $ISO_FILE == alpine-virt-*-x86_64.iso ]] ||
	die "unexpected latest-releases.yaml ($MINI_FILE, $ISO_FILE)"
for f in "$MINI_FILE" "$ISO_FILE"; do
	say "    $f"
	fetch "$base/$f" "$WORK/dl/$f"
	fetch "$base/$f.asc" "$WORK/dl/$f.asc"
done
fetch https://alpinelinux.org/keys/ncopa.asc "$WORK/dl/ncopa.asc"

info "Verifying signatures (GPG key $ALPINE_GPG_FINGERPRINT)"
export GNUPGHOME=$WORK/gnupg
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --import "$WORK/dl/ncopa.asc" 2>/dev/null
gpg --batch --with-colons --fingerprint 2>/dev/null | grep -q "^fpr:::::::::$ALPINE_GPG_FINGERPRINT:" ||
	die "the downloaded Alpine key does not have the fingerprint $ALPINE_GPG_FINGERPRINT"
verify_gpg() { # file
	gpg --batch --status-fd 1 --verify "$1.asc" "$1" 2>/dev/null |
		awk -v fp="$ALPINE_GPG_FINGERPRINT" '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && ($3 == fp || $NF == fp) { ok = 1 } END { exit !ok }'
}
verify_gpg "$WORK/dl/$MINI_FILE" || die "BAD SIGNATURE: $MINI_FILE"
verify_gpg "$WORK/dl/$ISO_FILE" || die "BAD SIGNATURE: $ISO_FILE"
[[ $(sha256sum "$WORK/dl/$MINI_FILE" | awk '{ print $1 }') == "$MINI_SHA" ]] || die "SHA-256 mismatch: $MINI_FILE"
[[ $(sha256sum "$WORK/dl/$ISO_FILE" | awk '{ print $1 }') == "$ISO_SHA" ]] || die "SHA-256 mismatch: $ISO_FILE"
say "    both signed by $ALPINE_GPG_FINGERPRINT, hashes match"

# 2. Alpine build chroot (its tools build everything; the host only needs
#    bash, gpg, curl, mount).
info "Setting up the Alpine build chroot"
mkdir -p "$CH"
tar -xzf "$WORK/dl/$MINI_FILE" -C "$CH"
mount -o bind /dev "$CH/dev"
mount -t proc proc "$CH/proc"
mount -t sysfs sys "$CH/sys"
if [[ -s /run/systemd/resolve/resolv.conf ]]; then
	cp /run/systemd/resolve/resolv.conf "$CH/etc/resolv.conf"
else
	cp -L /etc/resolv.conf "$CH/etc/resolv.conf"
fi

render() { # template -> stdout; without IPv6 the lines that mention it go
	local drop6='/^@@NO_SUCH_LINE@@$/d'
	[[ $IPV6_ADDRESS == none ]] && drop6='/@@IPV6_/d'
	tr -d '\r' <"$1" | sed -e "$drop6" \
		-e "s|@@HOST_NAME@@|$HOST_NAME|g" -e "s|@@HOST_FQDN@@|$HOST_FQDN|g" \
		-e "s|@@NET_IFACE@@|$NET_IFACE|g" -e "s|@@IPV4_ADDRESS@@|$IPV4_ADDRESS|g" \
		-e "s|@@IPV4_GATEWAY@@|$IPV4_GATEWAY|g" -e "s|@@IPV6_ADDRESS@@|$IPV6_ADDRESS|g" \
		-e "s|@@IPV6_GATEWAY@@|$IPV6_GATEWAY|g" -e "s|@@ALPINE_MIRROR@@|$ALPINE_MIRROR|g" \
		-e "s|@@ALPINE_BRANCH@@|$ALPINE_BRANCH|g" -e "s|@@RELEASE_REPO@@|$RELEASE_REPO|g" \
		-e "s|@@BOOT_LABEL@@|$BOOT_LABEL|g" -e "s|@@CMDLINE@@|$CMDLINE|g"
}

render "$SELF_DIR/overlay/etc/apk/repositories.in" >"$CH/etc/apk/repositories"
chroot "$CH" /sbin/apk update -q
chroot "$CH" /sbin/apk add -q --no-progress syslinux mtools dosfstools sfdisk grub grub-efi \
	busybox-static openssh-keygen

# 3. The package cache for the boot partition: install the OS's package
#    list into a scratch root whose /etc/apk/cache points at it.
info "Downloading the OS packages into the boot partition's cache"
BOOTFS=$CH/out/bootfs
T=$CH/target
mkdir -p "$BOOTFS/cache" "$BOOTFS/boot" "$T/etc/apk"
cp -a "$CH/etc/apk/keys" "$T/etc/apk/"
cp "$CH/etc/apk/repositories" "$T/etc/apk/repositories"
ln -s /out/bootfs/cache "$T/etc/apk/cache"
mapfile -t WORLD < <(tr -d '\r' <"$SELF_DIR/overlay/etc/apk/world" | grep -v '^#' | grep .)
# openssl too: the initramfs adds it when it verifies a signed modloop, and
# every package it asks for must be in the cache (no network at boot).
if ! chroot "$CH" /sbin/apk add -q --no-progress --root /target --initdb "${WORLD[@]}" openssl; then
	warn "apk reported errors (package scripts in a chroot can); checking that every package is there"
fi
for p in "${WORLD[@]}"; do
	chroot "$CH" /sbin/apk info -q --root /target -e "$p" >/dev/null || die "package $p is missing from the build"
done
# The service user (same uid/gid as in the Docker image: restored files fit).
chroot "$T" /bin/busybox addgroup -S -g 10001 uplancemail
chroot "$T" /bin/busybox adduser -S -D -H -u 10001 -G uplancemail -h /data/mail -s /sbin/nologin -g "Uplance Mail" uplancemail
CACHE_MB=$(du -sm "$BOOTFS/cache" | awk '{ print $1 }')
say "    $(find "$BOOTFS/cache" -name '*.apk' | wc -l) packages, ${CACHE_MB} MB"

# 4. The OS config (apkovl).
info "Building the OS config (apkovl)"
OV=$WORK/overlay
cp -r "$SELF_DIR/overlay" "$OV"
find "$OV" -type f -exec sed -i 's/\r$//' {} +
while IFS= read -r -d '' f; do
	render "$f" >"${f%.in}"
	rm -f "$f"
done < <(find "$OV" -type f -name '*.in' -print0)
if grep -rl '@@[A-Z0-9_]*@@' "$OV" >/dev/null 2>&1; then
	die "unrendered placeholders in: $(grep -rl '@@[A-Z0-9_]*@@' "$OV" | tr '\n' ' ')"
fi
chown -R 0:0 "$OV"
find "$OV" -type d -exec chmod 0755 {} +
find "$OV" -type f -exec chmod 0644 {} +
chmod 0755 "$OV"/etc/init.d/* "$OV"/usr/local/sbin/* "$OV"/usr/local/bin/* "$OV"/usr/local/libexec/*
# Accounts as the packages created them, plus uplancemail; root's console password.
cp -p "$T/etc/passwd" "$T/etc/group" "$T/etc/shadow" "$OV/etc/"
if [[ $ROOT_CONSOLE_PASSWORD == prompt ]]; then
	[[ -t 0 ]] || die "ROOT_CONSOLE_PASSWORD=prompt needs a terminal (ssh -t), or set it to locked"
	while :; do
		read -rsp "Root password for the VNC console (16+ characters, never used over SSH): " pw1 </dev/tty
		echo
		read -rsp "Again: " pw2 </dev/tty
		echo
		[[ $pw1 == "$pw2" ]] || {
			warn "they differ"
			continue
		}
		((${#pw1} >= 16)) || {
			warn "too short"
			continue
		}
		break
	done
	ROOT_HASH=$(printf '%s' "$pw1" | chroot "$CH" mkpasswd -m sha512 -P 0)
	unset pw1 pw2
	[[ $ROOT_HASH == '$6$'* ]] || die "could not hash the password"
else
	ROOT_HASH='*'
fi
awk -F: -v OFS=: -v h="$ROOT_HASH" '$1 == "root" { $2 = h } { print }' "$OV/etc/shadow" >"$OV/etc/shadow.new"
cat "$OV/etc/shadow.new" >"$OV/etc/shadow"
rm -f "$OV/etc/shadow.new"
# Admin key.
mkdir -p "$OV/root/.ssh"
printf '%s\n' "$ADMIN_SSH_KEY" >"$OV/root/.ssh/authorized_keys"
chmod 0700 "$OV/root" "$OV/root/.ssh"
chmod 0600 "$OV/root/.ssh/authorized_keys"
# SSH host key (stays the same across reboots: verify it once).
mkdir -p "$CH/out/hostkey"
chroot "$CH" ssh-keygen -q -t ed25519 -N '' -C "root@$HOST_FQDN" -f /out/hostkey/ssh_host_ed25519_key
install -m 0600 "$CH/out/hostkey/ssh_host_ed25519_key" "$OV/etc/ssh/ssh_host_ed25519_key"
install -m 0644 "$CH/out/hostkey/ssh_host_ed25519_key.pub" "$OV/etc/ssh/ssh_host_ed25519_key.pub"
HOSTKEY_FP=$(chroot "$CH" ssh-keygen -lf /out/hostkey/ssh_host_ed25519_key.pub | awk '{ print $2 }')
HOSTKEY_PUB=$(awk '{ print $1, $2 }' "$CH/out/hostkey/ssh_host_ed25519_key.pub")
# Package cache on the boot partition, used at every boot (no network needed).
ln -s /media/boot/cache "$OV/etc/apk/cache"
# Services. uplancemail is not among them: uplance-unlock starts it.
# uplance-tamper waits for uplance-unlock, then arms (docs/RAMOS.md).
add_rc() { # runlevel service...
	local lvl=$1 s
	shift
	mkdir -p "$OV/etc/runlevels/$lvl"
	for s; do
		if [[ -e $T/etc/init.d/$s || -e $OV/etc/init.d/$s ]]; then
			ln -s "/etc/init.d/$s" "$OV/etc/runlevels/$lvl/$s"
		else
			warn "service $s does not exist in Alpine $ALPINE_BRANCH; not enabled"
		fi
	done
}
add_rc sysinit devfs dmesg mdev hwdrivers modloop
add_rc boot modules sysctl hostname bootmisc syslog hwclock localmount nftables networking seedrng
add_rc default acpid sshd chronyd unbound crond uplance-tamper
add_rc shutdown mount-ro killprocs
APKOVL=$BOOTFS/$HOST_NAME.apkovl.tar.gz
tar --numeric-owner -C "$OV" -czf "$APKOVL" etc root usr
say "    $(tar -tzf "$APKOVL" | wc -l) entries"

# 5. Boot files from the verified ISO + boot loaders.
info "Building the boot partition"
mount -o loop,ro "$WORK/dl/$ISO_FILE" "$WORK/iso"
for f in vmlinuz-virt initramfs-virt modloop-virt; do
	[[ -f $WORK/iso/boot/$f ]] || die "the ISO has no boot/$f"
done
cp "$WORK"/iso/boot/{vmlinuz-virt,initramfs-virt,modloop-virt} "$BOOTFS/boot/"
for f in boot/config-virt boot/System.map-virt .alpine-release; do
	if [[ -f $WORK/iso/$f ]]; then cp "$WORK/iso/$f" "$BOOTFS/$f"; fi
done
# The ISO's signed base repository (marked by apks/.boot_repository): the
# initramfs finds the boot partition through it.
[[ -f $WORK/iso/apks/.boot_repository ]] || die "the ISO has no apks/.boot_repository"
cp -r "$WORK/iso/apks" "$BOOTFS/apks"
umount "$WORK/iso"
mkdir -p "$BOOTFS/boot/syslinux" "$BOOTFS/boot/grub" "$BOOTFS/EFI/BOOT"
render "$SELF_DIR/boot/syslinux.cfg.in" >"$BOOTFS/boot/syslinux/syslinux.cfg"
render "$SELF_DIR/boot/grub.cfg.in" >"$BOOTFS/boot/grub/grub.cfg"
render "$SELF_DIR/boot/grub-embed.cfg.in" >"$CH/out/grub-embed.cfg"
if ! chroot "$CH" grub-mkstandalone -O x86_64-efi -o /out/bootfs/EFI/BOOT/BOOTX64.EFI \
	--modules="part_msdos part_gpt fat search search_label configfile normal" \
	--install-modules="linux normal search search_label part_msdos part_gpt fat configfile echo serial terminal test sleep efi_gop all_video" \
	--locales= --fonts= --themes= "boot/grub/grub.cfg=/out/grub-embed.cfg" >/dev/null 2>&1; then
	[[ $FIRMWARE == uefi ]] && die "could not build the UEFI boot loader"
	warn "could not build the UEFI boot loader; BIOS boot only"
	rm -rf "$BOOTFS/EFI"
fi
BOOT_USED_MB=$(du -sm "$BOOTFS" | awk '{ print $1 }')
((BOOT_USED_MB * 2 < BOOT_SIZE_MIB)) || die "the boot files take ${BOOT_USED_MB} MB; BOOT_SIZE_MIB=$BOOT_SIZE_MIB leaves no room for updates"

# FAT32 image of partition 1 (hidden sectors = its offset, for syslinux).
IMG=$CH/out/boot.img
truncate -s "${BOOT_SIZE_MIB}M" "$IMG"
chroot "$CH" mkfs.vfat -F 32 -n "$BOOT_LABEL" -h 2048 -i "$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')" /out/boot.img >/dev/null
mount -o loop "$IMG" "$WORK/mnt"
cp -r "$BOOTFS/." "$WORK/mnt/"
sync
umount "$WORK/mnt"
chroot "$CH" syslinux --install --directory /boot/syslinux /out/boot.img
[[ -f $CH/usr/share/syslinux/mbr.bin ]] || die "syslinux mbr.bin not found"

# The first MiB of the new disk: MBR (syslinux boot code + partition table).
cat >"$WORK/layout.sfdisk" <<EOF
label: dos
label-id: 0x$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')
unit: sectors

start=2048, size=$BOOT_SECTORS, type=ef, bootable
start=$P2_START, type=83
EOF
truncate -s "$DISK_BYTES" "$CH/out/disk.img"
chroot "$CH" sfdisk -q /out/disk.img <"$WORK/layout.sfdisk" >/dev/null
dd if="$CH/usr/share/syslinux/mbr.bin" of="$CH/out/disk.img" bs=440 count=1 conv=notrunc status=none
dd if="$CH/out/disk.img" of="$WORK/head.img" bs=1M count=1 status=none
NEW_TABLE=$(chroot "$CH" sfdisk -l /out/disk.img 2>/dev/null | sed -n '/^Device/,$p')
rm -f "$CH/out/disk.img"
HEAD_SUM=$(sha256sum "$WORK/head.img" | awk '{ print $1 }')
BOOT_SUM=$(sha256sum "$IMG" | awk '{ print $1 }')
cp "$CH/bin/busybox.static" "$WORK/busybox"

print_plan
cat <<EOF
Built:
    Alpine:          ${ISO_FILE%.iso} (signed, verified)
    boot partition:  $IMG  (${BOOT_USED_MB} MB used of ${BOOT_SIZE_MIB} MiB)
    apkovl:          $HOST_NAME.apkovl.tar.gz
    head:            $WORK/head.img (sha256 ${HEAD_SUM:0:16}...)
    new table:
$(sed 's/^/      /' <<<"$NEW_TABLE")

SSH host key of the new system (write it down / put it in known_hosts):
    $HOSTKEY_FP
    known_hosts line:  ${IPV4_ADDRESS%/*} $HOSTKEY_PUB
    (first run on your PC: ssh-keygen -R ${IPV4_ADDRESS%/*})
EOF

if [[ $MODE == prepare ]]; then
	say ""
	say "Prepared; the disk was not touched. Run again without --prepare to install."
	exit 0
fi

# ---------------------------------------------------------------- the point of no return

[[ -t 0 ]] || die "the confirmation needs a terminal: ssh -t root@host bash $0"
[[ $(cat "/sys/block/$DISK/size") == "$DISK_SECTORS" ]] || die "the size of /dev/$DISK changed"
echo
warn "This ERASES /dev/$DISK ($DISK_GIB GiB) completely: $PRETTY_NAME and all data on it."
read -rp "Type 'ERASE $DISK' to rewrite the disk and reboot into Alpine: " answer </dev/tty
[[ $answer == "ERASE $DISK" ]] || die "not confirmed; nothing on the disk was changed (the build stays in $WORK)"

if [[ -n $ROOT_DISK ]]; then
	# The build lives on the disk about to be overwritten: copy it to RAM.
	info "Copying the images to RAM"
	mkdir -p "$FINAL"
	mountpoint -q "$FINAL" || mount -t tmpfs -o "size=$((BOOT_SIZE_MIB + 64))m,mode=0700" tmpfs "$FINAL"
	cp --sparse=always "$IMG" "$FINAL/boot.img"
else
	# Live system: everything is in RAM already (a copy would not be sparse).
	FINAL=$WORK/final
	mkdir -p "$FINAL"
	mv "$IMG" "$FINAL/boot.img"
fi
cp "$WORK/head.img" "$WORK/busybox" "$FINAL/"
chmod 0755 "$FINAL/busybox"
[[ $(sha256sum "$FINAL/boot.img" | awk '{ print $1 }') == "$BOOT_SUM" ]] || die "copy of boot.img in RAM is corrupt; nothing written"

cat >"$FINAL/stage2.sh" <<EOF
# Runs from RAM under a static busybox after the root file system is gone.
BB=$FINAL/busybox
F=$FINAL
DISK=/dev/$DISK
trap '' HUP INT TERM PIPE
# Every line also goes to the kernel log, so it is visible on the VNC console
# and in dmesg even when the SSH session is gone.
log() { \$BB echo "[stage2] \$*"; echo "<3>[stage2] \$*" >/dev/kmsg 2>/dev/null; }
# step NAME DD-ARGS...: one dd, with its error output kept and shown on failure.
step() {
	n=\$1; shift
	if ! \$BB dd "\$@" 2>\$F/dd.err; then
		log "\$n failed: \$(\$BB tr '\n' ' ' <\$F/dd.err)"
		return 1
	fi
}
write_all() {
	step "boot partition" if=\$F/boot.img of=\$DISK bs=1M seek=1 conv=fsync || return 1
	step "partition 2 wipe" if=/dev/zero of=\$DISK bs=1M seek=$P2_START_MIB count=16 conv=fsync || return 1
	step "GPT backup wipe" if=/dev/zero of=\$DISK bs=512 seek=$((DISK_SECTORS - 2048)) count=2048 conv=fsync || return 1
	step "MBR" if=\$F/head.img of=\$DISK bs=1M count=1 conv=fsync || return 1
	\$BB sync
}
verify() {
	\$BB sync
	echo 3 >/proc/sys/vm/drop_caches
	h=\$(\$BB dd if=\$DISK bs=1M count=1 2>/dev/null | \$BB sha256sum | \$BB cut -d' ' -f1)
	b=\$(\$BB dd if=\$DISK bs=1M skip=1 count=$BOOT_SIZE_MIB 2>/dev/null | \$BB sha256sum | \$BB cut -d' ' -f1)
	[ "\$h" = "$HEAD_SUM" ] || log "MBR read back as \$h, expected $HEAD_SUM"
	[ "\$b" = "$BOOT_SUM" ] || log "boot partition read back as \$b, expected $BOOT_SUM"
	[ "\$h" = "$HEAD_SUM" ] && [ "\$b" = "$BOOT_SUM" ]
}
echo 1 >/proc/sys/kernel/sysrq
\$BB swapoff -a 2>/dev/null
\$BB sync
log "making all file systems read-only"
echo s >/proc/sysrq-trigger
echo u >/proc/sysrq-trigger
\$BB sleep 3
for try in 1 2 3; do
	log "writing /dev/$DISK (attempt \$try)"
	if write_all && verify; then
		log "written and verified. Rebooting into Alpine; ssh in again in about a minute."
		\$BB sleep 2
		echo b >/proc/sysrq-trigger
	fi
	log "verification failed"
done
log "COULD NOT WRITE /dev/$DISK. Do not reboot blindly: open the VNC console (docs/RAMOS.md, fallback)."
while :; do \$BB sleep 3600; done
EOF

info "Writing /dev/$DISK now. The SSH session will hang and drop when the machine reboots."
sync
exec "$FINAL/busybox" sh "$FINAL/stage2.sh"
