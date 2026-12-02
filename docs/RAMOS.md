# Uplance Mail on a RAM-only host (runbook)

A dedicated server for Uplance Mail only, run Mullvad-style: a small read-only OS that lives entirely in RAM,
mail data on an encrypted volume whose key is typed in after every boot and never stored on the machine, and the
signed release binary fetched and verified at every start. No Docker, no reverse proxy.

The Docker deployment (docs/DEPLOY.md) is the alternative; both run the same binary.

```
                      ┌──────────────────────── RAM ────────────────────────┐
 power on ─▶ syslinux ─▶ Alpine kernel + initramfs ─▶ tmpfs root: packages from the boot partition's cache,
 (BIOS) / GRUB (UEFI)    config from mail.apkovl.tar.gz ─▶ sshd, nftables, unbound, chrony (no Uplance Mail yet)
                      └──────────────────────────────────────────────────────┘
 admin: ssh ─▶ uplance-unlock ─▶ LUKS2 open (passphrase, key in kernel RAM) ─▶ mount /data
        ─▶ fetch release from GitHub ─▶ ssh-keygen -Y verify + sha256 + version ─▶ /run/uplancemail/bin (RAM)
        ─▶ env from /etc/uplance + /data/host ─▶ /run/uplancemail/env (RAM) ─▶ service uplancemail (uid 10001)

 disk:  p1  FAT32 "UPLANCEBOOT" 1 GiB  kernel, initramfs, modloop, package cache, apkovl  (no secrets, not encrypted)
        p2  LUKS2 (Argon2id) ─ ext4 ─ /data/host (settings, secrets, verified releases)
                                       /data/mail (UPLANCEMAIL_DATA_DIR: database, blobs, acme)
```

Files: `deploy/ramos/install-from-ubuntu-debian.sh` (conversion), `deploy/ramos/ramos.conf.example`,
`deploy/ramos/overlay/` (the OS config that becomes the apkovl), `deploy/ramos/boot/` (boot loader configs),
`.github/workflows/release.yml` (signed releases).

Requirements: an x86_64 (or arm64) KVM VM or dedicated server with one disk, **at least 2 GB RAM** (4 GB
recommended, section 11), a static IPv4 address (IPv6 optional; a gateway outside the /64 is supported and routed
on-link) and a provider image of Ubuntu or Debian to start the conversion from (BIOS or UEFI). In this runbook
`<server-ipv4>` is the server's address, `mail.example.com` its host name (`UPLANCEMAIL_HOSTNAME`) and
`/dev/sda` its disk.

---

## 1. Before anything: what the hosting provider has to do

| Item | Why | Check |
|---|---|---|
| **Open outbound TCP 25** (IPv4 and IPv6) — **hard prerequisite**; many providers block it by default | without it no mail leaves the server (it would all queue and bounce after 5 days) | Ubuntu: `timeout 5 bash -c '</dev/tcp/gmail-smtp-in.l.google.com/25' && echo open \|\| echo BLOCKED` · Alpine: `nc -w 5 gmail-smtp-in.l.google.com 25 </dev/null \| head -n 1` must print `220 mx.google.com ESMTP …` |
| **rDNS/PTR** `<server-ipv4>` → `mail.example.com`, and the IPv6 address → `mail.example.com` | receivers reject or junk mail from IPs whose PTR does not match the HELO name | `dig +short -x <server-ipv4>` (on Windows: `Resolve-DnsName <server-ipv4>`) |
| **Clean IP** | a previous tenant may have left it on block lists | https://check.spamhaus.org/ , MXToolbox blacklist check; later Microsoft SNDS / Google Postmaster Tools |
| RAM upgrade to **4 GB** (recommended) | 2 GB works (section 11) but leaves little page cache | `free -m` |
| Custom ISO + VNC for KVM? (ask, for the fallback in section 14) | rescue path if the conversion fails | panel |
| AMD SEV-SNP (encrypted guest memory)? | the only thing that keeps the hypervisor out of RAM on a VM (section 12); rarely offered | `dmesg | grep -i 'memory encryption'` (shows `AMD SEV-SNP` when active) |\|sev_es\|sev_snp' /proc/cpuinfo` in the guest; `dmesg \| grep -i sev` |
| No provider-side snapshots/backups of this VM | a snapshot of a *running* VM is taken from the hypervisor and can include RAM | panel |

Also: if your S3 backup store (docs/BACKUP.md) only admits allow-listed IPs, add the server's IPv4 (and IPv6, if the
store has an AAAA record) there first; otherwise backups and a migration restore fail.

## 2. One-time preparation on the owner's PC

### 2.1 Admin SSH key

An Ed25519 key pair, here `~/.ssh/uplance-mail` with the comment `uplance-mail-admin` (the installer's default), is the only way into the server. If it
does not exist yet: `ssh-keygen -t ed25519 -C uplance-mail-admin -f $HOME\.ssh\uplance-mail`. Convenient
`~/.ssh/config` entry:

```
Host uplance-mail
    HostName <server-ipv4>
    User root
    IdentityFile ~/.ssh/uplance-mail
    IdentitiesOnly yes
```

### 2.2 Release signing key (GitHub Actions secret `RELEASE_SIGNING_KEY`)

Releases are built by `.github/workflows/release.yml` on tags `v*` and signed with `ssh-keygen -Y sign`
(namespace `uplance-release`). The server only runs binaries whose `SHA256SUMS` carries a valid signature from a
key listed in `deploy/ramos/overlay/etc/uplance/allowed_signers`.

1. Create the key (PowerShell or Git Bash; **press Enter twice** for an empty passphrase — CI cannot type one):

   ```powershell
   ssh-keygen -t ed25519 -C uplance-release -f $HOME\.ssh\uplance-release
   ```

2. Store the private key as a repository secret, either in the browser (GitHub → uplance-email/uplance-mail → Settings →
   Secrets and variables → Actions → *New repository secret*, name `RELEASE_SIGNING_KEY`, value = the whole
   content of `uplance-release` including the `BEGIN`/`END` lines) or with the GitHub CLI:

   ```powershell
   Get-Content -Raw $HOME\.ssh\uplance-release | gh secret set RELEASE_SIGNING_KEY --repo uplance-email/uplance-mail
   ```

   Running your own releases means your own repository: set `RELEASE_REPO` in `ramos.conf` to it, and replace the
   official key in `allowed_signers` by yours (or keep both). With the official releases you need no key at all.

3. Put the public key into the OS config — **one line** in `deploy/ramos/overlay/etc/uplance/allowed_signers`:

   ```powershell
   "release@uplance namespaces=""uplance-release"" $(Get-Content $HOME\.ssh\uplance-release.pub)"
   ```

   prints the line, e.g. `release@uplance namespaces="uplance-release" ssh-ed25519 AAAAC3Nz… uplance-release`.
   Commit it (it is public).

4. Move the private key into the password manager and delete it from the PC
   (`Remove-Item $HOME\.ssh\uplance-release`). Rotation: new key → new secret → add the new line, `lbu commit` on
   the server, release, then drop the old line.

Trade-off: whoever controls the GitHub repository (or its Actions) can sign a release. For a stronger gate create
the environment `release` (Settings → Environments; deployment tags `v*`, a required reviewer), move the secret
there and enable `environment: release` in the workflow (free for public repositories).

### 2.3 Read-only GitHub token (only if the repository is private)

Release assets of a private repository need authentication. Create a fine-grained token (GitHub → Settings →
Developer settings → Fine-grained tokens): resource owner your organization, repository access *only* the
release repository, permission **Contents: Read-only**, an expiry date + calendar reminder. It goes onto
the encrypted volume later
(`/data/host/github-token`, section 4); it never touches the boot partition.

### 2.4 First release

All code changes (native HTTPS, `-identity -`, the release workflow, `allowed_signers`) must be committed and pushed
first. Then:

```powershell
git tag -a v1.0.0 -m "Uplance Mail 1.0.0"
git push origin v1.0.0
```

The workflow runs vet + tests, builds the web app and static `linux/amd64` + `linux/arm64` binaries
(`CGO_ENABLED=0`, `-trimpath`, version from the tag via `-X uplancemail/internal/app.version=…`; `uplancemail version`
prints it, and so does the startup log line), writes `SHA256SUMS`, signs it, checks the signature
exactly like the server does and publishes the release. Optional check on the PC (Git Bash, in the downloaded
release folder):

```sh
ssh-keygen -Y verify -f deploy/ramos/overlay/etc/uplance/allowed_signers -I release@uplance -n uplance-release \
  -s SHA256SUMS.sig < SHA256SUMS && sha256sum -c --ignore-missing SHA256SUMS
```

## 3. Installation: Ubuntu 20.04 → Alpine diskless (over SSH, no VNC)

`install-from-ubuntu-debian.sh` runs on the provider's Ubuntu (or Debian) image and rewrites the whole disk. It has
three modes, and only the last one changes the disk — after you type `ERASE sda`.

1. On the PC, in the repository: `Copy-Item deploy\ramos\ramos.conf.example deploy\ramos\ramos.conf` and edit it.
   Fill in your provider's network values (or keep `auto`, then the dry run shows what it found); insert the admin
   key as one line:
   `ADMIN_SSH_KEY="<content of $HOME\.ssh\uplance-mail.pub>"` (left as the placeholder, the script takes the line
   ending in `uplance-mail-admin` from the server's `/root/.ssh/authorized_keys`).
2. Copy the folder: `scp -i $HOME\.ssh\uplance-mail -r deploy\ramos root@<server-ipv4>:/root/ramos`
3. Dry run — checks and the exact plan, changes nothing:
   `ssh -t uplance-mail bash /root/ramos/install-from-ubuntu-debian.sh --dry-run`
   Read it: disk `/dev/sda` (detected from `/`, never assumed), firmware `bios`, the network it will configure, the
   admin key fingerprint, whether a release key is present, whether outbound port 25 is open.
4. Prepare — downloads the Alpine minirootfs and the `alpine-virt` ISO (latest `v3.24` point release), verifies their
   GPG signatures against Alpine's key `0482 D840 22F5 2DF1 C4E7 CD43 293A CD09 07D9 495A` and their SHA-256, builds
   the package cache, the apkovl and the boot partition image in `/root/ramos-build`; the disk layout is untouched:
   `ssh -t uplance-mail bash /root/ramos/install-from-ubuntu-debian.sh --prepare`
   It asks for the **console root password** (VNC only; SSH never accepts passwords) and prints the **new SSH host key
   fingerprint** — write it down.
5. Install: `ssh -t uplance-mail bash /root/ramos/install-from-ubuntu-debian.sh` → prepares again (new host key:
   note the fingerprint printed this time), shows the plan, asks for `ERASE sda`, then copies the images and a
   static busybox to RAM, makes all file systems read-only (sysrq `u`), writes partition 1, wipes the start of
   partition 2 and the old GPT backup header, writes the MBR, reads everything back, compares SHA-256 and reboots.
   The SSH session hangs and drops. Ubuntu, its password login and its data are gone.
6. After about a minute: `ssh-keygen -R <server-ipv4>`, then `ssh uplance-mail` and compare the host key fingerprint
   with the one from step 5. The banner says `/data is LOCKED`.

Not back after 3 minutes? Open the VNC console in the panel: the `boot:` prompt (3 s) shows the kernel is loading;
log in as root with the console password; `ip a`, `rc-status`, `logread | tail -50`. A wrong network setting is
fixed in `/etc/network/interfaces`, then `rc-service networking restart` and `lbu commit`.

## 4. First boot: create the encrypted volume

```sh
uplance-init-data            # once. Asks for "FORMAT sda2", fills sda2 with random data, then LUKS2:
                             # aes-xts-plain64 (512-bit), Argon2id 512 MiB / ~3 s, the passphrase typed twice
vi /data/host/uplancemail.env           # hostname, ACME, S3 keys, age recipients, Turnstile (secrets live here)
cat > /data/host/github-token           # only for a private repository: paste the token, Enter, Ctrl-D
chmod 600 /data/host/github-token
```

Use a long passphrase (6+ random words), kept in the password manager. It is the only key; nobody can recover the
data without it (the off-site backups are the second copy). Then either `uplance-unlock` (new installation) or
continue with the migration (section 7).

## 5. Every boot: unlock

After any reboot (planned, kernel update, or the provider's) the mail server is **down until someone unlocks it**:

```sh
ssh -t uplance-mail uplance-unlock
```

It opens the volume (passphrase from the terminal; or one line on stdin, e.g. from a password manager:
`<pm-cli> get uplance-luks | ssh uplance-mail uplance-unlock`), runs `e2fsck -p`, mounts `/data`
(`noexec,nodev,nosuid`), fetches the release named in `/data/host/release.conf` (`UPLANCE_VERSION=latest` or a fixed
`vX.Y.Z`), verifies signature, hash and reported version, installs it to `/run/uplancemail/bin` (RAM), generates
`/run/uplancemail/env` (RAM) and starts the service. If GitHub is unreachable, it re-verifies and uses the last
release stored in `/data/host/releases/`. A release older than the last installed one is refused (downgrade
protection) unless `--allow-downgrade` is given. Finally it arms the tamper watcher (section 13); if the watcher had
suspended the volume, `uplance-unlock` resumes it instead of opening it.

While locked, remote servers get "connection refused" on port 25 and retry for days (typically 4–5): no mail is lost,
it is just late. Webmail, IMAP and submission are unavailable. Watch for it: an external monitor (e.g. Uptime Kuma on
another host) on `https://mail.example.com/api/health` and TCP 25 alerts after an unplanned reboot.

## 6. Daily operation

| Task | Command |
|---|---|
| Overview | `uplance-status` |
| Logs (RAM only, 128 KiB ring buffer, emptied every hour by `/etc/periodic/hourly/uplance-logclear` via crond, gone at reboot; sshd logs nothing, `LogLevel QUIET`, so no client IPs) | `logread`, `logread -f`, `logread \| grep uplancemail` |
| Server CLI (runs as user uplancemail with the server env) | `uplancemail user list`, `uplancemail backup list`, `uplancemail user 2fa-reset a@b` |
| Restart after editing `/data/host/uplancemail.env` | `uplance-update --env-only` |
| Stop + close the volume (maintenance) | `uplance-lock` |
| Tamper watcher (section 13): state, planned hardware work, test message | `uplance-tamper status`, `uplance-tamper off` / `on`, `uplance-tamper test` |
| Reboot | `reboot`, then `uplance-unlock` |
| Change OS config (network, firewall, SSH keys, `allowed_signers`) | edit under `/etc` or `/root/.ssh`, apply (`rc-service nftables reload`, …), then **`lbu commit`** — otherwise it is gone at the next boot. `lbu diff` shows what would be saved. **Never put secrets under /etc**: the apkovl is not encrypted. |

What persists where: the OS and its config are rebuilt from the boot partition at every boot; `/tmp`, `/run`, logs,
shell history and the volume key exist only in RAM. On disk: the boot partition (Alpine files, package cache,
apkovl with the server's own static IPs, SSH host key, root's console password hash, the admin public key) and the
encrypted volume. No client IP address is ever written to disk by the OS (no log files; nftables has no log rules;
unbound has query logging off; the app's own privacy rules apply inside `/data`).

## 7. Migration from a Docker deployment

Downtime: a few minutes of SMTP refusals (senders retry), webmail/IMAP down for the same time. `<old-host>` is the
Docker host that runs Uplance Mail today, `<server-ipv4>` the new RAM-only host, `mail.example.com` your
`UPLANCEMAIL_HOSTNAME`.

**A day before**
1. Lower the TTL to 300 s: A (and AAAA) of `mail.example.com` and of any other mail host name clients use, and the
   SPF TXT records that name the old address literally.
2. Provider: port 25 open, PTRs set (section 1). If the backup store filters by IP, allow `<server-ipv4>`.
3. Release `v1.x` published (section 2.4) or the official release chosen; server installed (section 3) and
   `uplance-init-data` done (section 4).
4. In `/data/host/uplancemail.env` copy the values from the old deployment (same `UPLANCEMAIL_BACKUP_*`, Turnstile,
   DMARC/domains settings). Leave `UPLANCEMAIL_ACME_DOMAINS` at the mail names that already point at nothing else
   for now: Let's Encrypt validates every name over HTTP on *this* server, and one name still pointing at the old
   server fails the whole order. The web host names (mta-sts., autoconfig., autodiscover.) are added after the DNS
   switch.
5. `uplance-unlock --no-start` → release installed, env generated, nothing started; `/data/mail` stays empty.
   Check bucket access: `uplancemail backup list` (lists the old server's archives) and outbound SMTP:
   `nc -w 5 gmail-smtp-in.l.google.com 25 </dev/null | head -n 1`.

**Cutover**
1. Old server, stop new mail coming in (on a Docker host, Docker's DOCKER-USER chain):
   `iptables -I DOCKER-USER -p tcp -m multiport --dports 25,465,587,143,993 -j REJECT --reject-with tcp-reset`
2. Final backup there: Admin → Backups → *Back up now* (or `uplancemail backup run` in the container); note the key
   and the archive sha256. Then stop the old container (keep its volume).
3. Restore on the new server with the age key piped from your PC — it is read from stdin, held in memory only and
   never written to the server's disk. Git Bash:
   ```sh
   ssh uplance-mail /usr/local/bin/uplancemail backup restore -from <key> -to /data/mail -identity - -sha256 <archiveSha256> < backup.key
   ```
   PowerShell has no `<`; use `cmd /c "ssh uplance-mail ... -identity - < backup.key"`.
   Expect `Verified.`; anything with `PROBLEM` means: do not continue (run it again / pick the previous archive).
4. `ssh uplance-mail rc-service uplancemail start` and check `logread | grep uplancemail`.
5. **Virus scanner setting:** nothing to do. The OS sets `UPLANCEMAIL_INBOUND_CLAMD_ADDR=off` (v1.0.2 and later),
   which overrides a clamd address stored in the restored database; without it an address from the Docker host
   (`clamav:3310`) would defer every inbound message ("virus scanner temporarily unavailable").
6. DNS: A of every mail host name → `<server-ipv4>`. AAAA (the IPv6 address) only once its PTR exists. MX records
   stay (they name the host, not the IP); `mta-sts.`, `autoconfig.`, `autodiscover.` are CNAMEs and follow. SPF:
   records written as `a:mail.example.com` follow automatically; a literal `ip4:<old address>` becomes
   `ip4:<server-ipv4>` (add the IPv6 /64 only together with `UPLANCEMAIL_OUTBOUND_IP_MODE=prefer-ipv4`).
7. When `dig +short mail.example.com @1.1.1.1` shows the new IP: set the full `UPLANCEMAIL_ACME_DOMAINS` (see the
   template), `uplance-update --env-only`, and watch `logread | grep acme` for `certificate installed`.
8. Verify: `openssl s_client -connect mail.example.com:993 -servername mail.example.com` (chain + SANs, also
   `-starttls smtp -connect …:25`), webmail login, a mail from Gmail in and out (headers `spf=pass dkim=pass
   dmarc=pass`), IMAP from a phone, `https://mta-sts.example.com/.well-known/mta-sts.txt`, mail-tester.com.
   `curl -I http://mail.example.com/` must answer `301` to `https://…` with no `Strict-Transport-Security`; the
   HTTPS response carries `Strict-Transport-Security: max-age=31536000`.

**Afterwards**
- Keep the old container stopped (volume intact) for a week as fallback. Rollback = switch the A records back,
  remove the iptables rule and start the old container; mail received meanwhile by the new server is copied back
  with `imapsync`.
- Then delete it **including its volume** (the old host keeps mail unencrypted on disk), and remove the old IP from
  SPF literals and from the backup store's allow-list. The new server continues the backup series in the same
  bucket.

## 8. Updates

**Uplance Mail** (no reboot): `uplance-update` (the pinned version, default latest), `uplance-update v1.4.2` (once),
`uplance-update --pin v1.4.2` / `--pin latest`, `uplance-update --check`. Each release is verified before it
replaces the running binary; if it does not answer on `/api/health` within two minutes the previous binary is put
back. Rollback to an older release: `uplance-update --allow-downgrade v1.4.1`.

**OS packages:** `uplance-os-update` upgrades the packages in RAM and refreshes the cache on the boot partition (the
next boot installs the same versions); restart upgraded services (`rc-service sshd restart`, …) or reboot (+ unlock).
**Kernel:** `uplance-os-update --kernel` installs the newest `linux-virt` kernel, initramfs and modloop with Alpine's
`update-kernel` and keeps the old ones as boot entry `previous` (type `previous` at the `boot:` prompt on the VNC
console if the new one fails). Takes effect at the next reboot.
**New Alpine branch** (every ~6 months, e.g. v3.24 → v3.25): `sed -i 's/v3.24/v3.25/' /etc/apk/repositories`,
`uplance-os-update --kernel`, `lbu commit`, reboot, unlock. Each branch gets security fixes for two years.

## 9. Growing the disk

After the provider enlarges the virtual disk (the volume can stay unlocked and the server running):

```sh
echo 1 > /sys/block/sda/device/rescan                 # the kernel sees the new size (virtio: vda has no rescan; reboot instead)
echo ', +' | sfdisk --no-reread --no-tell-kernel -N 2 /dev/sda   # partition 2 to the end of the disk
apk add partx && partx -u -n 2 /dev/sda                # tell the kernel (works while in use)
cryptsetup resize uplance-data                         # LUKS mapping to the new size (may ask for the passphrase)
resize2fs /dev/mapper/uplance-data                     # ext4, online
df -h /data
```

(`apk add` is in RAM only; `partx` is gone at the next boot, which is fine.) Over 2 TiB the MBR layout ends; a
dedicated server with large disks gets a GPT variant first.

## 10. Optional: automatic unlock with Tang/Clevis (not enabled)

A Tang server on another machine you control can hand the server its key at boot, so a reboot does not take mail down:
run `tang` there (reachable only from the mail server), then on this server `apk add clevis` (community repository),
`clevis luks bind -d /dev/sda2 tang '{"url":"http://<tang-host>:7500"}'` (adds a key slot; the passphrase stays
valid), and an `/etc/local.d/uplance-autounlock.start` that runs
`clevis luks unlock -d /dev/sda2 -n uplance-data && uplance-unlock` (`rc-update add local default`, `lbu commit`).
`uplance-unlock` accepts the already opened volume.

Trade-offs: the data then opens without a human, for anyone who has a copy of the disk *and* can reach the Tang
server — in particular the provider, who can boot a clone of this VM inside the same network. You gain availability
and lose the "disk alone is useless" property for anyone with network position. The Tang host becomes a critical
system. Remove it with `clevis luks unbind -d /dev/sda2 -s <slot>`. Recommended only with a Tang server that also
checks something only the real machine has (not possible here), or not at all.

## 11. Memory sizing

| | 2 GB (minimum) | 4 GB (recommended) |
|---|---|---|
| OS root (tmpfs, packages ~150 MB) | `size=448m` in `/etc/fstab` | 768m |
| `/tmp` | 128m | 256m |
| Log ring buffer | `-C128` (KiB) in `/etc/conf.d/syslog`, emptied hourly | keep small: privacy over history |
| unbound caches | msg 16m, rrset 32m | 32m / 64m |
| Go soft memory limit | `GOMEMLIMIT=640MiB` in `/etc/uplance/uplancemail.env` | 1536MiB |
| LUKS unlock (Argon2id, transient) | 512 MiB | 512 MiB |
| ClamAV | not possible (needs 1.5–3 GB) | still not used (owner's choice) |

Below 2 GB it is not supported: the unlock alone needs 512 MiB, the OS ~250 MB, the app ~200–600 MB under load, and
the rest is page cache for SQLite and the message files. After a RAM upgrade change the values above and
`lbu commit`. There is no swap (it would write RAM contents to disk).

## 12. Threat model

What this setup protects:
- **Data at rest / disk seizure / decommissioned disks / leftovers after cancellation:** the mail data is LUKS2
  (AES-XTS-512, Argon2id); the key is not on the machine. The boot partition holds nothing secret (Alpine files, the
  apkovl with network config, admin *public* key, SSH host key, a console password hash).
- **Provider snapshots or disk images while locked or powered off:** useless without the passphrase.
- **Residue:** no logs, history or temp files on disk; after a reboot nothing of the previous run is left in the OS.
- **Release tampering:** the server runs only binaries signed by the release key (`allowed_signers` is part of the OS
  config), checks their hash and version and refuses downgrades; a compromised GitHub download path alone cannot
  push code. (Whoever controls the repository's Actions secret can sign: protect the GitHub account with 2FA.)
- **Network attackers:** SSH key-only with a pinned host key; HTTPS everywhere with HSTS; only the mail/web ports
  are open.

What it does **not** protect against:
- **The hypervisor operator (the hosting provider) while the server runs.** On a VM the host can read guest RAM — including the
  LUKS master key, TLS private keys, passwords in transit and every mail being processed — and can pause, snapshot
  (with memory) or modify the running guest. RAM-only + LUKS only helps while the machine is locked or off. AMD
  SEV-SNP (memory encryption against the host) is rarely offered; a **dedicated server** (no hypervisor; the same
  setup works on bare metal) or an SEV-SNP VM is the upgrade path.
- **Active tampering with the unencrypted boot partition** (e.g. a modified initramfs that records the passphrase at
  the next unlock). There is no Secure/Measured Boot. Anyone who can do that can also read RAM, so on a VM this adds
  no new attacker; on bare metal it is the remaining gap (TPM-measured boot would close it).
- **A compromised running server** (application bug, stolen admin key): it sees what the server sees. Backups are
  encrypted to age keys that are not on the server, so it cannot read old archives.
- **Metadata visible to others:** DNS, mail headers, IP addresses at the network level.

## 13. Tamper watcher: a new device locks the server

Once `/data` is unlocked, the volume key, TLS keys and the mail being processed are in RAM. The service
`uplance-tamper` (default runlevel) watches for hardware that was not there when it armed and then locks the volume
right away, without waiting for anyone.

**What counts:** an `add` event in the subsystems `usb`, `block`, `scsi`, `nvme`, `pci`, `firewire`,
`thunderbolt` for a device that is not in the baseline (USB stick, keyboard or network adapter, a new virtual
disk or partition, PCI hotplug), an `add` at a baseline path whose identity differs from the recorded one (a different
device on a known port), and a `change` event on a block device with `DISK_MEDIA_CHANGE=1` (a medium inserted
into, swapped in or ejected from `sr0`). Never: `remove` events by themselves, our own `loop*`, `ram*`, `zram*` and
`dm-*` block devices (modloop, the `uplance-data` mapping), the same device re-added at its baseline path (driver
re-probe), other subsystems (network interfaces, input devices of the baseline tablet, ...).

**The baseline** (`/run/uplance-tamper/baseline`, one line per device: the sysfs path and, where there is one, an
identity) records for USB devices `usb=<idVendor>:<idProduct>:<serial>`, for PCI functions `pci=<vendor>:<device>`, and
for removable drives the medium: `media=none` or `media=disc:<size>` (the CD drive is asked with `CDROM_DRIVE_STATUS`).
When a baseline device is **removed**, it and everything below it leave the baseline (in RAM and in the file; logged),
so whatever is plugged in at that path next counts as new. The identity catches a swap even when the remove was
missed. A remove alone never trips.

**How it works**

- *Detection:* `uplancemail tamper watch` (a subcommand of the release binary, run as root by the service) reads
  kernel uevents from a `NETLINK_KOBJECT_UEVENT` socket and accepts only messages from the kernel. The kernel sends
  every event to such listeners besides calling the hotplug helper `/sbin/mdev`, so mdev and `/etc/mdev.conf` stay
  unchanged. Every 10 s and after a kernel buffer overflow it also compares `/sys/devices` with the baseline, which
  catches events it missed (e.g. while it was restarted). Chosen over the alternatives because busybox on this host
  has no `uevent` applet, and `mdev.conf` rules would run a shell per event, match device names only (USB devices
  without a device node are hard to catch) and could not keep the Telegram token in memory; the Go code is unit
  tested.
- *Arming:* when the service starts at boot, `/usr/local/libexec/uplance-tamper-run` lists the devices present
  (`/run/uplance-tamper/devices.start`), then waits (state `waiting`) until `uplance-unlock` has finished (which takes
  that list itself if there is none), then waits `TAMPER_GRACE` (30 s) more and records every device in
  `/sys/devices` as the baseline (RAM). **Grace window:** watched devices in the baseline that were not in
  `devices.start`, i.e. that appeared between boot (or the resume) and the baseline, and watched devices whose
  identity differs from the one in `devices.start` (a different USB/PCI device on a known port, a medium inserted),
  are logged and sent to the owner ("⚠️ Uplance Mail: Gerät während der Scharfschaltung aufgetaucht: usb 1-2;
  anderes Gerät oder Medium am selben Anschluss während der Scharfschaltung: usb 1-1. …"). They do not lock: the
  owner decides (`uplance-lock`, or reboot). Afterwards `devices.start` holds the baseline, so the next grace window
  (after `uplance-lock` + `uplance-unlock`) reports what appeared in between. `devices.start` records identities like
  the baseline when the binary writes it (`uplancemail tamper snapshot`). At boot the binary is not installed yet
  (it lives in RAM), so the boot list has paths only (first line `# paths only`); `uplance-unlock` adds the
  identities right after it has installed the binary (`tamper snapshot -merge`: devices that are not in the boot
  list stay out, so they are still reported). Until then, and with a release without `tamper snapshot`, a swap at a
  known path is not reported (logged as `devices.start has paths only`). If reading `/sys/devices` fails, the watcher
  stays `arming`, retries (5 s, doubling up to 2 min), shows `arm_attempts=` and `error=` in `uplance-tamper status`
  (and `uplance-status`) and after the third failure sends "Wächter konnte nicht scharfschalten (…)".
- *Telegram:* by default the app's bot and admin chat (`UPLANCEMAIL_TELEGRAM_BOT_TOKEN`,
  `UPLANCEMAIL_TELEGRAM_ADMIN_CHAT` in `/data/host/uplancemail.env`), read into the watcher's memory when it starts:
  after a lock the env file is gone. **Recommended:** an own bot for the watcher, `TAMPER_TELEGRAM_TOKEN` and
  `TAMPER_TELEGRAM_CHAT`, so that a compromised mail server process (which can read the app's token) can neither forge
  nor delete the watcher's messages. **Put it in a root-only file on the encrypted volume** named in
  `TAMPER_TELEGRAM_FILE` (e.g. `/data/host/tamper-telegram.env`, `chmod 600`; read when the watcher arms). Putting the
  token into `/etc/conf.d/uplance-tamper` also works (`chmod 600`, `lbu commit`), but then the apkovl on the
  **unencrypted** boot partition holds it, against the rule "never put secrets under /etc"; only acceptable for a bot
  that sends nothing but these alerts. A file not owned by
  root or readable by group/others is ignored with a log line, and the app's bot is used. `uplance-tamper status`
  shows `telegram=yes (own bot)`.
- *Lock* (`TAMPER_MODE=lock`, default), in this order, each step with a short timeout:
  1. `cryptsetup luksSuspend uplance-data`: the volume key is wiped from kernel memory, all I/O on `/data` blocks;
  2. `rc-service uplancemail stop`; every process of the user uplancemail and everything using `/data`
     (`fuser -k -m`) is killed; `/run/uplancemail/env` (the server's secrets) is deleted;
  3. `sync`, then `echo 3 > /proc/sys/vm/drop_caches` (clean page cache: plaintext of `/data` files);
  4. Telegram message to the admin chat (curl, 5 s; the token goes to curl on stdin, never on a command line or into
     a log): "⚠️ Uplance Mail: neues Gerät erkannt (usb 1-2). Server gesperrt. Zum Entsperren: Server neu starten
     und uplance-unlock."
  5. `TAMPER_MODE=poweroff` only: `poweroff` (forced after 30 s).

  **If step 1 fails** (cryptsetup missing, an error or no answer within 10 s), the key is still in RAM and only
  getting it out counts: steps 2 and 3 are skipped (they protect nothing while the key is in RAM and the machine goes
  down), the message "🚨 … SPERREN FEHLGESCHLAGEN (cryptsetup luksSuspend: <Grund>) … Der Server wird hart
  ausgeschaltet." gets at most 3 s (curl 2 s), it is logged (`lock FAILED`, `uplance-tamper status` shows
  `lock=FAILED`), and the watcher runs `poweroff -f` right after (in `lock` and `poweroff` mode). In step 2, `fuser`
  exit code 1 means nothing used `/data`; any other failure is logged.

  After a lock the watcher keeps listening: every further watched device (a decoy plugged in after the first one, a
  medium) is appended to `/run/uplance-tamper/tripped` and logged.

  `TAMPER_MODE=alert`: only the message and a log line, nothing is locked (removes of non-baseline devices are logged
  too). Every mode logs what it did to the RAM
  syslog (`logread | grep uplance-tamper`; device names only, no IP addresses).
- *Restarts:* `uplance-update` restarts the watcher on the new binary; a restart (also a crash/respawn) keeps the
  baseline and the off/tripped state, so it opens no new grace window and still catches a device added meanwhile. A
  release without the `tamper` subcommand leaves the service waiting (`uplance-tamper status` says so).

**Recovery after a lock.** The server is down (mail waits at the senders, which retry for days: nothing is lost) and
`uplance-status` shows `data: SUSPENDED`. Find out what happened first (`logread | grep uplance-tamper`, the
message names the device). Then either

- **reboot** (`reboot`, or the panel if the shell hangs on `/data`), then `uplance-unlock` as after any boot; or
- **resume without reboot:** remove the device(s), then `ssh -t uplance-mail uplance-unlock`. It sees the suspended
  volume, lists what the watcher saw, and compares the devices attached now with the baseline
  (`uplancemail tamper check`: the watched subsystems, the USB/PCI identities and the medium in `sr0`). It **refuses
  while any watched device is attached that the baseline does not account for**: the one that tripped the watcher, a
  decoy added after it, a different device on a known port, an ISO left in the drive (also when a medium change
  tripped it). The new baseline would accept them. Only then it asks for the passphrase (`cryptsetup luksResume`,
  same passphrase) and **checks again right after the resume**: a device plugged in while `luksResume` waited for
  the passphrase makes it suspend the volume again at once (`luksSuspend`), keep the watcher's tripped state, list
  the device, have the watcher send "🚨 Uplance Mail: Gerät während uplance-unlock aufgetaucht (usb 1-5). Das Volume
  wurde sofort wieder gesperrt …" and exit with an error (if that `luksSuspend` fails: "… Erneutes SPERREN
  FEHLGESCHLAGEN …" and `poweroff -f`). Only when this check passes does it clean up the stopped server, start it and
  re-arm the watcher with a new baseline; the grace window after it compares with the baseline that passed the
  check (copied to `devices.start`), so whatever appears from then until the watcher arms is reported.
  `uplance-unlock --keep-devices` resumes anyway for expected devices: it lists them, logs them, asks you to type
  `JA` (with piped input: the first line, before the passphrase), and the watcher sends "⚠️ Uplance Mail: Entsperrt
  trotz fremder Geräte: …" (only if it has a bot: the app's token is gone after a lock unless the watcher had it in
  memory, see the own bot above). The check after the resume applies here too: a device that was not in the list
  you confirmed is refused as above; run `uplance-unlock --keep-devices` again to confirm it (the kept devices are
  named once more in the grace-window message, as they are not in the old baseline). If the check cannot run (no
  baseline, an old release), it refuses too; `--keep-devices` then resumes without it (and without the second
  check). If the resume fails, reboot.

`uplance-update` and `uplance-lock` refuse to run while the volume is suspended (they would hang on `/data`);
`uplance-status` then reads nothing below `/data` and shows `SUSPENDED – uplance-unlock`.

**Rollout of a change to the watcher** (both parts are needed): the shell parts (`common.sh`, `uplance-unlock`,
`uplance-tamper-run`) come with the overlay (copy them to the server, `lbu commit`); the Go parts with the next
release (`uplance-update`, which restarts the watcher). With the new scripts and an older release, the device lists
stay paths only, the check after `luksResume` still runs (it uses `tamper check`), but the owner gets no message
about a refused resume (the old watcher does not know `refused`; `uplance-unlock` says so).

**Commands** (root):

| Task | Command |
|---|---|
| State (armed/arming/disarmed/waiting/tripped), mode, baseline size, Telegram yes/no, arming attempts and last error | `uplance-tamper status` (also a line in `uplance-status`) |
| Planned hardware maintenance (hoster adds a disk, attaches an ISO, ...) | `uplance-tamper off` (logged; message "Wächter deaktiviert"), stays off until `uplance-tamper on` or the next `uplance-unlock` |
| Arm again, with the devices present now as the new baseline | `uplance-tamper on` |
| Send the alert message (marked as a test), lock nothing (dry run: "dry run: no message sent") | `uplance-tamper test` |
| Change mode / grace / own bot | edit `/etc/conf.d/uplance-tamper` (`TAMPER_MODE`, `TAMPER_GRACE`, `TAMPER_DRYRUN`, `TAMPER_TELEGRAM_TOKEN`, `TAMPER_TELEGRAM_CHAT`, `TAMPER_TELEGRAM_FILE`), `rc-service uplance-tamper restart`, `lbu commit` |
| Which devices would block a resume | `uplancemail tamper check` (as root, `/run/uplancemail/bin/uplancemail`; exit 3 = some) |
| The device list for the grace window, with identities | `/run/uplancemail/bin/uplancemail tamper snapshot -out FILE` (`cat /run/uplance-tamper/devices.start`) |

**What it protects against:** someone with access to the hypervisor's device management or to the physical machine
adding hardware to the *running* server to get at the data: a USB device (keyboard injection, network adapter,
storage for exfiltration), a disk or ISO with tools, a DMA-capable PCI/Thunderbolt/FireWire device. The key is gone
within a fraction of a second after the kernel reports the device.

**What it cannot do — be honest about it:**
- **A hypervisor memory snapshot or live RAM read is invisible from inside the VM.** No device appears; the host can
  copy the key before or without ever adding hardware. Section 12 still applies: on a VM the operator is trusted.
- **A reboot already locks everything** (the key exists only in RAM); the watcher adds nothing there. A cold boot
  attack on bare metal is not covered either.
- **Before arming** (between boot/unlock and the end of the grace period) and **while off** it does not lock; devices
  plugged in then become part of the baseline. The grace-window message reports watched devices that appeared after
  the boot-time list and devices swapped at a known path after `uplance-unlock` installed the binary, but a device
  that was already attached at boot is accepted silently, a swap between boot and that moment is not seen (the boot
  list has paths only), and the message depends on Telegram working. Check `uplance-tamper status` after
  maintenance.
- **Identities are not proof:** USB vendor/product/serial and PCI ids are what the device claims; a malicious device
  can copy those of the tablet it replaces. Only a swap without a remove event *and* with cloned ids at the same path
  gets through (the remove would drop the path from the baseline). Devices without an identity (USB interfaces, SCSI,
  disks) are compared by path only; a disk swapped at the same path is caught by its remove/add, not by an id.
- **The medium check** relies on `CDROM_DRIVE_STATUS` and the size in sysfs; if the drive does not answer, the size
  alone decides, which may be stale until the drive is opened.
- **A failed lock powers the server off hard** (`poweroff -f`); unsynced data is lost (we `sync` first), mail
  waits at the senders.
- **The resume check reads `/sys` and the baseline in RAM**; root (or code running as root) can edit both. It
  protects against a forgotten or hidden device, not against root on the server.
- It acts after the kernel has seen the device; a malicious device gets those milliseconds. Root on the server can
  stop it (`rc-service uplance-tamper stop`).
- **False positives mean downtime:** the hoster attaching an ISO or a disk during maintenance, a live migration that
  re-plugs devices, or a QEMU USB tablet being removed and re-added (a removed baseline device counts as new when it
  comes back) locks the server until someone runs `uplance-unlock` (no mail is lost; senders retry). Use
  `uplance-tamper off` around planned work or `TAMPER_MODE=alert` if this happens too often.

**Test procedure for the owner** (no lock):

1. On the PC: `sh deploy/ramos/test/tamper-dryrun.sh` feeds simulated uevents to the dry-run mode and checks the
   printed actions (also a failing `luksSuspend` via `-dry-run-fail cryptsetup`: message, then `poweroff -f` at
   once), and runs `uplance-unlock`'s resume check against a fake `/sys` (decoy, medium left in the drive,
   `--keep-devices` with and without `JA`, no baseline, a device plugged in during `luksResume` with and without
   `--keep-devices`, a device plugged in after the resume before the watcher arms), the grace window by identity (a
   different device on a known port) and the boot list without the binary; `go test ./internal/tamper` covers the
   parsing and decision rules, the swap and decoy cases, the grace window, the arming retry and the own bot.
2. On the server, after `uplance-unlock` and 30 s: `uplance-tamper status` shows `state=armed`, `mode=lock`, a
   baseline (the number of devices in `/sys/devices`) and `telegram=yes`; `uplance-tamper test` delivers the test message.
3. Dry run of a real event: set `TAMPER_DRYRUN=1` in `/etc/conf.d/uplance-tamper`, `rc-service uplance-tamper restart`,
   then attach a device in the hoster panel (e.g. an ISO to the CD drive) and read `logread | grep uplance-tamper`:
   it lists `dry-run: exec cryptsetup luksSuspend uplance-data` and the other steps without doing them. Detach
   it, set `TAMPER_DRYRUN=0` again and `rc-service uplance-tamper restart` (a dry-run trip
   is not kept: it re-arms with the same baseline). No `lbu commit` needed if the file ends as before.
4. Optional real test, in a quiet hour (mail waits for minutes): attach an ISO again with the watcher armed. The
   message arrives, `uplance-status` shows `SUSPENDED`; detach the ISO and run `uplance-unlock`.

## 13a. Tor onion service

The web app is also reachable as a Tor onion service (`http://<name>.onion`), for people who must not be seen
using it. Only the web app: no SMTP or IMAP over Tor (their certificates name the clearnet host).

- **How it works.** `tor` runs only an onion service (`etc/tor/torrc`: no SOCKS client, no relay). Port 80 of the
  onion name goes to the app's onion listener `UPLANCEMAIL_ONION_ADDR=127.0.0.1:8088` (loopback only; the app
  refuses anything else). With `HiddenServiceExportCircuitID haproxy` every connection starts with a PROXY line
  naming its Tor circuit, so the app's limits (sign-in, sign-up) hold per circuit, not one bucket for all of Tor
  (`internal/app/onion.go`, `auth.ClientKey`). The HTTPS pages send `Onion-Location`, which Tor Browser offers.
  Passkeys are bound to the clearnet host; over Tor people sign in with password and authenticator app.
- **No operator identity, no purchases over Tor.** The onion host never serves the legal operator data (name,
  address, contacts); Impressum, privacy policy, terms and the contract pages link to the clearnet site there, and
  booking or changing a plan is refused (`onion_not_supported`). See docs/ARCHITECTURE.md, 5a "No operator identity".
- **The key lives on the encrypted volume** (`/data/tor/onion`, the .onion name is its public half). So tor is
  not in a runlevel: `uplance-unlock` starts it after mounting `/data` (`tor_start`), and adds
  `UPLANCEMAIL_ONION_ADDR` and `UPLANCEMAIL_ONION_HOST` to the generated env once the name exists
  (`onion_env`). `uplance-lock` and the tamper watcher stop tor, so the key leaves RAM. Backups do not contain
  the key: a restored server gets a new onion name unless `/data/tor/onion` is copied over.
- **Keep `/data/tor/onion`** when moving the data volume, or the name changes. Tor's state and cached directory live in `/data/tor/state` (since v1.7.0; before, in RAM, a reboot meant ~5 minutes
  of directory download before the onion was reachable again; now about a minute).
- **Set up once** (as root on the host; `tor` is in Alpine's community repository):
  ```sh
  echo "https://dl-cdn.alpinelinux.org/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/community" >> /etc/apk/repositories
  apk add tor            # cached in /media/boot/cache, so it is there after a reboot
  lbu commit             # keeps the repository list, world and etc/tor/torrc
  uplance-update         # or: uplance-unlock on the next boot; prints "Onion service: http://....onion"
  ```
  Do **not** `rc-update add tor`. If `tor --list-modules` shows `pow: yes`, uncomment
  `HiddenServicePoWDefensesEnabled 1` in `/etc/tor/torrc` (proof-of-work against introduction floods; an
  option the build lacks stops tor from starting) and `lbu commit`. Limits: tor allows 32 streams per circuit
  (`HiddenServiceMaxStreams`), the app at most `UPLANCEMAIL_ONION_MAX_CONN` (default 1024) connections in all,
  and every per-client rate limit also counts all circuits together at 20 times the limit. Turning it off again: `rc-service tor stop`, remove
  `UPLANCEMAIL_ONION_*` from the site env if set there, `apk del tor`, `lbu commit`.

## 13b. Sending-only IP addresses (bulk mail)

The host can carry more IPv4 addresses for bulk mail (docs/BULK.md), each on its own virtual NIC with its own
gateway, e.g. `203.0.113.57` on eth1 (PTR and A: `out1.mail.example.com`) and `203.0.113.58` on eth2
(`out2.mail.example.com`). An `_spf.<platform domain>` record lists every sending IP for `include:` in customer SPF
records.

- **Adding a NIC may reboot the VM** (it depends on the provider): the volume is locked afterwards and someone must
  run `uplance-unlock`. Announce such changes first. NICs present at boot are in the tamper baseline (no alert).
- **Routing by source:** the main table keeps eth0 as the only default route, so everything else is unchanged.
  Each sending address has its own table (101, 102) with its gateway and a rule `from <address>`; only a
  connection bound to that address uses it. `/etc/network/interfaces` holds the stanzas (not in `interfaces.in`:
  a fresh install starts with eth0 only; add them back by hand).
- **Nothing comes in on them:** `/etc/nftables.nft` drops new connections on eth1/eth2 (replies to our own
  connections pass). `/etc/sysctl.d/90-uplance.conf`: `arp_ignore=1`, `arp_announce=2` (two NICs in one /24),
  loose `rp_filter` and no IPv6 on eth1/eth2.
- **Check:** `curl -4 --interface 203.0.113.57 https://1.1.1.1/cdn-cgi/trace` shows `ip=203.0.113.57`; from
  outside, every port of the two addresses times out.
- IPv6 /64s came with the NICs but are not configured: bulk mail goes over IPv4 only.

## 14. Fallback: custom ISO + VNC

If the conversion fails half-way (or for a later reinstall) and the provider's panel can boot a custom ISO: boot `alpine-virt-3.24.x-x86_64.iso` (from https://alpinelinux.org/downloads/, check its
signature), log in on the VNC console as `root` (no password on the live ISO), then:

```sh
ip addr add <server-ipv4>/24 dev eth0 && ip link set eth0 up && ip route add default via <gateway-ipv4>
echo nameserver 1.1.1.1 > /etc/resolv.conf
setup-apkrepos -1 && apk add bash curl gnupg tar coreutils util-linux openssh
mount -o remount,size=1600m /
mkdir -p /root/.ssh && echo '<content of uplance-mail.pub>' > /root/.ssh/authorized_keys
rc-service sshd start
```

From the PC: copy `deploy/ramos` as in section 3 and run `ssh -t root@<server-ipv4> bash /root/ramos/install-from-ubuntu-debian.sh --disk sda`
(on a live system `--disk` is required: `/` is RAM). Detach the ISO in the panel before the reboot. Without a custom
ISO option the remaining rescue is the provider's reinstall (Ubuntu again) and a fresh run of section 3.

## 15. Reference

**Native HTTPS in the app** (any deployment; used here):

| Variable | Meaning |
|---|---|
| `UPLANCEMAIL_HTTPS_ADDR` | e.g. `:443`: serve web UI, API and DAV over TLS with the certificate of the tls-mode (the app's ACME client); HTTP/2; `Strict-Transport-Security: max-age=31536000` on every response. Unset/`off` (Docker): unchanged, plain HTTP behind the proxy. |
| `UPLANCEMAIL_HTTP_ADDR` | with HTTPS_ADDR, e.g. `:80`: answers `/.well-known/acme-challenge/` (http-01) and Thunderbird's autoconfig URLs, redirects everything else to `https://<same host>` (301 for GET/HEAD, 308 otherwise). Required for http-01. |
| `UPLANCEMAIL_ACME_DOMAINS` | every web/mail host name clients use must be on the certificate. Customer domains' `mta-sts.<domain>` hosts can be added at run time through `tlsprov.ExtraNames` (hook for the domains module; see `internal/acme/acme.go`). |
| `UPLANCEMAIL_TRUSTED_PROXIES` | not needed (no proxy; leave unset = loopback). Secure cookies, the CSRF origin check and DAV's TLS check work on the direct TLS connection. |
| `UPLANCEMAIL_HOST_RAM_ONLY=1` | set only on this host (`/etc/uplance/uplancemail.env`); the legal page then states RAM-only operation. Never set it on a Docker host. |
| `UPLANCEMAIL_INBOUND_CLAMD_ADDR=` | empty: no virus scanning (see the migration note on stored settings). |

**Commands on the host:** `uplance-init-data` (once), `uplance-unlock`, `uplance-lock`, `uplance-update`,
`uplance-os-update`, `uplance-status`, `uplance-tamper` (section 13), `uplancemail` (CLI wrapper), `lbu commit`,
`logread`.

**Ports (nftables):** in 22, 25, 80, 143, 443, 465, 587, 993; out: everything. 143 (IMAP with STARTTLS, login only
after STARTTLS) stays open for clients configured that way; drop it from `/etc/nftables.nft` +
`lbu commit` once nobody uses it.

**Paths:** `/media/boot` (boot partition, read-only), `/etc/uplance/` (host.conf, allowed_signers, OS defaults of the
env), `/data/host/` (uplancemail.env, release.conf, github-token, releases/), `/data/mail/` (data dir),
`/run/uplancemail/` (binary + generated env, RAM), `/run/uplance-tamper/` (tamper watcher: baseline, state,
control socket, RAM), `/etc/conf.d/uplance-tamper` (its mode).
