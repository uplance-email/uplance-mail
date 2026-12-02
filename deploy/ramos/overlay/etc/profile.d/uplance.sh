# /etc/profile.d/uplance.sh (deploy/ramos)
# No core dumps from interactive shells either.
ulimit -c 0 2>/dev/null
# Shell history only in RAM (the root file system is tmpfs) and short.
HISTSIZE=500
export HISTSIZE
if [ "$(id -u)" = 0 ] && ! mountpoint -q /data 2>/dev/null; then
	printf '\n  /data is LOCKED: mail is down. Run uplance-unlock.\n\n'
fi
