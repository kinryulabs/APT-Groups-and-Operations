#!/usr/bin/env bash
#
# Build the pipeline's runtime image and install its Quadlet unit and timer for svc-apt. Idempotent; run as potato
# after deploy/install.sh (which puts this folder in /srv/apt-sheet/app). It calls sudo, so read it first.
#
#   deploy/container/install.sh            build if the Containerfile changed, install the unit and the timer file
#   deploy/container/install.sh --rebuild  build again whatever changed (monthly patching)
#   deploy/container/install.sh --switch   also hand the schedule to the container timer and stop the native one
#   deploy/container/install.sh --switch-back   the reverse
# One-time setup this relies on (clanker-server RUNTIME.md 4.3, done 2026-12-20): svc-apt's subid slot 3, lingering,
# the Oneview user reporter.
set -euo pipefail

SVC=svc-apt
UIDN="$(id -u "$SVC")"
SRC=/srv/apt-sheet/app/deploy/container
QDIR=/etc/containers/systemd/users/$UIDN
asvc() { ( cd / && sudo -u "$SVC" env XDG_RUNTIME_DIR="/run/user/$UIDN" "$@" ); }

want="$(sudo sha256sum "$SRC/Containerfile" | cut -c1-12)"
tag="localhost/apt-sheet-runtime:$(date +%F)-$want"
have="$(asvc podman images --format '{{.Repository}}:{{.Tag}}' | grep -- "-$want\$" | head -1 || true)"
if [[ "${1:-}" == "--rebuild" || -z "$have" ]]; then
    echo "building $tag"
    asvc podman build --pull=never -q -t "$tag" -f "$SRC/Containerfile" "$SRC"
    have="$tag"
fi
asvc podman tag "$have" localhost/apt-sheet-runtime:current
echo "image $have (also tagged :current)"

sudo install -d -m 0755 -o root -g root "$QDIR"
sudo install -m 0644 -o root -g root "$SRC/apt-sheet-run.container" "$QDIR/apt-sheet-run.container"
sudo install -m 0644 -o "$SVC" -g "$SVC" "$SRC/apt-sheet-run.timer" "$SRC/apt-sheet-image.service" "$SRC/apt-sheet-image.timer" /srv/apt-sheet/.config/systemd/user/
asvc /usr/lib/systemd/system-generators/podman-system-generator --user --dryrun >/dev/null
asvc systemctl --user daemon-reload
asvc systemd-analyze --user --generators=true verify apt-sheet-run.service
echo "installed: $QDIR/apt-sheet-run.container"

asvc systemctl --user enable --now apt-sheet-image.timer     # monthly rebuild for security updates

case "${1:-}" in
--switch)      # the container takes the schedule; the native unit stays installed as the way back
    sudo systemctl disable --now apt-sheet.timer
    asvc systemctl --user enable --now apt-sheet-run.timer ;;
--switch-back) # the native unit takes the schedule again
    asvc systemctl --user disable --now apt-sheet-run.timer
    sudo systemctl enable --now apt-sheet.timer ;;
esac
asvc systemctl --user list-timers apt-sheet-run.timer --all --no-pager | sed -n 1,2p
systemctl is-enabled apt-sheet.timer | sed 's/^/native apt-sheet.timer: /' || true
