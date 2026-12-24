#!/usr/bin/env bash
#
# Install or update the APT-sheet fortnightly pipeline on the server. Idempotent; run as `potato`.
# It calls sudo (passwordless here), so read it first.
#
# What it does: creates the svc-apt system user, copies this checkout to /srv/apt-sheet/app, builds a venv,
# copies the Claude Code binary to /srv/apt-sheet/bin (the service cannot read /home), installs the systemd
# service + timer and enables the timer.
# What it does NOT do: open any port (the pipeline only makes outbound requests), touch the firewall or the
# VPN, or write secrets. Fill /etc/apt-sheet/env yourself afterwards.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SVC=svc-apt
BASE=/srv/apt-sheet
CONF=/etc/apt-sheet
UNITS=/etc/systemd/system

step() { printf '\n\033[1m%s\033[0m\n' "$*"; }

step "service account"
id "$SVC" &>/dev/null || sudo useradd --system --home-dir "$BASE" --shell /usr/sbin/nologin "$SVC"
sudo install -d -o "$SVC" -g "$SVC" -m 0750 "$BASE" "$BASE/app" "$BASE/out"
sudo install -d -o root -g root -m 0755 "$BASE/bin"

step "application files"
# The service owns what the pipeline writes: its work/ folder, each cycle's data/add_20* files, the row dates and the
# changelog. Those are never overwritten or deleted from here (a stale checkout once put back rows the review had
# removed); they are only copied when the service does not have them yet. deploy/pull-data.sh brings them back
# into the checkout.
OWNED=(--exclude 'work/' --exclude 'data/add_20*' --exclude 'data/row_dates.json' --exclude 'CHANGELOG.md')
sudo rsync -a --delete --chown="$SVC:$SVC" \
    --exclude '.venv/' --exclude '__pycache__/' --exclude '.git/' "${OWNED[@]}" \
    "$REPO_DIR/" "$BASE/app/"
sudo rsync -a --ignore-existing --chown="$SVC:$SVC" \
    --include 'data/' --include 'data/add_20*' --include 'data/row_dates.json' --include 'CHANGELOG.md' --exclude '*' \
    "$REPO_DIR/" "$BASE/app/"
for f in "$REPO_DIR"/data/add_20* "$REPO_DIR/data/row_dates.json" "$REPO_DIR/CHANGELOG.md"; do
    [[ -e "$f" ]] || continue
    rel="${f#"$REPO_DIR"/}"
    sudo cmp -s "$f" "$BASE/app/$rel" || echo "  note: $rel differs from the service's copy; the service's copy was kept (deploy/pull-data.sh fetches it)"
done

step "python environment"
[[ -x "$BASE/app/.venv/bin/python" ]] || sudo -u "$SVC" python3 -m venv "$BASE/app/.venv"
sudo -u "$SVC" "$BASE/app/.venv/bin/pip" install --quiet --upgrade openpyxl google-auth google-auth-oauthlib requests

step "claude binary"
CLAUDE_SRC="$(readlink -f "$(command -v claude)")"
sudo install -o root -g root -m 0755 "$CLAUDE_SRC" "$BASE/bin/claude"

step "configuration"
sudo install -d -o root -g "$SVC" -m 0750 "$CONF"
if ! sudo test -f "$CONF/env"; then      # sudo: potato cannot see inside $CONF, and a plain test would wrongly say "absent"
    sed -e "s|^CLAUDE_BIN=.*|CLAUDE_BIN=$BASE/bin/claude|" "$REPO_DIR/deploy/env.example" | sudo tee "$CONF/env" >/dev/null
fi
sudo chown root:"$SVC" "$CONF/env"; sudo chmod 0640 "$CONF/env"

step "systemd units"
sudo install -o root -g root -m 0644 "$REPO_DIR/deploy/apt-sheet.service" "$REPO_DIR/deploy/apt-sheet.timer" \
    "$REPO_DIR/deploy/apt-sheet-dash.service" "$UNITS/"
sudo systemctl daemon-reload
# One schedule only: once the container timer is switched on (deploy/container/install.sh --switch) the native
# timer stays off, or the pipeline would run twice on the same Friday.
if sudo test -e "$BASE/.config/systemd/user/timers.target.wants/apt-sheet-run.timer"; then
    sudo systemctl disable --now apt-sheet.timer 2>/dev/null || true
    echo "  schedule: container timer (apt-sheet-run.timer, svc-apt's user manager); native timer left off"
else
    sudo systemctl enable --now apt-sheet.timer
fi
sudo systemctl enable apt-sheet-dash.service
sudo systemctl restart apt-sheet-dash.service     # the dashboard: loopback only, reached through the Oneview hub

step "state"
systemctl list-timers apt-sheet.timer --no-pager | sed -n 1,3p
( cd / && sudo -u "$SVC" env XDG_RUNTIME_DIR="/run/user/$(id -u "$SVC")" systemctl --user list-timers apt-sheet-run.timer --no-pager 2>/dev/null | sed -n 1,2p ) || true
echo "Config: $CONF/env   Output: $BASE/out   Logs: journalctl -u apt-sheet.service"
