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
sudo rsync -a --delete --chown="$SVC:$SVC" \
    --exclude '.venv/' --exclude '__pycache__/' --exclude '.git/' --exclude 'work/state.json' --exclude 'work/rejected/' --exclude 'work/checked.json' --exclude 'work/baseline_*.json' \
    --filter 'P data/add_20*' --filter 'P CHANGELOG.md' --filter 'P work/run_notes.md' \
    "$REPO_DIR/" "$BASE/app/"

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
sudo install -o root -g root -m 0644 "$REPO_DIR/deploy/apt-sheet.service" "$REPO_DIR/deploy/apt-sheet.timer" "$UNITS/"
sudo systemctl daemon-reload
sudo systemctl enable --now apt-sheet.timer

step "state"
systemctl list-timers apt-sheet.timer --no-pager | sed -n 1,3p
echo "Config: $CONF/env   Output: $BASE/out   Logs: journalctl -u apt-sheet.service"
