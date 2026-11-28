#!/usr/bin/env bash
#
# Store a Claude OAuth token (from `claude setup-token`) for the pipeline, without it touching shell
# history or the screen:   ./deploy/set-claude-token.sh
# Then it runs a one-line smoke test as the service account.
set -euo pipefail
ENVF=/etc/apt-sheet/env
read -r -s -p "Paste the token from 'claude setup-token' and press Enter (input is hidden): " TOK; echo
[[ ${#TOK} -ge 40 ]] || { echo "that does not look like a token (too short)"; exit 1; }
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
sudo grep -v '^#\? *CLAUDE_CODE_OAUTH_TOKEN=' "$ENVF" > "$TMP"
printf 'CLAUDE_CODE_OAUTH_TOKEN=%s\n' "$TOK" >> "$TMP"
sudo install -o root -g svc-apt -m 0640 "$TMP" "$ENVF"
unset TOK
echo "stored in $ENVF. Smoke test as svc-apt:"
sudo systemd-run --quiet --wait --pipe --uid=svc-apt --gid=svc-apt -p EnvironmentFile="$ENVF" \
    -p WorkingDirectory=/srv/apt-sheet/app -p Environment=HOME=/srv/apt-sheet \
    /srv/apt-sheet/bin/claude -p "Reply with exactly: pipeline auth ok" --max-budget-usd 1 || echo "smoke test FAILED"
