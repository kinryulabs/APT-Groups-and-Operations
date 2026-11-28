#!/usr/bin/env bash
#
# Point the pipeline at a Google service account and the sheet it should keep up to date.
#   ./deploy/set-google-sa.sh /path/to/service-account.json SHEET_ID [--publish]
# Copies the key to /etc/apt-sheet/google-sa.json (root:svc-apt, 0640), sets GOOGLE_APPLICATION_CREDENTIALS and
# APT_SHEET_ID in /etc/apt-sheet/env, prints the account's e-mail (share the sheet with it as Editor), and with
# --publish replaces the sheet's content with the current workbook as a test.
set -euo pipefail
KEY="${1:?path to the service-account JSON}"; SHEET="${2:?Google Sheet id}"; DO="${3:-}"
CONF=/etc/apt-sheet; ENVF=$CONF/env
[[ -r "$KEY" ]] || { echo "cannot read $KEY"; exit 1; }
python3 -I - "$KEY" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("type") == "service_account", "this is not a service-account key file"
print("service account:", d["client_email"])
print("-> share the Google Sheet with that address as Editor before publishing")
PY
sudo install -o root -g svc-apt -m 0640 "$KEY" "$CONF/google-sa.json"
setvar() { if sudo grep -q "^#\? *$1=" "$ENVF"; then sudo sed -i "s|^#\? *$1=.*|$1=$2|" "$ENVF"; else echo "$1=$2" | sudo tee -a "$ENVF" >/dev/null; fi; }
setvar GOOGLE_APPLICATION_CREDENTIALS "$CONF/google-sa.json"
setvar APT_SHEET_ID "$SHEET"
sudo sed -i 's|^GOOGLE_OAUTH_TOKEN_FILE=|# GOOGLE_OAUTH_TOKEN_FILE=|' "$ENVF"
echo "configured: https://docs.google.com/spreadsheets/d/$SHEET/"
if [[ "$DO" == "--publish" ]]; then
    sudo systemd-run --quiet --wait --pipe --uid=svc-apt --gid=svc-apt -p EnvironmentFile="$ENVF" \
        -p WorkingDirectory=/srv/apt-sheet/app -p Environment=HOME=/srv/apt-sheet \
        /srv/apt-sheet/app/.venv/bin/python /srv/apt-sheet/app/pipeline/run.py publish
fi
