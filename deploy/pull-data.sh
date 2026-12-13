#!/usr/bin/env bash
#
# Copy what the pipeline wrote on the service side back into this checkout, so the checkout builds the same workbook
# that is published. Run as `potato` (uses sudo to read the service's files). Run it before working on the data and
# after every pipeline run; then commit.
#
# Copies: data/add_20*.json, data/row_dates.json, data/existing_names.txt, CHANGELOG.md, and the current cycle's
# ledger, review and attention notes under work/ (git-ignored). Never deletes anything here.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP=/srv/apt-sheet/app

sudo rsync -a --no-owner --no-group --chown="$(id -un):$(id -gn)" --itemize-changes \
    --include 'data/' --include 'data/add_20*' --include 'data/row_dates.json' --include 'data/existing_names.txt' \
    --include 'CHANGELOG.md' \
    --include 'work/' --include 'work/ledger_*.json' --include 'work/review_*.json' --include 'work/attention.md' --include 'work/checked.json' \
    --exclude '*' \
    "$APP/" "$REPO_DIR/"
echo "Service data copied into $REPO_DIR. Rebuild with: .venv/bin/python scripts/apt.py build"
