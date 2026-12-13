# Running the pipeline on the server

The workbook is published by a copy of this repository under `/srv/apt-sheet/app`, run by the `svc-apt` system user
from `apt-sheet.timer` (Fridays 04:00, every second week). Configuration and credentials are in `/etc/apt-sheet/env`
(template: `env.example`); none of them live in the repository.

| Task | Command |
|---|---|
| Install or update the service copy from this checkout | `deploy/install.sh` |
| Bring the pipeline's data back into this checkout | `deploy/pull-data.sh`, then commit |
| Run a full refresh now | `sudo systemd-run --wait --pipe --uid=svc-apt --gid=svc-apt -p EnvironmentFile=/etc/apt-sheet/env -p Environment=HOME=/srv/apt-sheet -p WorkingDirectory=/srv/apt-sheet/app /srv/apt-sheet/app/.venv/bin/python /srv/apt-sheet/app/pipeline/run.py` |
| Rebuild and publish without new research | the same line followed by `plan gate publish github notify` |
| Logs | `journalctl -u apt-sheet.service` |

Who owns which files:

- The checkout owns the code, `data/SPEC.md`, the base data files and the hand-written fix files.
- The service owns what the pipeline writes: `work/`, each cycle's `data/add_20*.json`, `data/row_dates.json` and
  `CHANGELOG.md`. `install.sh` never overwrites or deletes those; it prints a note when the checkout's copy differs.
  To change one of them by hand, edit the service's copy, or better, add an entry to a fix file.

What the pipeline does when something goes wrong:

- A second run while one is in progress refuses to start (`work/run.lock`).
- Before research it waits up to 30 minutes for the Claude API to be reachable (`APT_NET_WAIT`, seconds; 0 turns it off).
- A research session that fails for any reason is counted. If none succeeds, the changelog and the notification say
  that research did not run, and the next run looks back over the missed period.
- Anything a person should look at (failed sessions, a feed that has failed three runs in a row, hand fixes that no
  longer match their row, an unreviewed cycle) is listed in the notification and in `work/attention.md`.
- If the gate fails, this cycle's files are moved to `work/rejected/` and the previous workbook stays published.
- A crash in any stage sends a notification.

Wording: `data/SPEC.md` ("Writing") sets the rules for the prose cells and `apt.py validate --style` checks them. Each
cycle a `style` pass rewords up to 24 existing rows that break them (`APT_STYLE_ROWS`), without research; the validator
refuses a rewording that loses or adds a name, a number or a caveat. `apt.py style -v` lists what is still flagged.
To run only that pass: add `-p Environment="APT_PASSES=style APT_STYLE_ROWS=48"` to the `systemd-run` line and give the
stages `plan research review gate publish github notify`.
