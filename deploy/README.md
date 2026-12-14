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

What the pipeline does when something goes wrong. Nothing waits for a person; each case is handled by the run itself
and written to the log and `work/run_report.md`:

| What happens | What the pipeline does |
|---|---|
| A second run starts while one is in progress | It refuses to start (`work/run.lock`). |
| The network is down at the start | Waits up to 30 minutes for the Claude API (`APT_NET_WAIT`, seconds; 0 turns it off). |
| More than half the feeds fail | Waits for the network and collects once more. |
| A feed keeps failing | The listings session is told to read that source's own listing page instead. |
| Some research sessions fail, or budget or time runs out | The unworked items stay at the front of the next cycle's lists. |
| No research session succeeds | Publishes without new research, says so in the notification, keeps the look-back window open and runs again the next Friday. |
| The review fails | Tries once more. If that fails too, the cycle's entries are held in `work/held/`, not published, and joined to the next run, which is brought forward a week. |
| A rewording loses or adds a fact | That rewording is dropped; the cell stays as it was. |
| New text still breaks the wording rules | The wording pass rewords those rows next cycle. |
| A hand fix no longer finds its text | Logged only: the text it corrected has been rewritten. |
| The gate fails | The cycle's files go to `work/rejected/`, the previous workbook stays published, and the pipeline runs again the next Friday. |
| A stage crashes | A notification is sent and the pipeline runs again the next Friday. |

"Runs again the next Friday" is the file `work/retry`: the service normally skips every second week, and runs in the
week between when that file exists. A full run removes it at the start.

Wording: `data/SPEC.md` ("Writing") sets the rules for the prose cells and `apt.py validate --style` checks them. Each
cycle a `style` pass rewords up to 24 existing rows that break them (`APT_STYLE_ROWS`), without research; the validator
refuses a rewording that loses or adds a name, a number or a caveat. `apt.py style -v` lists what is still flagged.
To run only that pass: add `-p Environment="APT_PASSES=style APT_STYLE_ROWS=48"` to the `systemd-run` line and give the
stages `plan research review gate publish github notify`.

Analyst operations (`data/SPEC.md`, "Analyst operations"): besides research, each cycle runs three more passes.
`correlate` decides pairs of rows that may be one actor or should reference each other (merge, relate or distinct;
`APT_CORRELATE`, default 8 pairs). `redact` sources or removes statements marked unverified (`APT_REDACT`, default 5
rows); any pass may also redact a statement it finds wrong. `compress` condenses `recent` cells over 2,500 characters
(`APT_COMPRESS`, default 4 rows). Each has a mechanical check, and at the gate a faulty entry is dropped on its own.
`APT_PASSES=correlate,redact,compress` runs only those.
