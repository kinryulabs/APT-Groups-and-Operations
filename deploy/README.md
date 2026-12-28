# Running the pipeline on the server

The workbook is published by a copy of this repository under `/srv/apt-sheet/app`, run by the `svc-apt` system user
on Fridays at 04:00, every second week. Configuration and credentials are in `/etc/apt-sheet/env` (template:
`env.example`); none of them live in the repository.

**Form (clanker-server `RUNTIME.md` section 2):** the pipeline runs as a rootless Podman Quadlet container under
`svc-apt`, at the owner's request of 2026-12-20; the dashboard runs as a native unit under `svc-apt`. Both are
declared in `deploy/oneview.toml`.

| Task | Command |
|---|---|
| Install or update the service copy from this checkout | `deploy/install.sh` |
| Bring the pipeline's data back into this checkout | `deploy/pull-data.sh`, then commit |
| Run a full refresh now | `sudo systemd-run --wait --pipe --uid=svc-apt --gid=svc-apt -p EnvironmentFile=/etc/apt-sheet/env -p Environment=HOME=/srv/apt-sheet -p WorkingDirectory=/srv/apt-sheet/app /srv/apt-sheet/app/.venv/bin/python /srv/apt-sheet/app/pipeline/run.py` |
| Rebuild and publish without new research | the same line followed by `plan gate publish github notify` |
| Logs | `sudo ls /srv/apt-sheet/app/work/logs/` (one file per run day, the last 26 kept); the journal has `sudo journalctl CONTAINER_NAME=apt-sheet-run`, as far back as the system journal reaches |
| Build the image, install the container unit | `deploy/container/install.sh` (`--rebuild` to patch, `--switch` / `--switch-back` to move the schedule) |
| Next scheduled run | `sudo systemctl --user -M svc-apt@ list-timers apt-sheet-run.timer` |
| Dashboard | http://192.168.18.51:8790/d/apt-sheet/ (Oneview page login); service `apt-sheet-dash.service` |

The "run now" lines start the pipeline natively from the same files and the same lock. To run it by hand in the
container instead, flag a retry and start the unit: `sudo -u svc-apt touch /srv/apt-sheet/app/work/retry`, then
`sudo systemctl --user -M svc-apt@ start --no-block apt-sheet-run.service`.

## The container

- **What is in it.** `deploy/container/Containerfile`: Debian 13 slim pinned by digest, Python with openpyxl,
  google-auth and requests from Debian's packages, git and ssh. Nothing of ours: the code, its data, the Claude CLI
  (`/srv/apt-sheet/bin`) and the settings are bind-mounted, so `deploy/install.sh` stays the only way code reaches
  the service and a code change needs no rebuild.
- **The unit.** `deploy/container/apt-sheet-run.container`, installed root-owned as
  `/etc/containers/systemd/users/975/apt-sheet-run.container` with `Image=localhost/apt-sheet-runtime:current`. If the image is missing at start (a reset or damaged store), the unit builds it again before the run. It becomes
  `apt-sheet-run.service` in `svc-apt`'s user manager, started by `apt-sheet-run.timer`
  (`/srv/apt-sheet/.config/systemd/user/`). Read-only root, no capabilities, no published port, `Timezone=local`
  (the pipeline files its work under the local date).
- **Secrets.** `/etc/apt-sheet` is mounted read-only and `deploy/container/entry.py` reads the settings file itself,
  so no secret is in the unit, in `podman inspect` or in `systemctl show`. The file stays `root:svc-apt 0640`: the
  service can read it and cannot change it.
- **Claude.** Through Oneview's broker, as before: the unit keeps `svc-apt`'s `oneview-ai` group
  (`GroupAdd=keep-groups`) and binds `aicred.sock`, the `oneview` client and its `claude` shim. The lane's own token
  in the settings file is the fallback.
- **Patching.** `apt-sheet-image.timer` rebuilds the image on the 9th of each month and keeps the old one if the build fails. By hand, after a Debian security advisory for one of the packages:
  `deploy/container/install.sh --rebuild`. For a newer base, pull `debian:13-slim`, put its digest in the
  Containerfile, commit, then the same command.
- **Back to the native unit.** `deploy/container/install.sh --switch-back`. The native `apt-sheet.service` and
  `apt-sheet.timer` stay installed for that; only one of the two timers is ever enabled, and `deploy/install.sh`
  keeps it so.
- **Operating it.** `sudo systemctl --user -M svc-apt@ status apt-sheet-run.service`. Never
  `loginctl terminate-user svc-apt` and never `podman system check --repair` (RUNTIME.md 4.15).
- **One-time setup, done 2026-12-20** (RUNTIME.md 4.3): subordinate id slot 3 (700196608-700262143), lingering, the
  Oneview user reporter.

Checked on 2026-12-20 inside the container: the self-test (23 of 23), the stages `sync feeds plan gate` against the
live files, one Claude call through the shim, the generated unit started by systemd, the off-week skip. Not checked:
a scheduled full run (first on 2026-12-25), and the user timer across a reboot.

## Sessions side by side

Research and review sessions run `APT_PARALLEL` at a time (default 4; 1 is one after another, as before 2026-12-28).
Each session gets its own folder under `work/` (`w01`, `r01`, ...) for the files it writes, and the pipeline joins
them to the cycle's real files when the session ends, so no two sessions edit one file. The listings pass runs
first and alone, the list passes then run together, and the wording passes run last. A review changes the real
files only when every review session has ended well. One usage-limit wait and one budget are shared by all
sessions. Side by side costs the same tokens: it shortens the run, not the bill.

## Sources

`pipeline/feeds.txt` lists the feeds, 109 of them since 2026-12-28. A fourth column can say `filtered` (general
news and press feeds: only posts that name a row or a state actor are kept), `cap=N` and `stale=N` (days). They are
fetched ten at a time. `work/feed_health.json` records each feed as ok, stale or failed; a feed that is bad three
runs in a row is named in the run notes.

`sync` downloads the catalogues (ATT&CK enterprise, ICS and mobile, the MISP galaxy and its copy of 360's list,
Microsoft's naming list). Entries with no row become new candidates and synonyms a row lacks become fix items.
The ThaiCERT cards and Malpedia are left out on purpose: the first disallows the download in robots.txt, the
second is licensed non-commercial.

Before each plan, `scripts/vendor_names.py` compares the vendors' own name lists (Microsoft, Mandiant, Google,
Unit 42) with the sheet and writes `work/vendor_gaps.json`; the plan turns it into fix items and candidates.
CrowdStrike, Sophos and Dragos publish lists too. Their site terms forbid automated reading though robots.txt
allows the pages, so the code leaves them off unless `APT_VENDOR_RESTRICTED=1`. The owner turned them on for this
box on 2026-12-28 (set in `/etc/apt-sheet/env`); one fetch per run, half a second apart, stopping at the first refusal. `APT_VENDOR_NAMES=0` turns the whole check off.

## First look and quality check

Before the refresh pass a small model (`APT_MODEL_LOOK`) runs two searches per row and says whether anything is
newer than the row's latest entry. A row with nothing newer is recorded as checked and skips research; a row a
feed post names, or one the look did not decide, goes to research as before. `APT_LOOK=0` turns it off.

The gate runs `scripts/quality.py` after the build. It compares each row with the sheet as last published and
with `data/golden.json`, a list of facts about well-known rows. Updates that emptied a filled cell, changed a
country or dropped live links are taken back and the sheet rebuilt; the rows come round again later. A fixed
fact that is still broken after that rejects the cycle. `work/quality.json` keeps the counts per run.

## Link checking

After the notification, a last stage (`links`) asks a rotating 1600 of the workbook's source links whether they still
answer (`APT_LINKS`; 0 turns it off). It identifies itself honestly and never works round a refusal: a site that
refuses or times out is not counted as dead. A link that is gone (404, 410, no such host) on two checks at least a
week apart is written to `work/dead_links.json`, and the next plan gives its row to the fix pass with the dead
addresses named. The stage cannot fail a run.

## The dashboard

`dashboard/serve.py` (Python standard library only) serves one page on `127.0.0.1:8986`: a world map of attributed
origin, targets and cyber force units; a graph of the links between rows (the Overlaps cell and the correlate pass);
the pipeline's stages, last results, costs and rotation. It reads the service's files and writes nothing. The LAN
reaches it only through the Oneview hub, which adds the login. `dashboard/world.json` is Natural Earth 1:110m country
outlines (public domain), as prepared by the kinryu-portal lane. `tests/test_dashboard.py` is its self-test; it is
kept out of the gate's self-test so that a dashboard fault can never stop a publication.

## Files, failures, wording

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
| A session hits the Claude usage limit and the message names a reset time | If the reset is within 5 hours (`APT_LIMIT_WAIT`, seconds; 0 turns it off) and leaves the run half an hour inside the unit's 8 hours (`APT_RUN_TIMEOUT`, seconds), the run sleeps until three minutes after it and runs the same session again. That failure is not counted. Once in the research stage and once in the review; a later, further or unreadable limit is an ordinary failed session (the rows below). |
| Some research sessions fail, or budget or time runs out | The unworked items stay at the front of the next cycle's lists. |
| No research session succeeds | Publishes without new research, says so in the notification, keeps the look-back window open and runs again the next Friday. |
| The review fails | Tries once more. If that fails too, the cycle's entries are held in `work/held/`, not published, and joined to the next run, which is brought forward a week. |
| A rewording loses or adds a fact | That rewording is dropped; the cell stays as it was. |
| New text still breaks the wording rules | The wording pass rewords those rows next cycle. |
| A hand fix no longer finds its text | Logged only: the text it corrected has been rewritten. |
| The gate fails | The cycle's files go to `work/rejected/`, the previous workbook stays published, and the pipeline runs again the next Friday. |
| A stage crashes | A notification is sent and the pipeline runs again the next Friday. |

The usage-limit wait: the reset time is read from the session's own message ("resets 9am (Asia/Singapore)",
"resets 3:30pm", "resets Dec 27, 9am (Asia/Singapore)"); a zone in brackets is honoured, otherwise the time is local.
The log has one line, "usage limit: waiting until HH:MM, then carrying on", and the run report and the notification
say that it happened. Time spent waiting is added to the research stage's own limit (`APT_RESEARCH_TIMEOUT`), up to
an hour before the unit's limit, which is kept for the review and the stages after it. `APT_RUN_TIMEOUT` (default
28800) must follow `TimeoutStartSec` if that is ever changed. Added after 2026-12-25, when a weekly limit that reset
four hours later cost the cycle a week.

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
