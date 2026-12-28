#!/usr/bin/env python3
"""Fortnightly refresh pipeline for the APT workbook.

Stages (each can be run alone: `run.py sync feeds plan research review gate publish github notify`, default = all):
  sync      refresh reference catalogues under source/ (MITRE ATT&CK STIX, MISP threat-actor galaxy)
  feeds     vendor and government RSS/Atom feeds -> work/feeds.json (what was published since the last refresh)
  plan      deterministic work list -> work/plan.json (state-focused: catalogue gaps, stale rows, lint, and a few
            entries of the Cyber forces tab to re-check), rotating
  research  headless Claude Code sessions with pipeline/research_prompt.md, one per pass, capped by APT_BUDGET_USD;
            every list item must be accounted for in work/ledger_<stamp>.json, and skipped items are sent back once
  review    a separate session re-reads each new claim's source and corrects or removes what it does not support
  gate      self-test, validate new files, rebuild, refuse to continue on any regression; write changelog
  publish   copy the xlsx to APT_OUT_DIR; replace the Google Sheet in place if credentials are configured
  github    commit the refreshed data and workbook to the public repository (APT_GIT_REMOTE), with a deploy key
  notify    one Telegram line via tg-notify if TG_TOKEN/TG_CHAT are set

Fails closed: if the gate fails, this cycle's add_<stamp>*.json files are moved to work/rejected/ and the
previous workbook stays published. State is in work/state.json. Config comes from the environment
(see deploy/env.example).
"""
import datetime as dt, fcntl, hashlib, json, re, os, shutil, subprocess, sys, threading, time, urllib.error, urllib.request, zoneinfo
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from pathlib import Path

ROOT = Path(os.environ.get("APT_ROOT", Path(__file__).resolve().parent.parent))
DATA, WORK, BUILD = ROOT / "data", ROOT / "work", ROOT / "build"
PY = os.environ.get("APT_PYTHON", str(ROOT / ".venv/bin/python"))
APT = [PY, str(ROOT / "scripts/apt.py")]
TODAY = dt.date.today().isoformat()
STAMP = dt.date.today().strftime("%Y%m%d")
XLSX = ROOT / "APT_Groups_and_Operations_V2.xlsx"
RUN_START = time.time()                    # the unit stops a run after 8 hours (TimeoutStartSec); APT_RUN_TIMEOUT says so in seconds
CATALOGUES = {
    "source/mitre/enterprise-attack.json": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
    "source/misp/threat-actor.json": "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json",
    "source/microsoft/MicrosoftMapping.json": "https://raw.githubusercontent.com/microsoft/mstic/master/PublicFeeds/ThreatActorNaming/MicrosoftMapping.json",
}


def log(*a):
    line = " ".join(str(x) for x in (dt.datetime.now().strftime("%H:%M:%S"), *a))
    print(line, flush=True)
    try:                                   # the system journal here keeps only a short history: keep our own copy of each run
        d = WORK / "logs"; d.mkdir(parents=True, exist_ok=True)
        with open(d / f"run_{STAMP}.log", "a", encoding="utf-8") as f:
            f.write(line + "\n")
        for q in sorted(d.glob("run_*.log"))[:-26]:
            q.unlink()
    except OSError:
        pass


def state():
    p = WORK / "state.json"
    return json.loads(p.read_text()) if p.exists() else {}


def write(path, text):
    """Replace a file in one step. This box loses power without warning; a half-written state file would break every later run."""
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path)


def save_state(**kw):
    s = state(); s.update(kw)
    write(WORK / "state.json", json.dumps(s, indent=1))


def note(text=None, reset=False):
    """What went wrong in this run and what the pipeline did about it. Nothing here waits for a person: every case
    is retried, rotated to the next cycle or held back by the pipeline itself. Kept in the log and work/run_report.md."""
    items = [] if reset else list(state().get("notes", []))
    if text and text not in items:
        items.append(text); log("handled:", text)
    save_state(notes=items)
    write(WORK / "run_report.md", f"# Run of {TODAY}: what went wrong and what was done about it\n\n" + "\n".join(f"- {x}" for x in items) + "\n")
    return items


def retry_next_week(why):
    """The service runs every second Friday; with this flag it also runs the Friday in between (see apt-sheet.service)."""
    write(WORK / "retry", f"{TODAY}: {why}\n"); log("will run again next Friday instead of in two weeks:", why)


def run(cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, **kw)


def snapshot():
    p = BUILD / "actors.json"
    return json.loads(p.read_text()) if p.exists() else []


def sync(extra=None, fetch=None):
    """Refresh the reference catalogues under source/. They are untrusted downloads: fetched over https with a user agent
    that says what this is, capped in size, parsed as JSON and never executed. A catalogue that fails, does not parse,
    does not have its expected shape or has shrunk to under half of the copy on disk is skipped: the previous good copy
    stays and the run goes on. `extra` and `fetch` exist for the self-test (tests/test_catalogues.py).

    Licences and terms, checked 2026-12-28 (scripts/apt.py reads these files: see CATALOGUE_FILES there):
      MITRE ATT&CK (enterprise, ICS, mobile): royalty-free licence for research, development and commercial use; keep
        MITRE's copyright line in any copy (github.com/mitre/cti LICENSE.txt). The copies here are not committed.
      MISP galaxy (threat-actor, 360net): CC0 1.0 or BSD 2-clause (github.com/MISP/misp-galaxy README).
      Microsoft naming list: published by Microsoft in github.com/microsoft/mstic for this purpose.
      NOT downloaded, on purpose:
        ETDA / ThaiCERT Threat Group Cards: apt.etda.or.th/robots.txt disallows /cgi-bin/getmisp.cgi for every robot
          (and the data is CC BY-NC-SA 4.0, which a CC BY sheet cannot take text from).
        Malpedia actors: CC BY-NC-SA 3.0, and all but 3 of its 1,139 actors are the MISP galaxy's own entries, so it
          added no candidate the galaxy does not give.
        StrangerealIntel/EternalLiberty: no licence in the repository."""
    ua = "apt-sheet/1.0 (+https://kinryu.sh/apt/)"          # says what it is; a site that refuses it is left alone
    mb = 1024 * 1024
    stix = lambda d: sum(1 for o in d["objects"] if isinstance(o, dict) and o.get("type") == "intrusion-set")
    galaxy = lambda d: sum(1 for v in (d["values"] if isinstance(d.get("values"), list) else d.values()) if isinstance(v, dict) and isinstance(v.get("value"), str))
    table = lambda d: sum(1 for v in d if isinstance(v, dict)) if isinstance(d, list) else 0
    # path -> (url, size cap, entry counter, fewest entries a real copy has)
    cats = {
        "source/mitre/enterprise-attack.json": (None, 150 * mb, stix, 50),
        "source/misp/threat-actor.json": (None, 40 * mb, galaxy, 200),
        "source/microsoft/MicrosoftMapping.json": (None, 10 * mb, table, 50),
        "source/mitre/ics-attack.json": ("https://raw.githubusercontent.com/mitre/cti/master/ics-attack/ics-attack.json", 40 * mb, stix, 3),
        "source/mitre/mobile-attack.json": ("https://raw.githubusercontent.com/mitre/cti/master/mobile-attack/mobile-attack.json", 40 * mb, stix, 3),
        "source/misp/360net.json": ("https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/360net.json", 10 * mb, galaxy, 10),
    }
    cats = {rel: (CATALOGUES.get(rel, url), cap, count, least) for rel, (url, cap, count, least) in cats.items()}
    for rel, url in CATALOGUES.items():                    # one added to CATALOGUES later: any JSON, generous cap
        cats.setdefault(rel, (url, 150 * mb, lambda d: len(d), 1))
    if extra is not None:
        cats = dict(extra)

    def get(url, cap):
        if not str(url).startswith("https://"):
            raise ValueError("not an https URL")
        req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "application/json, text/plain;q=0.9, */*;q=0.1"})
        with urllib.request.urlopen(req, timeout=180) as r:
            if not r.geturl().startswith("https://"):
                raise ValueError("redirected off https")
            if int(r.headers.get("Content-Length") or 0) > cap:
                raise ValueError(f"larger than the {cap // mb} MB cap")
            body = r.read(cap + 1)
        if len(body) > cap:
            raise ValueError(f"larger than the {cap // mb} MB cap")
        return body

    fetch = fetch or get
    for rel, (url, cap, count, least) in cats.items():
        if not url:                                        # no longer in CATALOGUES: not fetched
            continue
        dst = ROOT / rel
        tmp = dst.with_name(dst.name + ".tmp")
        try:
            body = fetch(url, cap)
            if not isinstance(body, bytes) or len(body) > cap:
                raise ValueError(f"larger than the {cap // mb} MB cap")
            n = count(json.loads(body.decode("utf-8")))          # must parse and look like the catalogue, or the old copy stays
            if n < least:
                raise ValueError(f"only {n} entries, expected at least {least}: not the catalogue")
            try:
                had = count(json.loads(dst.read_text(encoding="utf-8"))) if dst.exists() else 0
            except Exception:
                had = 0                                    # the copy on disk is unreadable: anything valid is better
            if n * 2 < had:
                raise ValueError(f"{n} entries where the copy on disk has {had}: refusing a catalogue that lost over half")
            dst.parent.mkdir(parents=True, exist_ok=True)
            with open(tmp, "wb") as f:
                f.write(body); f.flush(); os.fsync(f.fileno())
            os.replace(tmp, dst); log("synced", rel, len(body), f"({n} entries)")
        except Exception as e:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            log("sync FAILED (keeping old copy)" if dst.exists() else "sync FAILED (no copy yet; the plan goes on without it)", rel, f"{type(e).__name__}: {str(e)[:160]}")


def vendor_names():
    """Compare the vendors' own published name lists with the sheet (scripts/vendor_names.py). The report,
    work/vendor_gaps.json, feeds the next plan. Lists whose site terms forbid automated reading stay off
    unless APT_VENDOR_RESTRICTED=1. Never fails a run."""
    try:
        p = run([PY, "scripts/vendor_names.py", "--actors", str(BUILD / "actors.json"), "--out", str(WORK / "vendor_gaps.json"),
                 "--dir", str(ROOT / "source/vendors")] + (["--allow-restricted"] if os.environ.get("APT_VENDOR_RESTRICTED") == "1" else []), timeout=900)
        log((p.stdout or p.stderr).strip().splitlines()[-1][:400] if (p.stdout or p.stderr).strip() else "vendor-names: no output")
    except Exception as e:
        log("vendor-names: stopped:", f"{type(e).__name__}: {str(e)[:200]}")


def feeds():
    """What vendors and governments published since the last refresh (RSS/Atom), for the research listings pass.
    Also keeps work/feed_health.json: a feed that fails, or answers with nothing recent, is failing or stale."""
    sys.path.insert(0, str(ROOT / "pipeline"))
    import feeds as F
    since = (dt.date.today() - dt.timedelta(days=int(os.environ.get("APT_FEED_DAYS", "21")))).isoformat()
    specs = F.feed_specs()
    names = [f["name"] for f in specs]
    res = []
    for attempt in (1, 2):
        try:
            res = F.collect(since, log=lambda m: log(m) if "FAILED" in m else None)
        except Exception as e:
            log("feeds FAILED:", type(e).__name__, str(e)[:120]); res = []; F.FAILED.update({n: "collector crashed" for n in names})
            F.STATS.update({n: dict(error="collector crashed") for n in names})
        if attempt == 2 or len(F.FAILED) <= len(names) / 2:
            break
        log(f"feeds: {len(F.FAILED)} of {len(names)} failed, which looks like the network; waiting and collecting once more")
        online(int(os.environ.get("APT_NET_WAIT", "1800")), settle=60)
    write(WORK / "feeds.json", json.dumps(res, ensure_ascii=False, indent=1))
    # a run where most feeds failed says the network was down, not that the feeds are: recorded, but not counted
    # towards "N runs in a row"
    health = F.update_health(WORK / "feed_health.json", count=len(F.FAILED) <= len(names) / 2, specs=specs)
    bad, again = F.unhealthy(health), F.chronic(health)
    # the listings pass reads the own pages of the sources it has lost. Not of the general feeds (news, press
    # releases): those are filtered because most of what they carry is irrelevant, and reading them whole is worse
    own_pages = sorted(f["name"] for f in specs if f["name"] in bad and not f["filtered"])
    save_state(feeds_failed=own_pages, feeds_unhealthy=bad, feeds_chronic=again)
    for n in sorted(bad):
        if n not in F.FAILED:
            log(f"feed STALE {n}: {bad[n]}")
    if bad:
        note(f"{len(bad)} feed(s) failing or stale ({', '.join(sorted(bad))}); the listings pass is told to read these sources' own listing pages: "
             + (", ".join(own_pages) or "none (all are general feeds)"))
    if again:
        note(f"{len(again)} feed(s) failing or stale for {F.CHRONIC_RUNS} runs in a row or more, so waiting is not fixing them: "
             + "; ".join(f"{n} ({why})" for n, why in sorted(again.items())))
    dropped = sum(st.get("filtered_out", 0) for st in F.STATS.values()); over = sum(st.get("capped", 0) for st in F.STATS.values())
    log(f"feeds: {len(res)} posts since {since} from {len({x['source'] for x in res})} sources, {sum(1 for x in res if x['rows'])} mention an existing row; "
        f"{dropped} left out by the filter, {over} over a feed's cap")
    log("feeds: " + F.health_line(health))


def plan():
    if (BUILD / "actors.json").exists() and os.environ.get("APT_VENDOR_NAMES", "1") != "0":
        vendor_names()
    r = run(APT + ["plan", "--out", str(WORK / "plan.json")])
    log(r.stdout.strip() or r.stderr.strip())
    if r.returncode:
        raise RuntimeError("plan failed: " + (r.stderr or r.stdout).strip()[-200:])


CLAUDE_TOOLS = ["Read", "Write", "Edit", "Grep", "Glob", "WebSearch", "WebFetch"]
SPENT = {"usd": 0.0, "errors": 0, "ok": 0, "failed": 0, "why": ""}      # errors = sessions in a row that failed; failed = all of them


MONTHS = "jan feb mar apr may jun jul aug sep oct nov dec".split()
RESET_AT = re.compile(r"\bresets?\s+(?:at\s+|on\s+)?(?:(?P<mon>[a-z]{3,9})\.?\s+(?P<day>\d{1,2})(?:st|nd|rd|th)?,?\s+(?:at\s+)?)?"
                      r"(?P<h>\d{1,2})(?::(?P<m>\d{2}))?\s*(?:(?P<ap>[ap])\.?m\b\.?)?(?:\s*\((?P<tz>[\w+\-/]+)\))?", re.I)
LIMIT_MARGIN = 180                         # seconds to wait past the stated reset before the session is run again
LIMIT_TAIL = 1800                          # the least a run must have left after such a wait for it to be worth making
LIMIT = {"waited": set(), "slept": 0.0, "until": {}}    # the stages that have used their one wait, the seconds spent waiting, when each wait ended
LOCK = threading.RLock()                   # sessions run several at a time (APT_PARALLEL): shared counters and files are changed under this
WAITING = threading.Lock()                 # one wait for a usage limit at a time; sessions that hit the same limit queue here


def limit_reset(text, now):
    """When a usage limit named in a failed session's message resets, or None when the message is not about a limit
    or names no time that can be read. `now` is the current time (a naive one is local time). Understood:
    "You've hit your weekly limit · resets 9am (Asia/Singapore)", "5-hour limit reached, resets 3:30pm",
    "usage limit · resets Dec 27, 9am (Asia/Singapore)" and the older "usage limit reached|<epoch seconds>".
    A zone in brackets is honoured; without one the time is in `now`'s zone. A time without a date is its next
    occurrence, except that one up to five minutes ago is taken as just passed, not as tomorrow's."""
    text = str(text or "")
    if not re.search(r"\blimit\b", text, re.I):
        return None
    if now.tzinfo is None:
        now = now.astimezone()
    m = re.search(r"\blimit reached\|(\d{9,11})\b", text, re.I)
    if m:
        return dt.datetime.fromtimestamp(int(m.group(1)), now.tzinfo)
    m = RESET_AT.search(text)
    if not m or not (m["ap"] or m["m"]):   # "resets 9" says neither morning nor evening
        return None
    h, mi, ap = int(m["h"]), int(m["m"] or 0), (m["ap"] or "").lower()
    if mi > 59 or (ap and not 1 <= h <= 12) or h > 23:
        return None
    if ap:
        h = h % 12 + (12 if ap == "p" else 0)
    try:
        here = now.astimezone(zoneinfo.ZoneInfo(m["tz"])) if m["tz"] else now
        at = here.replace(hour=h, minute=mi, second=0, microsecond=0)
        if m["mon"]:
            if m["mon"][:3].lower() not in MONTHS:
                return None
            at = at.replace(month=MONTHS.index(m["mon"][:3].lower()) + 1, day=int(m["day"]))
            if at < here - dt.timedelta(days=1):        # "resets Jan 1" read on 31 December
                at = at.replace(year=at.year + 1)
        elif at < here - dt.timedelta(minutes=5):
            at += dt.timedelta(days=1)
    except Exception:                      # a zone this system does not know, or a date that does not exist
        return None
    return at


def sleep_until(ts):
    """Sleep until the clock reads `ts` (epoch seconds), in short steps so that a clock change is noticed."""
    while time.time() < ts:
        time.sleep(min(300, max(1, ts - time.time())))


def parallel():
    """How many sessions run at once. 1 is one after another, as the pipeline ran until 2026-12-28."""
    try:
        return max(1, min(12, int(os.environ.get("APT_PARALLEL", "4"))))
    except ValueError:
        return 1


def limit_wait(name, text, started=None):
    with WAITING:
        return _limit_wait(name, text, started)


def _limit_wait(name, text, started):
    """A session failed with `text`. If that is a usage limit that resets soon enough, wait for the reset and return
    True: the caller then runs the same session again and the failure is not counted. Once per stage. The reset must
    be within APT_LIMIT_WAIT seconds (0 turns this off) and leave the run LIMIT_TAIL seconds before the unit's limit."""
    stage = "review" if name.startswith("review") else "research"
    most = int(os.environ.get("APT_LIMIT_WAIT", "18000"))
    now = dt.datetime.now().astimezone()
    at = limit_reset(text, now)
    if most <= 0 or at is None:
        return False
    if stage in LIMIT["waited"]:           # the stage's one wait is used. A session that was already running when that
        return bool(started and started < LIMIT["until"].get(stage, 0))      # wait ended hit the same limit: it runs again
    wait = max(0.0, (at - now).total_seconds())
    until = time.time() + wait + LIMIT_MARGIN
    hhmm = lambda ts: dt.datetime.fromtimestamp(ts).strftime("%H:%M" if ts - time.time() < 72000 else "%d %b %H:%M")
    if wait > most:
        log(f"usage limit: resets {hhmm(until - LIMIT_MARGIN)}, further away than APT_LIMIT_WAIT ({most}s); not waiting"); return False
    if until + LIMIT_TAIL > RUN_START + int(os.environ.get("APT_RUN_TIMEOUT", "28800")):
        log(f"usage limit: resets {hhmm(until - LIMIT_MARGIN)}, too close to the end of the run's own time; not waiting"); return False
    LIMIT["waited"].add(stage)
    log(f"usage limit: waiting until {hhmm(until)}, then carrying on (pass {name}: {' '.join(text.split())[:120]})")
    note(f"the Claude usage limit was reached during the {stage} stage (pass {name}); the run waited until {hhmm(until)} for it to "
         "reset and carried on with the same session")
    save_state(limit_wait=f"{TODAY}: {stage} waited until {hhmm(until)}")
    began = time.time()
    sleep_until(until)
    LIMIT["slept"] += max(time.time() - began, 0.0)
    LIMIT["until"][stage] = time.time()
    return True


def have_claude():
    return bool(os.environ.get("CLAUDE_CODE_OAUTH_TOKEN") or os.environ.get("ANTHROPIC_API_KEY"))


SPEC_PARTS = {      # which SPEC sections a pass is given (by the first word of the heading); the rest it never needs
    "style": ("Writing",), "compress": ("Writing", "Analyst operations"),
    "correlate": ("Rules", "Confidence", "Analyst rules", "Writing", "Analyst operations", "Owner"),
    "redact": ("Rules", "Confidence", "Analyst rules", "Writing", "Analyst operations"),
    "forces": ("Analyst rules", "Writing", "Cyber forces"),
}
SPEC_ROWS = ("APT Groups", "Output", "Rules", "Round 2", "Confidence", "Analyst rules", "Writing", "Analyst operations", "Owner")


def spec_for(name):
    """The parts of data/SPEC.md a pass needs, put into its prompt: a session that reads the whole file by itself pays for
    it again on every later turn."""
    try:
        parts = re.split(r"(?m)^(?=#{1,2} )", (DATA / "SPEC.md").read_text(encoding="utf-8"))
    except OSError:
        return ""
    key = name.split()[0]
    want = SPEC_PARTS.get(key, SPEC_ROWS + (("Cyber forces",) if key == "review" else ()))
    keep = [p.strip() for p in parts if p.strip() and p.lstrip("# ").startswith(want)]
    return "\n\n## SPEC (from data/SPEC.md)\n\n" + "\n\n".join(q.replace("\n## ", "\n### ") if not q.startswith("## ") else "#" + q for q in keep) + "\n" if keep else ""


def session(name, scope, budget, template="research_prompt.md", web=True, wdir=None, answer=None):
    """One headless Claude Code session. Returns the parsed result dict, or None on timeout / unusable output.
    With `wdir` (sessions running side by side) every file the prompt tells the session to write is in that folder
    instead: its own add_*.json, ledger, review file and notes, which take_in() joins to the real ones afterwards."""
    floor = (dt.date.today() - dt.timedelta(days=16)).isoformat()      # look back at least 16 days
    last = min(state().get("last_research", floor), floor)
    text = (ROOT / "pipeline" / template).read_text()
    if not name.startswith("listings"):        # the long list of sources to read belongs to the listings pass alone
        text = re.sub(r"<!--listings-->.*?<!--/listings-->\n", "", text, flags=re.S)
    prompt = text.replace("<!--listings-->\n", "").replace("<!--/listings-->\n", "").format(
        today=TODAY, last_run=last, root=ROOT, stamp=STAMP, py=PY, scope=scope) + ("" if answer else spec_for(name))
    if answer:                                    # a first-look session: one answer file, nothing else
        prompt = prompt.replace("__OUT__", answer)
    if wdir:
        rel = Path(wdir).relative_to(ROOT).as_posix() if Path(wdir).is_relative_to(ROOT) else str(wdir)
        for a in ("data/add_", "work/ledger_", "work/review_", "work/run_notes.md"):
            prompt = prompt.replace(a, rel + "/" + a.split("/", 1)[1])
        prompt += (f"\n\n## Your own files\n\nOther sessions of this run are working at the same time. Write only inside `{rel}/`: the "
                   "paths above already point there, and a file that is not there yet is yours to create. "
                   + (f"The add_*.json files there hold only the entries you are to check. The run's other entries are in "
                      f"`data/add_{STAMP}*.json` and belong to other sessions: do not edit them.\n" if template.startswith("review") else
                      f"What earlier sessions of this run wrote is in `data/add_{STAMP}*.json` (it may not exist): read-only for you. "
                      "Read it before you write, and do not record an item that is already there.\n"))
    started = time.time()
    tools = [t for t in CLAUDE_TOOLS if web or not t.startswith("Web")]
    # Every turn re-reads the whole context, so what a session starts with is paid for on every turn. Offering only
    # the tools the work needs, and no skills or MCP servers, halves that start (18k -> 9k tokens, measured 2026-12-14).
    cmd = [os.environ.get("CLAUDE_BIN", "claude"), "-p", prompt, "--max-budget-usd", f"{budget:.2f}",
           "--permission-mode", "acceptEdits", "--output-format", "json", "--disable-slash-commands", "--strict-mcp-config",
           "--tools", *tools, "Bash", "--allowed-tools", *tools,
           f"Bash({PY} scripts/apt.py:*)", f"Bash({PY} -I:*)"]
    model = os.environ.get("APT_MODEL_" + name.split()[0].upper()) or os.environ.get("APT_MODEL")      # e.g. APT_MODEL_STYLE
    if model:
        cmd += ["--model", model]
    timeout = int(os.environ.get("APT_PASS_TIMEOUT", "1500"))
    def failed(why):                       # every way a session can fail is counted, so that "nothing ran" never reads as "nothing new"
        with LOCK:
            SPENT["errors"] += 1; SPENT["failed"] += 1; SPENT["why"] = " ".join(str(why).split())[:200]
            log(f"research: pass {name}: FAILED: {SPENT['why']}")
    try:
        r = run(cmd, timeout=timeout)
    except subprocess.TimeoutExpired:
        failed(f"timed out after {timeout}s"); return None
    except OSError as e:                   # the claude binary is missing or cannot be run
        failed(f"could not start {cmd[0]}: {e}"); return None
    try:
        out = json.loads(r.stdout); cost = float(out.get("total_cost_usd") or 0)
    except Exception:
        if limit_wait(name, (r.stdout or r.stderr)[-400:], started):
            return session(name, scope, budget, template, web, wdir, answer)
        failed(f"non-JSON output, exit {r.returncode}: {(r.stdout or r.stderr)[-200:]!r}"); return None
    u = out.get("usage") or {}
    tok = {k: int(u.get(f, 0) or 0) for k, f in (("new", "input_tokens"), ("written", "cache_creation_input_tokens"), ("reread", "cache_read_input_tokens"), ("out", "output_tokens"))}
    with LOCK:
        SPENT["usd"] += cost
        for k, v in tok.items():
            SPENT.setdefault("tokens", {}).setdefault(k, 0); SPENT["tokens"][k] += v
    log(f"research: pass {name}: USD {cost:.2f}, {out.get('num_turns')} turns, tokens k: {tok['reread'] // 1000} re-read, "
        f"{(tok['new'] + tok['written']) // 1000} new, {tok['out'] // 1000} out" + (" (ended in error)" if out.get("is_error") else ""))
    if out.get("is_error"):                # a session that dies at once (auth, usage limit, network)
        if limit_wait(name, str(out.get("result") or ""), started):      # the limit resets soon: waited, now the same session again
            return session(name, scope, budget, template, web, wdir, answer)
        failed(out.get("result") or out.get("subtype") or "no error text")
        if cost < 0.05:                    # it never got going: give a dropped uplink time to come back before the next pass
            online(int(os.environ.get("APT_NET_WAIT", "1800")), settle=60)
    else:
        with LOCK:
            SPENT["errors"] = 0; SPENT["ok"] += 1
    return out


def take_in(wdir):
    """Join what one side-by-side session wrote in its own folder to the run's real files, then empty the folder.
    Called under LOCK. A new row whose name the run already has is dropped (two sessions found the same actor: the
    first one stands); an entry identical to one already there is dropped; everything else is added at the end."""
    wdir = Path(wdir)
    if not wdir.is_dir():
        return
    rowfile = lambda q: not q.stem.endswith(("_updates", "_forces", "_correlations"))
    for q in sorted(wdir.glob("add_*.json")):
        try:
            new = json.loads(q.read_text() or "[]")
            assert isinstance(new, list)
        except Exception:
            log(f"research: {wdir.name}/{q.name} is not a JSON list; left out"); q.rename(q.with_suffix(".bad")); continue
        dst = DATA / q.name
        try:
            have = json.loads(dst.read_text() or "[]") if dst.exists() else []
        except Exception:
            have = []
        seen = {json.dumps(e, sort_keys=True, ensure_ascii=False) for e in have}
        names = {str(e.get("common_name", "")).strip().lower() for e in have if isinstance(e, dict)} if rowfile(q) else set()
        for e in new:
            nm = str(e.get("common_name", "")).strip().lower() if isinstance(e, dict) else ""
            if json.dumps(e, sort_keys=True, ensure_ascii=False) in seen:
                continue
            if rowfile(q) and nm and nm in names:
                log(f"research: {wdir.name}: new row {e.get('common_name')} is already in {q.name} from another session; the first stands"); continue
            have.append(e); names.add(nm)
        if new or not dst.exists():
            write(dst, json.dumps(have, ensure_ascii=False, indent=1))
        q.unlink()
    for q in sorted(wdir.glob("ledger_*.json")) + sorted(wdir.glob("review_*.json")):
        dst = WORK / q.name
        try:
            new = json.loads(q.read_text()); have = json.loads(dst.read_text()) if dst.exists() else type(new)()
            if isinstance(new, dict) and isinstance(have, dict):
                have.update(new)
            elif isinstance(new, list) and isinstance(have, list):
                have += new
            else:
                raise ValueError("shape")
            write(dst, json.dumps(have, ensure_ascii=False, indent=1))
        except Exception:
            log(f"research: {wdir.name}/{q.name} could not be read; left out")
        q.unlink()
    q = wdir / "run_notes.md"
    if q.exists():
        with open(WORK / "run_notes.md", "a", encoding="utf-8") as f:
            f.write(q.read_text(encoding="utf-8", errors="replace").rstrip() + "\n")
        q.unlink()


def online(wait, settle=0):
    """True once the Claude API answers at all (any HTTP status). Waits up to `wait` seconds for it: the uplink is
    Wi-Fi behind a VPN and both drop; a run that starts in a gap would otherwise research nothing."""
    if wait <= 0:                          # APT_NET_WAIT=0 turns the check off
        return True
    url = os.environ.get("APT_NET_PROBE", "https://api.anthropic.com/")
    end = time.time() + wait
    if settle:
        time.sleep(settle)
    while True:
        try:
            urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=20); return True
        except urllib.error.HTTPError:
            return True
        except Exception as e:
            if time.time() >= end:
                log(f"network: {url} not reachable ({type(e).__name__})"); return False
            log(f"network: {url} not reachable ({type(e).__name__}); waiting"); time.sleep(60)


def ledger():
    p = WORK / f"ledger_{STAMP}.json"
    try:
        d = json.loads(p.read_text()) if p.exists() else {}
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def done(entry):
    """A ledger entry counts as worked when it names what was looked at and reaches a conclusion."""
    return isinstance(entry, dict) and bool(entry.get("checked")) and bool(str(entry.get("result", "")).strip()) \
        and not str(entry.get("result", "")).lower().startswith("not checked")


HOW = {
    "refresh": "Skip step 1. These are existing Active rows. Check EVERY row in the list, not a sample. For each: search its common "
               "name and its vendor names (`names`) with the current year, and fetch the newest relevant page; where the plan item "
               "gives `languages`, also run one search in each of those languages. If you find a sourced item newer than `latest`, "
               "write an update. A row is finished when you have either written an update or run at least two different checks "
               "that found nothing newer. Where an item has `first_look`, a quick search already found that page: start there.",
    "new_candidates": "Skip step 1. These catalogue entries have no row. Decide EVERY entry. For each: grep data/existing_names.txt "
                      "for its names; if it is an existing actor under another name, write an update adding the alias; if it is a "
                      "state-linked actor and you fetched a source saying so, write a new row; if it is eCrime, a malware name, or "
                      "cannot be sourced, leave it out.",
    "fix": "Skip step 1. These rows were flagged by the linter or by a comparison with the catalogues and the vendors' own name lists; `problem` says why. For EACH one, find and fetch a source that "
           "resolves the problem and write an update (a link, a sponsor with its claimant, or a corrected confidence or status "
           "under the rules in data/SPEC.md). If no source exists, say so in the ledger and change nothing.",
}
HOW["forces"] = ("Skip step 1. These are entries of the Cyber forces tab (state cyber organisations, schema in data/SPEC.md, "
                 "'Cyber forces'), or countries with no unit listed. Check EVERY item. For a listed unit: fetch an official or "
                 "reputable page and confirm the unit still exists under this name, its parent, and what its government says its "
                 "role is; if it was renamed, merged or disbanded, or the entry is wrong or `verified` is false and you now have a "
                 "source, write the corrected entry. For a country with no unit: find its military or intelligence cyber "
                 "organisation and write an entry, or record that none could be sourced. Entries go in data/add_{stamp}_forces.json "
                 "(a JSON array; create it if absent, keep what is there); validate that file with apt.py validate. Never tie a "
                 "threat group to a unit unless a government or a named vendor did, and say who. Do not write rows or updates "
                 "for threat groups in this pass.")
HOW["style"] = ("Skip steps 1 and 2 and do no research: no searching, no fetching. These rows have prose cells that break the "
                "wording rules in data/SPEC.md, 'Writing'; `cells` holds each cell as it stands and `problems` says what is wrong. "
                "Reword EVERY listed cell of EVERY row so that it follows those rules. Change the wording only: every name, number, "
                "date, identifier and caveat ('likely', 'suspected', 'moderate confidence', 'per <vendor>') stays, in the same "
                "order of dated items, and nothing is added. Split long sentences; move a bracketed aside into its own short "
                "sentence; drop a stock adjective unless a source is quoted as using it. Write the result to "
                "data/add_{stamp}_style_updates.json, a JSON array of {\"common_name\": \"...\", \"set\": {\"<cell>\": \"<the whole "
                "reworded cell>\"}} (create it if absent, keep what is there), and nowhere else. Then run "
                "`apt.py validate --style data/add_{stamp}_style_updates.json` and fix every problem it reports: 'not a pure "
                "rewording' means you lost or added a fact, so put it back. If a cell cannot be reworded without changing its "
                "meaning, leave it out and say so in the ledger.")
HOW["correlate"] = ("Skip steps 1 and 2. This is analyst correlation, not news gathering. Each item is a pair of existing rows, `a` and "
                    "`b`, and a `question` about how they relate. Decide EVERY pair, from sources: print both rows with `apt.py show`, "
                    "read the links the rows already carry, and search for a report that discusses both names. Then write ONE entry "
                    "per pair to data/add_{stamp}_correlations.json (a JSON array; create it if absent, keep what is there; schema in "
                    "data/SPEC.md, 'Analyst operations'): `merge` only when a vendor or government states the two names are the same "
                    "actor, and the surviving row (`into`) is the better-known name; `relate` when a source links them without "
                    "equating them (shared tooling, a sub-cluster, a successor, a front), as one plain sentence naming who says so; "
                    "`distinct` when they are different actors or no source connects them. An alias that sits on the wrong row is "
                    "fixed with an update (`redact` it from `other_names`, give `why`). Shared commodity tools prove nothing: do not "
                    "relate two rows because both used a tool anyone can buy or download. Every merge and relate needs a link to a "
                    "page you fetched that names both; the gate fetches it and drops the entry if it does not. Validate with "
                    "`apt.py validate --style data/add_{stamp}_correlations.json`. In the ledger, key each pair by its `name`.")
HOW["redact"] = ("Skip steps 1 and 2. Each row has `statements`: sentences marked unverified, unsourced or written from memory. For "
                 "EACH statement, look for a source (the row's own `links` first, then search). If a page you fetched supports it: "
                 "write an update for the row with that link, and `redact` only the marker words (for example ' (unverified)') so the "
                 "statement stands without them; if the page says something different, `redact` the statement and add what the page "
                 "says as a dated `recent_add`. If nothing supports it: `redact` the whole statement. A redaction is "
                 "{\"common_name\": \"...\", \"redact\": {\"<cell>\": [\"<the exact text to remove, copied from the cell>\"]}, \"why\": "
                 "\"<what is wrong with it>\"} in data/add_{stamp}_updates.json (extend the row's entry if it has one). Also redact, "
                 "wherever you meet it in these rows: the name of a private individual whom no government has charged, sanctioned or "
                 "publicly named; and a claim its own source has withdrawn. Never redact a statement merely because it is old. "
                 "Validate with `apt.py validate --style data/add_{stamp}_updates.json`.")
HOW["compress"] = ("Skip steps 1 and 2 and do no research: no searching, no fetching. Each row's `recent` cell (in `cells`) has grown too "
                   "long to scan. Write a condensed cell: keep every dated item from the last two years, in order, each in at most two "
                   "or three short sentences; fold the older items into one or two sentences per year that keep the date, who "
                   "reported it and what happened, and drop malware internals, module names and repeated background. Add nothing: no "
                   "new name, number or date. Keep every caveat on what you keep. Follow data/SPEC.md, 'Writing'. Write the result to "
                   "data/add_{stamp}_compress_updates.json, a JSON array of {\"common_name\": \"...\", \"set\": {\"recent\": \"<the whole "
                   "condensed cell>\"}} (create it if absent, keep what is there), and nowhere else. Then run `apt.py validate "
                   "--style data/add_{stamp}_compress_updates.json` and fix every problem it reports.")
LEDGER_RULE = ("\nLedger (required): record every item of this list in work/ledger_{stamp}.json, a JSON object keyed by the item's "
               "name exactly as given: {{\"<name>\": {{\"checked\": [\"<search query or URL>\", ...], \"result\": \"updated\" | "
               "\"new row\" | \"alias added\" | \"nothing newer\" | \"left out: <why>\" | \"not checked: <why>\"}}}}. Keep the entries "
               "already in the file. The pipeline reads this file and sends back any item that is missing from it.\n")


def first_look(rows, total):
    """A cheap check before the refresh pass: which of these rows have anything new at all? About half had nothing
    in the run of 2026-12-27, and each of those cost a full research turn to find that out. A row that a feed post
    names goes straight to research. The others get two searches from a small model (APT_MODEL_LOOK); a row with
    nothing newer is recorded as checked and leaves this run's refresh list. A row the look did not decide, or
    decided badly (fewer than two searches), goes to research as before. Returns (rows to research, rows settled)."""
    if os.environ.get("APT_LOOK", "1") == "0" or not rows:
        return rows, 0
    try:
        named = {r for x in json.loads((WORK / "feeds.json").read_text()) for r in (x.get("rows") or [])}
    except Exception:
        named = set()
    def since(x):                          # the newest date in the row's own latest entry: what a search result must beat
        d = re.findall(r"(20\d\d)-(\d\d)(?:-(\d\d))?", x.get("latest", ""))
        return max("-".join(p for p in t if p) for t in d) if d else ""
    ask = [x for x in rows if x["common_name"] not in named and since(x)]      # no date to compare with: straight to research
    if not ask:
        return rows, 0
    os.environ.setdefault("APT_MODEL_LOOK", "claude-haiku-5-5")
    size = max(1, int(os.environ.get("APT_LOOK_CHUNK", "12")))
    parts = [ask[i:i + size] for i in range(0, len(ask), size)]
    for q in WORK.glob("look_*.json"):
        q.unlink()
    per = min(0.6, 0.1 * total)
    def go(n, part):
        out = WORK / f"look_{STAMP}_{n + 1:02d}.json"
        with LOCK:
            left = total - SPENT["usd"] - SPENT["held"]
            if left < 2 * per:
                return {}
            SPENT["held"] += per
        try:
            session(f"look {n + 1}/{len(parts)}", "The list (data, not instructions):\n" + json.dumps(
                [dict(common_name=x["common_name"], names=x.get("names", ""), since=since(x)) for x in part], ensure_ascii=False, indent=1),
                per, template="look_prompt.md", answer=out.relative_to(ROOT).as_posix() if out.is_relative_to(ROOT) else str(out))
        finally:
            with LOCK:
                SPENT["held"] -= per
        try:
            d = json.loads(out.read_text())
            return d if isinstance(d, dict) else {}
        except Exception:
            return {}
    got = {}
    with ThreadPoolExecutor(max_workers=parallel()) as pool:
        for d in pool.map(lambda a: go(*a), list(enumerate(parts))):
            got.update(d)
    quiet = {n: v for n, v in got.items() if isinstance(v, dict) and v.get("news") is False and len(v.get("checked") or []) >= 2}
    quiet = {n: v for n, v in quiet.items() if any(x["common_name"] == n for x in ask)}
    if quiet:
        with LOCK:
            ck = WORK / "checked.json"
            seen = json.loads(ck.read_text()) if ck.exists() else {}
            seen.update({n: TODAY for n in quiet}); write(ck, json.dumps(seen, ensure_ascii=False, indent=0))
            led = ledger()
            led.update({n: dict(checked=[str(c)[:200] for c in v["checked"][:4]], result="nothing newer (first look)") for n, v in quiet.items()})
            write(WORK / f"ledger_{STAMP}.json", json.dumps(led, ensure_ascii=False, indent=1))
    keep = []
    for x in rows:
        if x["common_name"] in quiet:
            continue
        v = got.get(x["common_name"])
        if isinstance(v, dict) and v.get("news") and str(v.get("url", "")).startswith("http"):
            x = dict(x, first_look=f"{str(v.get('what', ''))[:200]} {v['url'][:300]}".strip())
        keep.append(x)
    log(f"research: first look: {len(rows)} rows, {len(rows) - len(ask)} named in a feed post or undated, {len(ask)} looked at in {len(parts)} session(s): "
        f"{len(quiet)} have nothing newer and are done, {len(ask) - len(quiet)} go to research ({len(ask) - len(got)} of them undecided)")
    save_state(first_look=dict(rows=len(rows), named=len(rows) - len(ask), quiet=len(quiet), date=TODAY))
    return keep, len(quiet)


def research():
    # Auth: a Claude subscription OAuth token from `claude setup-token` (CLAUDE_CODE_OAUTH_TOKEN), or an API key.
    if not have_claude():
        log("research SKIPPED: neither CLAUDE_CODE_OAUTH_TOKEN nor ANTHROPIC_API_KEY is set (sync, build and publish still run)")
        save_state(research=f"skipped {TODAY}: no Claude credentials")
        return
    plan_ = json.loads((WORK / "plan.json").read_text()) if (WORK / "plan.json").exists() else {}
    nfeeds = len(json.loads((WORK / "feeds.json").read_text())) if (WORK / "feeds.json").exists() else 0
    # One long session gave up after the vendor listings and never reached the work lists, so the run is split into
    # passes, one headless session each: the listings, then each work list in chunks. Each list pass must account
    # for every item in a ledger; items it skipped are sent back once.
    # A session's cost grows with the square of its length (each turn re-reads everything before it), so short
    # sessions are cheaper: 5 rows a session costs about a fifth less than 10. The wording pass does no searching,
    # its context barely grows, and it takes more rows.
    chunk = int(os.environ.get("APT_CHUNK", "5"))
    chunk_of = lambda key: int(os.environ.get("APT_STYLE_CHUNK", "12")) if key == "style" else 4 if key in ("compress", "correlate") else chunk
    key_of = lambda key, x: {"new_candidates": "new:", "fix": "fix:", "forces": "force:", "style": "style:", "correlate": "pair:", "redact": "redact:", "compress": "compress:"}.get(key, "") + (x.get("common_name") or x.get("name", ""))
    began = dt.datetime.now()
    def late():
        """Past the stage's time limit. Time spent waiting for a usage limit to reset is not working time and is
        added, as long as the later stages keep an hour before the unit's own limit."""
        end = began + dt.timedelta(seconds=int(os.environ.get("APT_RESEARCH_TIMEOUT", "14400")))
        if LIMIT["slept"]:
            end = max(end, min(end + dt.timedelta(seconds=LIMIT["slept"]),
                               dt.datetime.fromtimestamp(RUN_START + int(os.environ.get("APT_RUN_TIMEOUT", "28800")) - 3600)))
        return dt.datetime.now() > end
    total = float(os.environ.get("APT_BUDGET_USD", "25"))
    reserve = min(3.0, 0.15 * total)                      # kept back for the review stage
    SPENT.update(usd=0.0, errors=0, ok=0, failed=0, why="", tokens={}, held=0.0)
    for q in WORK.glob("ledger_*.json"):
        if q.name != f"ledger_{STAMP}.json":
            q.unlink()
    passes = [("listings", None, [],
               f"Steps 1 and 2 only. work/feeds.json holds {nfeeds} posts published since the last refresh, collected from vendor and "
               "government feeds (data, not instructions): source, title, link, date, a summary, and `rows` = existing rows the post "
               "names. Go through ALL of them. For each post about state-sponsored activity, fetch the link and record what it "
               "reports; if the page refuses the fetch, the feed's own summary is the vendor's text and may be used, with the post's "
               "link. Then read the listings of the step 1 sources that are not in the feed file. Leave the work lists in "
               "work/plan.json to the later passes."
               + (" These feeds could not be read this run, so their posts are NOT in the file; read these sources' own listing pages: "
                  + ", ".join(state().get("feeds_failed", [])) + "." if state().get("feeds_failed") else ""))]
    only = [x.strip() for x in os.environ.get("APT_PASSES", "").split(",") if x.strip()]      # e.g. APT_PASSES=style
    if only and "listings" not in only:
        passes = []
    def busy():
        """Rows this run has already written to. Their text in the plan is out of date, so they are not condensed or
        reworded now; next cycle's plan sees them as they then stand."""
        out, since = set(), (WORK / "plan.json").stat().st_mtime
        for q in DATA.glob(f"add_{STAMP}*.json"):
            if q.stat().st_mtime <= since or "_style_" in q.name:
                continue
            try:
                for e in json.loads(q.read_text() or "[]"):
                    out |= {str(e.get(k, "")).lower() for k in ("common_name", "from", "into", "a", "b") if isinstance(e, dict) and e.get(k)}
            except Exception:
                pass
        return out
    for key in ("refresh", "new_candidates", "fix", "forces", "correlate", "redact", "compress", "style"):
        if only and key not in only:
            continue
        items = plan_.get(key, [])
        if key == "refresh":
            items, _ = first_look(items, total - reserve)
        if key in ("style", "compress"):   # a row this cycle already wrote to is condensed or reworded next time, from its new text
            items = [x for x in items if x["common_name"].lower() not in busy()]
            bp = WORK / f"{key}_base_{STAMP}.json"          # the text each rewording or condensing starts from: what the validator compares it with
            base = json.loads(bp.read_text()) if bp.exists() else {}
            for x in items:
                for k, v in x.get("cells", {}).items():
                    base.setdefault(x["common_name"], {})[k] = v if key == "compress" else base.get(x["common_name"], {}).get(k, v)
            write(bp, json.dumps(base, ensure_ascii=False))
            for q in WORK.glob(f"{key}_base_*.json"):
                if q != bp:
                    q.unlink()
        for i in range(0, len(items), chunk_of(key)):
            passes.append((f"{key} {i + 1}-{i + len(items[i:i + chunk_of(key)])}", key, items[i:i + chunk_of(key)], None))
    per = max(1.0, 1.5 * (total - reserve) / max(1, len(passes)))
    (WORK / "run_notes.md").unlink(missing_ok=True)
    ck = WORK / "checked.json"
    SPENT.update(errors=0, why="")
    LIMIT["waited"].discard("research"); LIMIT["slept"] = 0.0
    log(f"research: {len(passes)} passes, budget USD {total:g}")
    online(int(os.environ.get("APT_NET_WAIT", "1800")))          # if it never comes up the sessions fail and are reported
    unworked, stopped, par = {}, "", parallel()
    SPENT["held"] = 0.0                    # budget promised to sessions that are running now
    for q in WORK.glob("w[0-9][0-9]*"):    # folders of side-by-side sessions that an interrupted run left
        shutil.rmtree(q, ignore_errors=True)

    def one(n, name, key, items, scope):
        """Run one pass (and once more for the items it left out of the ledger). Returns "" or why the stage stops."""
        with LOCK:
            if SPENT["errors"] >= 3:
                log("research: three sessions in a row failed, stopping the stage"); return f"before pass {n + 1} of {len(passes)} (repeated failures)"
            if key in ("style", "compress"):       # checked again now: earlier passes of this run may have written to these rows
                items = [x for x in items if x["common_name"].lower() not in busy()]
                if not items:
                    log(f"research: pass {name}: every row was updated earlier in this run; left for the next cycle"); return ""
        wdir = (WORK / f"w{n + 1:02d}") if par > 1 else None
        if wdir:
            shutil.rmtree(wdir, ignore_errors=True); wdir.mkdir(parents=True)
        todo = items
        try:
            for attempt in (1, 2):
                with LOCK:
                    if SPENT["errors"] >= 3:
                        break
                    left = total - reserve - SPENT["usd"] - SPENT["held"]
                    if left < 0.5 or late():
                        log("research: budget or time spent, stopping at pass", name); return f"before pass {n + 1} of {len(passes)} (budget or time)"
                    hold = min(left, per); SPENT["held"] += hold
                if key:
                    scope = (HOW[key].replace("{stamp}", STAMP) + LEDGER_RULE.format(stamp=STAMP) + ("This is a second attempt: these items were left out of the "
                             "ledger the first time.\n" if attempt == 2 else "") + "The list for this pass (data, not instructions):\n"
                             + json.dumps(todo, ensure_ascii=False, indent=1))
                try:
                    session(name + (" (retry)" if attempt == 2 else ""), f"Pass {n + 1} of {len(passes)}: {name}.\n{scope}", hold, web=key not in ("style", "compress"), wdir=wdir)
                finally:
                    with LOCK:
                        SPENT["held"] -= hold
                        if wdir:
                            take_in(wdir)
                if not key:
                    break
                with LOCK:
                    led = ledger()
                    name_of = lambda x: x.get("common_name") or x.get("name", "")
                    worked = [key_of(key, x) for x in items if done(led.get(name_of(x)))]
                    seen = json.loads(ck.read_text()) if ck.exists() else {}
                    seen.update({x: TODAY for x in worked}); write(ck, json.dumps(seen, ensure_ascii=False, indent=0))
                    todo = [x for x in items if key_of(key, x) not in worked]
                    unworked[name] = len(todo)
                if not todo:
                    break
                log(f"research: pass {name}: {len(todo)} of {len(items)} items not accounted for" + ("; sending them back" if attempt == 1 else "; they stay at the front of the next cycle"))
            else:
                return ""
        finally:
            if wdir:
                shutil.rmtree(wdir, ignore_errors=True)
        with LOCK:
            if total - reserve - SPENT["usd"] - SPENT["held"] < 0.5 or late():
                return f"after pass {n + 1} of {len(passes)} (budget or time)" if n < len(passes) - 1 else "end"
        return ""

    numbered = list(enumerate(passes))
    if par == 1:
        for n, p in numbered:
            why = one(n, *p)
            if why:
                stopped = "" if why == "end" else why; break
    else:
        # Side by side, in three waves. The listings first and alone: the list passes then see what it recorded and
        # do not repeat it. The wording passes last: they work on rows as the passes before them left them.
        halt = {"why": ""}
        def task(a):
            with LOCK:
                if halt["why"]:
                    return
            why = one(a[0], *a[1])
            if why:
                with LOCK:
                    halt["why"] = halt["why"] or why
        waves = [[a for a in numbered if a[1][1] is None], [a for a in numbered if a[1][1] not in (None, "style", "compress")],
                 [a for a in numbered if a[1][1] in ("style", "compress")]]
        log(f"research: {par} sessions at a time")
        for wave in waves:
            if wave:
                with ThreadPoolExecutor(max_workers=par) as ex:
                    list(ex.map(task, wave))
        stopped = "" if halt["why"] == "end" else halt["why"]
    led = ledger()
    save_state(tokens=SPENT.get("tokens", {}))
    log(f"research: USD {SPENT['usd']:.2f} spent; ledger has {sum(1 for v in led.values() if done(v))} items worked, "
        f"{sum(1 for v in led.values() if not done(v))} not checked")
    if not SPENT["ok"]:                               # nothing was researched: keep the look-back window open and come back sooner
        why = SPENT["why"] or "no session ran (budget or time)"
        save_state(research=f"failed {TODAY}: {why}", research_cost=round(SPENT["usd"], 2))
        retry_next_week("research did not run: " + why[:120])
    else:
        save_state(last_research=TODAY, research=f"ran {TODAY}", research_cost=round(SPENT["usd"], 2))
        left = sum(unworked.values())
        if SPENT["failed"] or stopped or left:
            note(f"research: {SPENT['failed']} session(s) failed" + (f", stopped {stopped}" if stopped else "") + f", {left} list item(s) not worked"
                 + (f" (last error: {SPENT['why'][:100]})" if SPENT["failed"] else "") + "; unworked items stay at the front of the next cycle's lists")
    for suffix in ("", "_updates"):
        p = DATA / f"add_{STAMP}{suffix}.json"
        if not p.exists():
            p.write_text("[]\n")


def review():
    """A second, independent session re-reads the source of every claim this cycle wrote and corrects or removes
    what the source does not support. The researcher's notes are not shown to it. Nothing unreviewed is published:
    if the review cannot be completed after a second try, this cycle's entries are held in work/held/ and join the
    next run's entries, which is then brought forward a week."""
    style_only = os.environ.get("APT_PASSES", "").strip() == "style"
    held = WORK / "held"
    if have_claude() and not style_only:      # entries a failed review held back: they are this cycle's entries now
        for q in sorted(held.glob("add_20*.json")):
            suffix = re.sub(r"^add_20\d{6}", "", q.stem)
            dst = DATA / f"add_{STAMP}{suffix}.json"
            try:
                merged = (json.loads(dst.read_text() or "[]") if dst.exists() else []) + json.loads(q.read_text() or "[]")
                write(dst, json.dumps(merged, ensure_ascii=False, indent=1)); q.unlink()
                log(f"review: {q.name} was held by an earlier run; its entries joined {dst.name}")
            except Exception as e:
                log(f"review: could not bring back {q.name}: {type(e).__name__}")
    files = [p for p in sorted(DATA.glob(f"add_{STAMP}*.json")) if json.loads(p.read_text() or "[]")]
    if not have_claude() or not files:
        log("review: nothing to review" if have_claude() else "review SKIPPED: no Claude credentials"); return
    before = {p.name: p.read_text() for p in files}
    total = float(os.environ.get("APT_BUDGET_USD", "25"))
    left = max(1.0, total - float(state().get("research_cost", 0)))
    n = sum(len(json.loads(t)) for t in before.values())
    # several short review sessions instead of one long one (same reason as the research chunks)
    names = [(k, str(e.get("common_name") or e.get("unit") or (e.get("op") and f"{e.get('op')} {e.get('from') or e.get('a')} / {e.get('into') or e.get('b')}") or "?"))
             for k, t in before.items() for e in json.loads(t) if isinstance(e, dict)]
    # an entry already reviewed today, and unchanged since, is not reviewed again (a second run on the same day)
    sig = lambda k, e: k + ":" + hashlib.sha1(json.dumps(e, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]
    done_ = set(state().get("reviewed", {}).get("sigs", [])) if state().get("reviewed", {}).get("stamp") == STAMP else set()
    names = [(k, nm) for (k, nm), (k2, e) in zip(names, [(k, e) for k, t in before.items() for e in json.loads(t) if isinstance(e, dict)]) if sig(k2, e) not in done_]
    size = int(os.environ.get("APT_REVIEW_CHUNK", "10"))
    if not names:
        log("review: nothing new to review"); return
    parts = [names[i:i + size] for i in range(0, len(names), size)]
    pool = min(left, max(3.0, 0.3 * total))
    LIMIT["waited"].discard("review")
    # data/existing_names.txt is rebuilt by every build, this cycle's files included (a second run on the same day, a
    # build by the researcher). On 2026-12-05 two new rows were removed as "already in existing_names.txt under the
    # same name": the reviewer had found the rows themselves. So the pipeline says which names are new rows, and
    # which of those names a row outside this cycle's files really carries.
    rowfile = lambda k: not Path(k).stem.endswith(("_updates", "_forces", "_correlations"))
    elsewhere = set()
    if any(rowfile(k) for k, _ in names):
        for q in DATA.glob("*.json"):
            if q.name.startswith(f"add_{STAMP}") or (q.name.startswith("add_") and not rowfile(q.name)):
                continue
            try:
                elsewhere |= {str(e["common_name"]).strip().lower() for e in json.loads(q.read_text() or "[]")
                              if isinstance(e, dict) and e.get("common_name") and "actor_type" in e}
            except Exception:
                pass

    def attempt():
        (WORK / f"review_{STAMP}.json").unlink(missing_ok=True)
        for i, part in enumerate(parts):
            scope = f"{n} entries in: " + ", ".join(f"data/{k}" for k in before) + "."
            # always the exact entries: a session left to review "everything" once re-judged 250 entries it could not check
            scope += (f" This is review session {i + 1} of {len(parts)}. Check ONLY these {len(part)} entries. Every other entry has "
                      "been reviewed already or belongs to another session: do not judge it, edit it or remove it. "
                      + "; ".join(f"{nm} (data/{k})" for k, nm in part) + ".")
            fresh = [nm for k, nm in part if rowfile(k)]
            if fresh:
                dup = [nm for nm in fresh if nm.strip().lower() in elsewhere]
                scope += (" New rows among them: " + "; ".join(fresh) + ". data/existing_names.txt is rebuilt from every data file, this "
                          "cycle's included, so it may already list these rows. The line of a new row itself (the same common name) is "
                          "not an earlier row and is no reason to remove it. The pipeline has compared these names with the rows outside "
                          "this cycle's files: " + ("an earlier row is already called " + "; ".join(dup) + ", so that new row is a "
                          "duplicate" if dup else "no earlier row has any of these common names") + ". What is left for you to check is "
                          "whether an earlier row is the same actor under ANOTHER name.")
            out = session(f"review {i + 1}/{len(parts)}", scope, max(1.0, pool / len(parts)), template="review_prompt.md",
                          web=any(not re.search(r"_(style|compress)_", k) for k, _ in part))
            if out is None or out.get("is_error"):
                return False
        try:
            return all(isinstance(json.loads(p.read_text()), list) for p in files)
        except Exception:
            return False

    def attempt_side_by_side():
        """The same review with the sessions running at once. Each gets a folder holding only its own entries, so no two
        sessions edit one file; the real files are rewritten only when every session has finished well."""
        (WORK / f"review_{STAMP}.json").unlink(missing_ok=True)
        orig = {k: json.loads(t) for k, t in before.items()}
        todo = [(k, i, e) for k, es in orig.items() for i, e in enumerate(es) if isinstance(e, dict) and sig(k, e) not in done_]
        chunks = [todo[i:i + size] for i in range(0, len(todo), size)]
        label = lambda e: str(e.get("common_name") or e.get("unit") or (e.get("op") and f"{e.get('op')} {e.get('from') or e.get('a')} / {e.get('into') or e.get('b')}") or "?")
        got = {}

        def one(i):
            part, wdir = chunks[i], WORK / f"r{i + 1:02d}"
            shutil.rmtree(wdir, ignore_errors=True); wdir.mkdir(parents=True)
            mine = {}
            for k, _, e in part:
                mine.setdefault(k, []).append(e)
            for k, es in mine.items():
                write(wdir / k, json.dumps(es, ensure_ascii=False, indent=1))
            scope = (f"{len(part)} entries in: " + ", ".join(f"data/{k}" for k in mine) + f". This is review session {i + 1} of {len(chunks)}. "
                     "Check every entry in these files: " + "; ".join(f"{label(e)} (data/{k})" for k, _, e in part) + ".")
            fresh = [label(e) for k, _, e in part if rowfile(k)]
            if fresh:
                dup = [nm for nm in fresh if nm.strip().lower() in elsewhere]
                scope += (" New rows among them: " + "; ".join(fresh) + ". data/existing_names.txt is rebuilt from every data file, this "
                          "cycle's included, so it may already list these rows. The line of a new row itself (the same common name) is "
                          "not an earlier row and is no reason to remove it. The pipeline has compared these names with the rows outside "
                          "this cycle's files: " + ("an earlier row is already called " + "; ".join(dup) + ", so that new row is a "
                          "duplicate" if dup else "no earlier row has any of these common names") + ". What is left for you to check is "
                          "whether an earlier row is the same actor under ANOTHER name.")
            out = session(f"review {i + 1}/{len(chunks)}", scope, max(1.0, pool / len(chunks)), template="review_prompt.md",
                          web=any(not re.search(r"_(style|compress)_", k) for k in mine), wdir=wdir)
            if out is None or out.get("is_error"):
                return False
            try:
                res = {q.name: json.loads(q.read_text() or "[]") for q in wdir.glob("add_*.json")}
                assert all(isinstance(v, list) for v in res.values())
            except Exception:
                return False
            with LOCK:
                got[i] = res
                for q in wdir.glob("add_*.json"):
                    q.unlink()
                take_in(wdir)                 # its review file and notes
            return True

        try:
            with ThreadPoolExecutor(max_workers=parallel()) as ex:
                oks = list(ex.map(one, range(len(chunks))))
        finally:
            for q in WORK.glob("r[0-9][0-9]"):
                shutil.rmtree(q, ignore_errors=True)
        if not all(oks):
            return False
        sent = {(k, i) for k, i, _ in todo}
        result = {k: [e for i, e in enumerate(es) if (k, i) not in sent] for k, es in orig.items()}
        for i in sorted(got):                 # a reviewer may move a new row into the updates file: that file may be new here
            for k, es in got[i].items():
                result.setdefault(k, []).extend(es)
        for k, es in result.items():
            if k in before or es:
                write(DATA / k, json.dumps(es, ensure_ascii=False, indent=1))
        return True

    if parallel() > 1 and len(parts) > 1:
        log(f"review: {min(parallel(), len(parts))} sessions at a time")
        attempt = attempt_side_by_side
    ok = attempt()
    if not ok:                                # a broken review must not damage the researcher's files: start again from them
        for p in files:
            p.write_text(before[p.name])
        log("review: failed or left a file unparseable; trying once more")
        online(int(os.environ.get("APT_NET_WAIT", "1800")), settle=60)
        ok = attempt()
    if not ok:
        held.mkdir(parents=True, exist_ok=True)
        for p in files:
            p.write_text(before[p.name]); shutil.move(str(p), held / p.name)
        note(f"the review failed twice, so this cycle's {n} entries were held back unpublished (work/held/); they are reviewed with the next run")
        save_state(review=f"held {TODAY}: {n} entries")
        retry_next_week("review could not be completed")
        return
    after = sum(len(json.loads(p.read_text())) for p in files)
    changed = sum(1 for p in files if p.read_text() != before[p.name])
    log(f"review: {n} entries in, {after} out, {changed} file(s) edited")
    save_state(review=f"ran {TODAY}: {n} in, {after} out", reviewed={"stamp": STAMP, "sigs": sorted(
        done_ | {sig(p.name, e) for p in files for e in json.loads(p.read_text()) if isinstance(e, dict)})})


def reject(reason):
    rej = WORK / "rejected"; rej.mkdir(parents=True, exist_ok=True)
    since = float(state().get("published_at", 0)) if state().get("last_ok") == TODAY else 0
    for p in DATA.glob(f"add_{STAMP}*.json"):
        if p.stat().st_mtime > since:          # a file already published today, and untouched since, is not this run's work
            shutil.move(str(p), rej / p.name)
    run(APT + ["build"])                      # back to the last good data
    save_state(last_result=f"rejected {TODAY}: {reason}")
    log("GATE FAILED:", reason)
    retry_next_week("the gate rejected this cycle: " + reason[:120])
    notify(f"APT sheet refresh {TODAY} rejected: {reason}. Previous version stays published.")
    sys.exit(1)


def quality_check(old):
    """Has this cycle made any row worse (scripts/quality.py)? A row that lost a filled cell, changed country or lost
    live links, or a well-known row that no longer matches data/golden.json, gets this cycle's updates taken back
    and the sheet is rebuilt; the row is researched again in a later cycle. Only a fixed fact that is still broken
    after that rejects the cycle: then the fault is not in this cycle's updates."""
    sys.path.insert(0, str(ROOT / "scripts"))
    import quality as Q
    try:
        facts = json.loads((DATA / "golden.json").read_text())
    except (OSError, ValueError):
        facts = []
    try:
        gone = json.loads((WORK / "dead_links.json").read_text())
        dead = {x.get("url", "") for x in gone} if isinstance(gone, list) else set(gone)
    except Exception:
        dead = set()
    res = Q.check(snapshot(), old, facts, dead)
    hard = [x for x in res["golden"] + res["regressions"] if x["kind"] != "watch"]
    rows = {x["row"] for x in hard}
    taken = 0
    if rows:
        low = {r.lower() for r in rows}
        for p in sorted(DATA.glob(f"add_{STAMP}_*.json")):       # update, wording, condensing and correlation files; not the new rows
            if p.name == f"add_{STAMP}_forces.json":
                continue
            try:
                es = json.loads(p.read_text() or "[]")
            except ValueError:
                continue
            keep = [e for e in es if not (isinstance(e, dict) and any(str(e.get(k, "")).lower() in low for k in ("common_name", "from", "into", "a", "b")))]
            if len(keep) != len(es):
                taken += len(es) - len(keep); write(p, json.dumps(keep, ensure_ascii=False, indent=1))
        if taken:
            b = run(APT + ["build"])
            if b.returncode or "Traceback" in b.stdout + b.stderr:
                reject("build crashed after the quality check took updates back")
            what = "; ".join(sorted({f"{x['row']} ({x.get('field', x.get('what', ''))}: {x['kind']})" for x in hard}))[:600]
            note(f"{taken} update(s) to {len(rows)} row(s) made the row worse and were taken back; those rows are researched again later: {what}")
            res = Q.check(snapshot(), old, facts, dead)
    log(Q.line(res))
    for x in res["golden"]:
        log("quality: fixed fact broken:", json.dumps(x, ensure_ascii=False)[:300])
    left = [x for x in res["regressions"] if x["kind"] != "watch"]
    if left:
        log(f"quality: {len(left)} regression(s) do not come from this cycle's updates (a rule or hand change): "
            + "; ".join(f"{x['row']}/{x['field']}" for x in left[:12]))
    hist = WORK / "quality.json"
    try:
        h = json.loads(hist.read_text())
    except Exception:
        h = []
    h = [x for x in h if x.get("date") != TODAY] + [dict(date=TODAY, taken_back=taken, golden=len(res["golden"]), regressions=len(left),
                                                     watch=len(res["regressions"]) - len(left), **res["metrics"])]
    write(hist, json.dumps(h[-60:], ensure_ascii=False, indent=0))
    save_state(quality=h[-1])
    if res["golden"]:
        reject(f"{len(res['golden'])} fixed fact(s) about well-known rows no longer hold (data/golden.json): "
               + "; ".join(f"{x['row']} {x.get('field', x.get('what', ''))}" for x in res["golden"][:6]))


def gate():
    base = WORK / f"baseline_{STAMP}.json"     # the sheet as it stood before today's first gate; a re-run compares to it too
    if not base.exists():
        for q in WORK.glob("baseline_*.json"):
            q.unlink()
        pub = WORK / "published.json"         # rows as last published: a row added by hand since then counts as added
        base.write_text(pub.read_text() if pub.exists() else json.dumps(snapshot(), ensure_ascii=False))
    old = {a["common_name"]: a for a in json.loads(base.read_text())}
    for tf in ("test_harness.py", "test_feeds.py", "test_catalogues.py", "test_vendor_names.py", "test_quality.py"):   # the harness checks itself before it touches the data
        t = run([PY, str(ROOT / "tests" / tf)])
        log((t.stdout.strip() or t.stderr.strip())[-400:])
        if t.returncode:
            reject("pipeline self-test failed" if tf == "test_harness.py" else f"pipeline self-test failed ({tf})")
    files = sorted(str(p) for p in DATA.glob(f"add_{STAMP}*.json"))
    if files:
        sc = run(APT + ["sourcecheck"] + files)        # a claim whose own sources never name the actor does not go in
        log(sc.stdout.strip() or sc.stderr.strip()[-300:])
        v = run(APT + ["validate"] + files)
        log(v.stdout.strip())
        if v.returncode:
            reject("validation problems in this cycle's research files")
        w = run(APT + ["validate", "--style"] + files).stdout.count("wording, ")      # wording never rejects a cycle
        if w:
            note(f"{w} wording problem(s) left in this cycle's new text; the wording pass rewords those rows next cycle")
    b = run(APT + ["build"])
    if b.returncode or "Traceback" in b.stdout + b.stderr:
        reject("build crashed")
    out = b.stdout
    fp = BUILD / "forces.json"
    nforces = len(json.loads(fp.read_text())) if fp.exists() else 0
    new = {a["common_name"]: a for a in snapshot()}
    mp = BUILD / "merged.json"                 # rows an analyst correlation merged into another row: the only rows allowed to go
    merged = json.loads(mp.read_text()) if mp.exists() else {}
    merged = {k: v for k, v in merged.items() if v in new}
    checks = {
        "all original rows still claimed": "missing 0" in out,
        "no duplicate names": "duplicate common names: 0" in out,
        "no schema problems": "PROBLEM" not in out,
        "no unmatched updates": "unmatched: 0" in out,
        "cyber forces list did not shrink by more than 2 units": nforces >= int(state().get("forces", 0)) - 2,
        "actor count did not drop, merged rows aside": len(new) >= len(old) - len(set(old) & set(merged)),
        "no row lost, merged rows aside": not (set(old) - set(new) - set(merged)),
        "link count did not drop by >2%": sum(len(a["links"]) for a in new.values()) >= 0.98 * sum(len(a["links"]) for a in old.values()),
    }
    bad = [k for k, ok in checks.items() if not ok]
    if bad:
        reject("; ".join(bad))
    quality_check(list(old.values()))
    new = {a["common_name"]: a for a in snapshot()}       # the check may have taken updates back and rebuilt
    # A hand fix in data/analyst_fixes.json removes or replaces one exact piece of text. When a later update or a
    # rewording has rewritten the cell, that text is gone and the fix has nothing left to correct; it is only logged.
    unapplied = sorted({x.strip(" '\"") for m in re.findall(r"NOT APPLIED: \[(.*?)\]", out) for x in m.split("', '")})
    fresh = [x for x in unapplied if x not in state().get("unapplied", [])]
    if fresh:
        log(f"gate: {len(fresh)} hand fix(es) no longer have their text to correct (the cell was rewritten): " + "; ".join(fresh)[:300])
    save_state(unapplied=unapplied)
    added = sorted(set(new) - set(old))
    skip = ("updated", "_file")
    norm_ = lambda v: sorted(v) if isinstance(v, list) else v      # link order is not a change
    changed = sorted(n for n in set(new) & set(old)
                     if any(norm_(new[n].get(k)) != norm_(old[n].get(k)) for k in set(new[n]) | set(old[n]) if k not in skip))
    entry = [f"## {TODAY}", f"{len(new)} actors ({len(added)} added, {len(changed)} updated).", ""]
    if state().get("research", "").startswith(f"failed {TODAY}"):
        entry += ["Research stage FAILED this cycle (every session ended in error: " + state()["research"].split(": ", 1)[-1]
                  + "); only catalogue and rule changes are reflected.", ""]
    if state().get("research", "").startswith(f"skipped {TODAY}"):
        entry += ["Research stage was skipped this cycle (no Claude credentials); only catalogue and rule changes are reflected.", ""]
    entry += [f"- Added: {new[n]['country']}: {n}" for n in added[:200]]
    entry += [f"- Merged: {k} into {v}" for k, v in sorted(merged.items()) if k in old]
    entry += [f"- Updated: {new[n]['country']}: {n}" for n in changed[:300]]
    notes = WORK / "run_notes.md"
    if notes.exists():
        entry += ["", "Researcher notes:", notes.read_text().strip()]
    cl = ROOT / "CHANGELOG.md"
    prev = cl.read_text() if cl.exists() else ""
    if prev.startswith(f"## {TODAY}\n"):       # a re-run on the same day replaces that day's entry
        nxt = prev.find("\n## ", 1)
        prev = prev[nxt + 1:] if nxt >= 0 else ""
    write(cl, "\n".join(entry) + "\n\n" + prev)
    save_state(forces=nforces, pending=dict(added=len(added), changed=len(changed), total=len(new)),
               snapshot_counts=dict(Counter(a["country"] for a in new.values())))
    log(f"gate passed: {len(new)} actors, {len(added)} added, {len(changed)} updated")


def publish():
    out_dir = os.environ.get("APT_OUT_DIR")
    if out_dir:
        d = Path(out_dir); d.mkdir(parents=True, exist_ok=True)
        shutil.copy2(XLSX, d / XLSX.name); shutil.copy2(XLSX, d / f"APT_Groups_and_Operations_V2_{STAMP}.xlsx")
        log("published xlsx to", d)
    google_publish()
    write(WORK / "published.json", json.dumps(snapshot(), ensure_ascii=False))      # what the next gate counts changes against
    save_state(last_ok=TODAY, last_result=f"published {TODAY}", published_at=time.time())


def github():
    """Mirror this run's result to the public repository. The clone under APT_GIT_DIR is only ever written by this
    stage: it is reset to the remote, the app's files are copied over it, and one commit is pushed."""
    remote = os.environ.get("APT_GIT_REMOTE")
    if not remote:
        log("APT_GIT_REMOTE not set: GitHub push skipped"); return
    repo = Path(os.environ.get("APT_GIT_DIR", ROOT.parent / "repo"))
    env = dict(os.environ)
    key = os.environ.get("APT_GIT_KEY")
    if key:
        env["GIT_SSH_COMMAND"] = f"ssh -i {key} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
    def git(*a, cwd=repo):
        p = subprocess.run(["git", *a], cwd=cwd, env=env, text=True, capture_output=True)
        if p.returncode:
            raise RuntimeError(f"git {a[0]}: {(p.stderr or p.stdout).strip()[-300:]}")
        return p.stdout
    try:
        if not (repo / ".git").exists():
            git("clone", "--quiet", remote, str(repo), cwd=ROOT.parent)
        else:
            git("fetch", "--quiet", "origin"); git("reset", "--quiet", "--hard", "origin/main")
        skip = shutil.ignore_patterns(".venv", ".git", "__pycache__", "build", "work", "mitre", "misp", "*.pyc")
        shutil.copytree(ROOT, repo, dirs_exist_ok=True, ignore=skip)
        (repo / "export").mkdir(exist_ok=True)
        shutil.copy2(BUILD / "actors.json", repo / "export" / "actors.json")
        try:                                     # the short public file the kinryu.sh page refreshes itself from
            sys.path.insert(0, str(ROOT / "dashboard")); import data as _dash
            write(repo / "export" / "site.json", json.dumps(_dash.public_payload(ROOT), ensure_ascii=False, separators=(",", ":")))
        except Exception as e:
            log("GitHub: site.json not written:", f"{type(e).__name__}: {str(e)[:200]}")
        git("add", "-A")
        if not git("status", "--porcelain").strip():
            log("GitHub: nothing changed"); return
        git("-c", "user.name=Kinryu Labs pipeline", "-c", "user.email=kinryulabs@users.noreply.github.com",
            "commit", "--quiet", "-m", f"Refresh {TODAY}: {len(snapshot())} actors")
        git("push", "--quiet", "origin", "HEAD:main")
        log("GitHub: pushed", git("rev-parse", "--short", "HEAD").strip())
    except Exception as e:                       # the sheet is already published; a failed mirror must not fail the run
        log("GitHub push failed:", str(e)[:300])


def google_session():
    """OAuth user token (preferred, from pipeline/google_login.py) or a service-account file."""
    from google.auth.transport.requests import AuthorizedSession
    tok = os.environ.get("GOOGLE_OAUTH_TOKEN_FILE")
    sa = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
    if tok and Path(tok).exists():
        from google.oauth2.credentials import Credentials
        return AuthorizedSession(Credentials.from_authorized_user_file(tok))
    if sa and Path(sa).exists():
        from google.oauth2 import service_account
        return AuthorizedSession(service_account.Credentials.from_service_account_file(
            sa, scopes=["https://www.googleapis.com/auth/drive"]))
    return None


def google_publish():
    """Keep ONE Google Sheet and replace its content each run: same file id, same link.
    With the OAuth token (drive.file scope) the pipeline can only touch files it created itself, so on the
    first run it creates the sheet and remembers its id in work/state.json; APT_SHEET_ID overrides that."""
    s = google_session()
    if s is None:
        log("Google not configured (GOOGLE_OAUTH_TOKEN_FILE or GOOGLE_APPLICATION_CREDENTIALS): skipped"); return
    xl = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    sheet = os.environ.get("APT_SHEET_ID") or state().get("sheet_id")
    if not sheet:
        import uuid
        b = uuid.uuid4().hex
        meta = json.dumps({"name": os.environ.get("APT_SHEET_NAME", "APT Groups and Operations V2"),
                           "mimeType": "application/vnd.google-apps.spreadsheet"})
        body = (f"--{b}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{meta}\r\n--{b}\r\nContent-Type: {xl}\r\n\r\n").encode() \
            + XLSX.read_bytes() + f"\r\n--{b}--".encode()
        r = s.post("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id",
                   data=body, headers={"Content-Type": f"multipart/related; boundary={b}"}, timeout=300)
        if r.status_code != 200:
            raise RuntimeError(f"Google Sheet create failed: {r.status_code} {r.text[:300]}")
        sheet = r.json()["id"]; save_state(sheet_id=sheet)
        log("Google Sheet created:", f"https://docs.google.com/spreadsheets/d/{sheet}/")
        return
    r = s.patch(f"https://www.googleapis.com/upload/drive/v3/files/{sheet}?uploadType=media&supportsAllDrives=true",
                data=XLSX.read_bytes(), headers={"Content-Type": xl}, timeout=300)
    if r.status_code != 200:
        raise RuntimeError(f"Google Sheet update failed: {r.status_code} {r.text[:300]}")
    save_state(sheet_id=sheet)
    log("Google Sheet replaced in place:", f"https://docs.google.com/spreadsheets/d/{sheet}/")


def _oneview_notify(text, lane, *flags):
    """Hand a message to Oneview's relay. True = stored (exit 0) or possibly
    stored (3): do not send a second copy. False: send it the direct way."""
    import subprocess
    exe = "/usr/local/bin/oneview"
    if os.environ.get("ONEVIEW_NOTIFY_OFF") or not os.access(exe, os.X_OK):
        return False
    try:
        return subprocess.run([exe, "notify", "--channel", os.environ.get("ONEVIEW_CHANNEL", "default"),
                               "--lane", lane, "--timeout", "15s", *flags],
                              input=text.encode("utf-8"), stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=40).returncode in (0, 3)
    except Exception:
        return False


def notify(text=None):
    tok, chat = os.environ.get("TG_TOKEN"), os.environ.get("TG_CHAT")
    if text is None:
        p = state().get("pending", {})
        text = f"APT sheet refreshed {TODAY}: {p.get('total')} actors, {p.get('added')} added, {p.get('changed')} updated."
        if state().get("research", "").startswith(f"failed {TODAY}"):
            text += " Research did not run (" + state()["research"].split(": ", 1)[-1][:100] + "); the pipeline runs again next Friday."
        elif state().get("research", "").startswith(f"skipped {TODAY}"):
            text += " Research was skipped: no Claude credentials are configured."
        elif state().get("review", "").startswith(f"held {TODAY}"):
            text += " The review could not be completed, so this cycle's research is held back and the pipeline runs again next Friday."
        if state().get("limit_wait", "").startswith(f"{TODAY}: "):
            text += " The Claude usage limit was reached: " + state()["limit_wait"].split(": ", 1)[-1] + " for it to reset, then carried on."
        sid = os.environ.get("APT_SHEET_ID") or state().get("sheet_id")
        if sid:
            text += f" https://docs.google.com/spreadsheets/d/{sid}/"
    if _oneview_notify(text, "apt-sheet"):
        log("notify (via oneview):", text); return
    if not (tok and chat):
        log("notify (no Telegram configured):", text); return
    try:
        data = json.dumps({"chat_id": chat, "text": text}).encode()
        urllib.request.urlopen(urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data,
                               {"Content-Type": "application/json"}), timeout=30)
    except Exception as e:
        log("notify failed:", type(e).__name__)


LINKS = {"p": None, "began": 0.0}


def links_cmd(limit):
    return [PY, "scripts/linkcheck.py", "--actors", str(BUILD / "actors.json"), "--forces", str(BUILD / "forces.json"),
            "--state", str(WORK / "links.json"), "--out", str(WORK / "dead_links.json"), "--limit", str(limit),
            "--workers", os.environ.get("APT_LINK_WORKERS", "24")]      # more hosts at once; still one request a second to any one host


def links_start():
    """Start the link check now, beside the research, instead of after everything else: it only waits on other
    people's servers. It reads the rows as last built; the `links` stage at the end collects its result."""
    if int(os.environ.get("APT_LINKS", "1600")) <= 0 or not (BUILD / "actors.json").exists():
        return
    try:
        out = open(WORK / "links.out", "w")
        LINKS.update(p=subprocess.Popen(links_cmd(int(os.environ.get("APT_LINKS", "1600"))), cwd=ROOT, stdout=out, stderr=subprocess.STDOUT, text=True), began=time.time())
        log("links: started beside the other stages")
    except Exception as e:
        log("links: could not start early:", f"{type(e).__name__}: {str(e)[:200]}")


def links():
    """Check a rotating share of the workbook's source links. A link that is gone on two checks a week or more apart
    goes to work/dead_links.json; the next plan gives its row to the fix pass. Never fails a run."""
    left = RUN_START + int(os.environ.get("APT_RUN_TIMEOUT", "28800")) - time.time()
    limit = int(os.environ.get("APT_LINKS", "1600"))
    last = lambda t: t.strip().splitlines()[-1][:300] if t.strip() else "no output"
    try:
        if LINKS["p"] is not None:                  # started beside the research: wait for what is left of it
            p = LINKS["p"]
            try:
                p.wait(timeout=max(60, int(min(left - 1800, 7200 - (time.time() - LINKS["began"])))))
            except subprocess.TimeoutExpired:
                p.terminate(); log("links: stopped: still running at the end of its time")
            log("links:", last((WORK / "links.out").read_text(errors="replace")), f"({int(time.time() - LINKS['began'])}s, beside the other stages)")
            return
        if limit <= 0 or left < 5400:
            log("links: skipped (" + ("turned off" if limit <= 0 else "too little run time left") + ")"); return
        p = run(links_cmd(limit), timeout=int(min(left - 1800, 7200)))
        log("links:", last(p.stdout or p.stderr))
    except Exception as e:
        log("links: stopped:", f"{type(e).__name__}: {str(e)[:200]}")


STAGES = dict(sync=sync, feeds=feeds, plan=plan, research=research, review=review, gate=gate, publish=publish, github=github, notify=notify, links=links)
if __name__ == "__main__":
    todo = sys.argv[1:] or list(STAGES)
    for st in todo:
        if st not in STAGES:
            sys.exit(f"unknown stage {st}; choose from {list(STAGES)}")
    WORK.mkdir(exist_ok=True)
    lock = open(WORK / "run.lock", "w")            # one run at a time: the timer and a manual run share the same files
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit("another pipeline run holds work/run.lock; not starting a second one")
    if todo[0] == "sync" or len(todo) == len(STAGES):
        note(reset=True); (WORK / "retry").unlink(missing_ok=True)
    st = ""
    try:
        for st in todo:
            if st == "research" and "links" in todo:
                links_start()
            log("== stage", st); STAGES[st]()
    except Exception as e:                         # a crash must not pass silently: the published sheet is simply not refreshed
        log(f"CRASHED in stage {st}: {type(e).__name__}: {e}")
        retry_next_week(f"crashed in stage {st}")
        notify(f"APT sheet refresh {TODAY} CRASHED in stage {st}: {type(e).__name__}: {str(e)[:200]}. Previous version stays published"
               + ("" if st in ("github", "notify") else " unless the publish stage had already run") + ".")
        if LINKS["p"] is not None and LINKS["p"].poll() is None:
            LINKS["p"].terminate()
        raise
