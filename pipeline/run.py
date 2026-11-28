#!/usr/bin/env python3
"""Fortnightly refresh pipeline for the APT workbook.

Stages (each can be run alone: `run.py sync plan research gate publish github notify`, default = all):
  sync      refresh reference catalogues under source/ (MITRE ATT&CK STIX, MISP threat-actor galaxy)
  plan      deterministic work list -> work/plan.json (state-focused: catalogue gaps, stale rows, lint)
  research  headless Claude Code run with pipeline/research_prompt.md, capped by APT_BUDGET_USD
  gate      validate new files, rebuild, refuse to continue on any regression; write changelog
  publish   copy the xlsx to APT_OUT_DIR; replace the Google Sheet in place if credentials are configured
  github    commit the refreshed data and workbook to the public repository (APT_GIT_REMOTE), with a deploy key
  notify    one Telegram line via tg-notify if TG_TOKEN/TG_CHAT are set

Fails closed: if the gate fails, this cycle's add_<stamp>*.json files are moved to work/rejected/ and the
previous workbook stays published. State is in work/state.json. Config comes from the environment
(see deploy/env.example).
"""
import datetime as dt, json, os, shutil, subprocess, sys, urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(os.environ.get("APT_ROOT", Path(__file__).resolve().parent.parent))
DATA, WORK, BUILD = ROOT / "data", ROOT / "work", ROOT / "build"
PY = os.environ.get("APT_PYTHON", str(ROOT / ".venv/bin/python"))
APT = [PY, str(ROOT / "scripts/apt.py")]
TODAY = dt.date.today().isoformat()
STAMP = dt.date.today().strftime("%Y%m%d")
XLSX = ROOT / "APT_Groups_and_Operations_V2.xlsx"
CATALOGUES = {
    "source/mitre/enterprise-attack.json": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
    "source/misp/threat-actor.json": "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json",
    "source/microsoft/MicrosoftMapping.json": "https://raw.githubusercontent.com/microsoft/mstic/master/PublicFeeds/ThreatActorNaming/MicrosoftMapping.json",
}


def log(*a):
    print(dt.datetime.now().strftime("%H:%M:%S"), *a, flush=True)


def state():
    p = WORK / "state.json"
    return json.loads(p.read_text()) if p.exists() else {}


def save_state(**kw):
    WORK.mkdir(exist_ok=True)
    s = state(); s.update(kw)
    (WORK / "state.json").write_text(json.dumps(s, indent=1))


def run(cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, **kw)


def snapshot():
    p = BUILD / "actors.json"
    return json.loads(p.read_text()) if p.exists() else []


def sync():
    for rel, url in CATALOGUES.items():
        dst = ROOT / rel; dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_suffix(".tmp")
        try:
            with urllib.request.urlopen(url, timeout=180) as r, open(tmp, "wb") as f:
                shutil.copyfileobj(r, f)
            json.loads(tmp.read_text())          # must parse, or keep the old copy
            tmp.replace(dst); log("synced", rel, dst.stat().st_size)
        except Exception as e:
            tmp.unlink(missing_ok=True); log("sync FAILED (keeping old copy)", rel, e)


def plan():
    r = run(APT + ["plan", "--out", str(WORK / "plan.json")])
    log(r.stdout.strip() or r.stderr.strip())
    if r.returncode:
        sys.exit("plan failed")


def research():
    # Auth: a Claude subscription OAuth token from `claude setup-token` (CLAUDE_CODE_OAUTH_TOKEN), or an API key.
    if not (os.environ.get("CLAUDE_CODE_OAUTH_TOKEN") or os.environ.get("ANTHROPIC_API_KEY")):
        log("research SKIPPED: neither CLAUDE_CODE_OAUTH_TOKEN nor ANTHROPIC_API_KEY is set (sync, build and publish still run)")
        save_state(research=f"skipped {TODAY}: no Claude credentials")
        return
    # Look back at least 16 days, so a manual run or a same-day publish never leaves an empty window.
    floor = (dt.date.today() - dt.timedelta(days=16)).isoformat()
    last = min(state().get("last_research", floor), floor)
    prompt = (ROOT / "pipeline/research_prompt.md").read_text().format(
        today=TODAY, last_run=last, root=ROOT, stamp=STAMP, py=PY)
    budget = os.environ.get("APT_BUDGET_USD", "25")
    cmd = [os.environ.get("CLAUDE_BIN", "claude"), "-p", prompt, "--max-budget-usd", budget,
           "--permission-mode", "acceptEdits", "--output-format", "json",
           "--allowed-tools", "Read", "Write", "Edit", "Grep", "Glob", "WebSearch", "WebFetch",
           f"Bash({PY} scripts/apt.py:*)", f"Bash({PY} -I:*)"]
    if os.environ.get("APT_MODEL"):
        cmd += ["--model", os.environ["APT_MODEL"]]
    log("research: starting headless run, budget USD", budget)
    r = run(cmd, timeout=int(os.environ.get("APT_RESEARCH_TIMEOUT", "10800")))
    (WORK / f"research_{STAMP}.json").write_text(r.stdout or r.stderr)
    try:
        out = json.loads(r.stdout); log("research: cost USD", out.get("total_cost_usd"), "turns", out.get("num_turns"))
    except Exception:
        log("research: non-JSON output, exit", r.returncode)
    save_state(last_research=TODAY)
    for suffix in ("", "_updates"):
        p = DATA / f"add_{STAMP}{suffix}.json"
        if not p.exists():
            p.write_text("[]\n")


def reject(reason):
    rej = WORK / "rejected"; rej.mkdir(parents=True, exist_ok=True)
    for p in DATA.glob(f"add_{STAMP}*.json"):
        shutil.move(str(p), rej / p.name)
    run(APT + ["build"])                      # back to the last good data
    save_state(last_result=f"rejected {TODAY}: {reason}")
    log("GATE FAILED:", reason)
    notify(f"APT sheet refresh {TODAY} rejected: {reason}. Previous version stays published.")
    sys.exit(1)


def gate():
    before = state().get("snapshot_counts") or {}
    old = {a["common_name"]: a for a in snapshot()}
    files = sorted(str(p) for p in DATA.glob(f"add_{STAMP}*.json"))
    if files:
        sc = run(APT + ["sourcecheck"] + files)        # a claim whose own sources never name the actor does not go in
        log(sc.stdout.strip() or sc.stderr.strip()[-300:])
        v = run(APT + ["validate"] + files)
        log(v.stdout.strip())
        if v.returncode:
            reject("validation problems in this cycle's research files")
    b = run(APT + ["build"])
    if b.returncode or "Traceback" in b.stdout + b.stderr:
        reject("build crashed")
    out = b.stdout
    new = {a["common_name"]: a for a in snapshot()}
    checks = {
        "all original rows still claimed": "missing 0" in out,
        "no duplicate names": "duplicate common names: 0" in out,
        "no schema problems": "PROBLEM" not in out,
        "no unmatched updates": "unmatched: 0" in out,
        "actor count did not drop": len(new) >= len(old),
        "no row lost": not (set(old) - set(new)),
        "link count did not drop by >2%": sum(len(a["links"]) for a in new.values()) >= 0.98 * sum(len(a["links"]) for a in old.values()),
    }
    bad = [k for k, ok in checks.items() if not ok]
    if bad:
        reject("; ".join(bad))
    added = sorted(set(new) - set(old))
    changed = sorted(n for n in set(new) & set(old) if new[n]["recent"] != old[n]["recent"] or new[n]["status"] != old[n]["status"])
    entry = [f"## {TODAY}", f"{len(new)} actors ({len(added)} added, {len(changed)} updated).", ""]
    entry += [f"- Added: {new[n]['country']}: {n}" for n in added[:200]]
    entry += [f"- Updated: {new[n]['country']}: {n}" for n in changed[:300]]
    notes = WORK / "run_notes.md"
    if notes.exists():
        entry += ["", "Researcher notes:", notes.read_text().strip()]
    cl = ROOT / "CHANGELOG.md"
    cl.write_text("\n".join(entry) + "\n\n" + (cl.read_text() if cl.exists() else ""))
    if state().get("research", "").startswith(f"skipped {TODAY}"):
        entry.insert(2, "Research stage was skipped this cycle (no API key); only catalogue and rule changes are reflected.")
    save_state(pending=dict(added=len(added), changed=len(changed), total=len(new)),
               snapshot_counts=dict(Counter(a["country"] for a in new.values())))
    log(f"gate passed: {len(new)} actors, {len(added)} added, {len(changed)} updated")


def publish():
    out_dir = os.environ.get("APT_OUT_DIR")
    if out_dir:
        d = Path(out_dir); d.mkdir(parents=True, exist_ok=True)
        shutil.copy2(XLSX, d / XLSX.name); shutil.copy2(XLSX, d / f"APT_Groups_and_Operations_V2_{STAMP}.xlsx")
        log("published xlsx to", d)
    google_publish()
    save_state(last_ok=TODAY, last_result=f"published {TODAY}")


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
            sys.exit(f"Google Sheet create failed: {r.status_code} {r.text[:300]}")
        sheet = r.json()["id"]; save_state(sheet_id=sheet)
        log("Google Sheet created:", f"https://docs.google.com/spreadsheets/d/{sheet}/")
        return
    r = s.patch(f"https://www.googleapis.com/upload/drive/v3/files/{sheet}?uploadType=media&supportsAllDrives=true",
                data=XLSX.read_bytes(), headers={"Content-Type": xl}, timeout=300)
    if r.status_code != 200:
        sys.exit(f"Google Sheet update failed: {r.status_code} {r.text[:300]}")
    save_state(sheet_id=sheet)
    log("Google Sheet replaced in place:", f"https://docs.google.com/spreadsheets/d/{sheet}/")


def notify(text=None):
    tok, chat = os.environ.get("TG_TOKEN"), os.environ.get("TG_CHAT")
    if text is None:
        p = state().get("pending", {})
        text = f"APT sheet refreshed {TODAY}: {p.get('total')} actors, {p.get('added')} added, {p.get('changed')} updated."
        sid = os.environ.get("APT_SHEET_ID") or state().get("sheet_id")
        if sid:
            text += f" https://docs.google.com/spreadsheets/d/{sid}/"
    if not (tok and chat):
        log("notify (no Telegram configured):", text); return
    try:
        data = json.dumps({"chat_id": chat, "text": text}).encode()
        urllib.request.urlopen(urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data,
                               {"Content-Type": "application/json"}), timeout=30)
    except Exception as e:
        log("notify failed:", type(e).__name__)


STAGES = dict(sync=sync, plan=plan, research=research, gate=gate, publish=publish, github=github, notify=notify)
if __name__ == "__main__":
    todo = sys.argv[1:] or list(STAGES)
    for st in todo:
        if st not in STAGES:
            sys.exit(f"unknown stage {st}; choose from {list(STAGES)}")
    for st in todo:
        log("== stage", st); STAGES[st]()
