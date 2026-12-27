"""Everything the dashboard shows, read from the pipeline's own files. Reads only; writes nothing."""
import datetime as dt
import json
import re
from collections import Counter
from pathlib import Path

import countries

STAGES = ["sync", "feeds", "plan", "research", "review", "gate", "publish", "github", "notify"]
STAGE_TEXT = {
    "sync": "Pull the live sheet's hand edits", "feeds": "Collect vendor and news feeds",
    "plan": "Choose the rows and passes for this cycle", "research": "Research sessions, one per pass",
    "review": "Second sessions check every new entry", "gate": "Self-test, source check, validate, build",
    "publish": "Write the Google Sheet", "github": "Mirror to the public repository", "notify": "Tell the owner",
}
PASSES = ["listings", "refresh", "new_candidates", "fix", "forces", "correlate", "redact", "compress", "style"]
PASS_TEXT = {
    "listings": "Read the feeds for news on listed rows", "refresh": "Re-check rows in rotation",
    "new_candidates": "Look for actors not yet listed", "fix": "Repair rows with known gaps",
    "forces": "Cyber forces by country", "correlate": "Compare possible duplicate rows",
    "redact": "Remove claims a source no longer supports", "compress": "Condense over-long cells",
    "style": "Reword text that breaks the writing rules",
}
VENDORS = ["microsoft", "crowdstrike", "mandiant", "gtig", "unit42", "secureworks", "proofpoint", "kaspersky", "eset",
           "symantec", "trendmicro", "recordedfuture", "talos"]
GENERIC = {"operators", "operation", "operations", "backdoor", "group", "team", "campaign", "unknown", "actors", "ransomware",
           "project", "cluster", "none", "various", "unnamed", "multiple", "anonymous", "state", "panda", "spider", "bear"}
TOP = ["China", "Russia", "Iran"]       # the three origins that get their own colour in the relationship graph


def _json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _group(country):
    first = str(country or "").split("/")[0].strip()
    return first if first in TOP else "Other"


def _names(row):
    """The names a row may be called by in another row's text: its own name's parts and its vendor names."""
    own = [p.strip() for p in re.split(r"[()/]", row.get("common_name", "")) if p.strip()]
    vend = [p.strip() for k in VENDORS for p in re.split(r"[,;/]", str(row.get(k) or "")) if p.strip()]
    return [n for n in own + vend if len(n) >= 4 and not n.isdigit() and n.lower() not in GENERIC]


def geo(actors, forces):
    out, off_map = {}, Counter()

    def cell(code):
        return out.setdefault(code, {"name": countries.NAME.get(code, code), "actors": [], "forces": [], "targeted": 0})

    for i, a in enumerate(actors):
        codes = countries.codes_of(a.get("country"))
        if not codes:
            off_map[a.get("country") or "(blank)"] += 1
        for c in codes:
            cell(c)["actors"].append(i)
        for c in countries.mentioned(a.get("target_regions")):
            cell(c)["targeted"] += 1
    for f in forces:
        for c in countries.codes_of(f.get("country")):
            cell(c)["forces"].append({k: f.get(k, "") for k in ("unit", "kind", "mandate", "established", "parent")})
    return {"countries": out, "off_map": dict(off_map.most_common())}


def graph(actors, app):
    """Rows as nodes. An edge when one row's Overlaps cell names another row, or the correlate pass judged the pair."""
    owner, clash = {}, set()
    for i, a in enumerate(actors):
        for n in set(_names(a)):
            if n in owner and owner[n] != i:
                clash.add(n)
            owner.setdefault(n, i)
    for n in clash:                       # a name two rows share cannot say which row is meant
        del owner[n]
    rx = re.compile(r"(?<![\w-])(" + "|".join(re.escape(n) for n in sorted(owner, key=len, reverse=True)) + r")(?![\w-])") if owner else None
    edges = {}
    for i, a in enumerate(actors):
        for m in (rx.finditer(str(a.get("overlaps") or "")) if rx else ()):
            j = owner[m.group(1)]
            if j != i:
                edges.setdefault((min(i, j), max(i, j)), "overlap")
    index = {a.get("common_name"): i for i, a in enumerate(actors)}
    judged = []
    for p in sorted(Path(app, "data").glob("add_20*_correlations.json")):
        for c in _json(p, []):
            if not isinstance(c, dict):
                continue
            judged.append({"op": c.get("op"), "a": c.get("a") or c.get("from"), "b": c.get("b") or c.get("into"),
                           "why": c.get("why", ""), "cycle": p.name[4:12]})
            i, j = index.get(c.get("a")), index.get(c.get("b"))
            if c.get("op") in ("relate", "distinct") and i is not None and j is not None and i != j:
                edges[(min(i, j), max(i, j))] = c["op"]
    return {"edges": [[i, j, k] for (i, j), k in sorted(edges.items())], "judged": judged}


def history(app):
    out = []
    for block in re.split(r"^## ", Path(app, "CHANGELOG.md").read_text(encoding="utf-8"), flags=re.M)[1:] if Path(app, "CHANGELOG.md").exists() else []:
        m = re.match(r"(\d{4}-\d\d-\d\d)\s*\n\s*(\d+) actors \((\d+) added, (\d+) updated\)", block)
        if m:
            out.append({"date": m.group(1), "total": int(m.group(2)), "added": int(m.group(3)), "updated": int(m.group(4)),
                        "merged": len(re.findall(r"^- Merged:", block, flags=re.M))})
    return sorted(out, key=lambda r: r["date"])


def runs(app):
    """One entry per kept run log: when each stage started and what each research pass cost."""
    out = []
    for p in sorted(Path(app, "work", "logs").glob("run_*.log"))[-12:]:
        stages, passes, ended = [], [], ""
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            t, _, rest = line.partition(" ")
            ended = t
            if rest.startswith("== stage "):
                stages.append({"id": rest[9:].strip(), "at": t})
            m = re.match(r"research: pass (\S+): USD ([\d.]+), (\S+) turns", rest)
            if m:
                passes.append({"name": m.group(1), "usd": float(m.group(2)), "turns": m.group(3), "error": "ended in error" in rest})
            m = re.match(r"research: pass (\S+): FAILED: (.*)", rest)
            if m:
                passes.append({"name": m.group(1), "usd": 0.0, "turns": "0", "error": True, "why": m.group(2)[:120]})
            if rest.startswith("CRASHED"):
                stages.append({"id": "crash", "at": t, "why": rest[:160]})
        out.append({"stamp": p.stem[4:], "stages": stages, "passes": passes, "ended": ended})
    return out


def next_run(app, now=None):
    """The timer fires on Fridays at 04:00; the service runs in odd weeks counted from the Unix epoch, or when a retry is flagged."""
    now = now or dt.datetime.now().astimezone()
    retry = Path(app, "work", "retry").exists()
    t = now.replace(hour=4, minute=0, second=0, microsecond=0) + dt.timedelta(days=(4 - now.weekday()) % 7)
    if t <= now:
        t += dt.timedelta(days=7)
    while not retry and int(t.timestamp()) // 604800 % 2 != 1:
        t += dt.timedelta(days=7)
    return {"at": t.isoformat(timespec="minutes"), "retry": retry}


def pipeline(app):
    work = Path(app, "work")
    st = _json(work / "state.json", {})
    logs = runs(app)
    last = logs[-1] if logs else None
    seen = {s["id"]: s["at"] for s in (last or {}).get("stages", [])}
    stages = []
    for s in STAGES:
        detail = {"research": st.get("research", ""), "review": st.get("review", ""), "publish": st.get("last_result", ""),
                  "feeds": ("failing or stale: " + ", ".join(sorted(st["feeds_unhealthy"]))) if st.get("feeds_unhealthy") else ""}.get(s, "")
        stages.append({"id": s, "text": STAGE_TEXT[s], "at": seen.get(s, ""), "detail": str(detail)})
    ledgers = sorted(work.glob("ledger_*.json"))
    led = _json(ledgers[-1], {}) if ledgers else {}
    kinds = Counter()
    for v in led.values():
        r = str((v or {}).get("result", "") if isinstance(v, dict) else v)
        kinds[re.split(r"[:;(]", r)[0].strip().lower() or "no result written"] += 1
    reviews = sorted(work.glob("review_*.json"))
    verdicts = Counter(str(x.get("verdict", "?")) for x in _json(reviews[-1], []) if isinstance(x, dict)) if reviews else Counter()
    checked = _json(work / "checked.json", {})
    rota = Counter((k.split(":", 1)[0] if ":" in k and k.split(":", 1)[0] in ("new", "fix", "force", "style", "pair", "redact", "compress") else "refresh") for k in checked)
    feeds = _json(work / "feeds.json", [])
    by_source = Counter(str(x.get("source", "?")) for x in feeds if isinstance(x, dict)) if isinstance(feeds, list) else Counter()
    return {
        "state": {k: st.get(k) for k in ("research", "review", "last_ok", "last_result", "research_cost", "tokens", "forces", "notes", "pending")},
        "next": next_run(app), "stages": stages, "passes": [{"id": p, "text": PASS_TEXT[p]} for p in PASSES],
        "last_log": last, "runs": logs,
        "ledger": {"cycle": ledgers[-1].stem[7:] if ledgers else "", "items": len(led), "kinds": dict(kinds.most_common())},
        "review": {"cycle": reviews[-1].stem[7:] if reviews else "", "verdicts": dict(verdicts.most_common())},
        "rotation": dict(rota.most_common()), "feeds": {"posts": sum(by_source.values()), "sources": dict(by_source.most_common()),
                                                        "failing": st.get("feeds_unhealthy") or {}},
        "held": len(list((work / "held").glob("*.json"))) if (work / "held").is_dir() else 0,
        "history": history(app),
    }


def payload(app):
    app = Path(app)
    actors = _json(app / "build" / "actors.json", [])
    forces = _json(app / "build" / "forces.json", [])
    g = graph(actors, app)
    rows = [{"n": a.get("common_name", ""), "c": a.get("country", ""), "g": _group(a.get("country")), "t": a.get("actor_type", ""),
             "s": a.get("status", ""), "sp": a.get("sponsor", ""), "f": a.get("first_seen", ""), "l": a.get("last_seen", ""),
             "u": a.get("updated", ""), "x": str(a.get("summary", ""))[:280]} for a in actors]
    return {
        "generated": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "counts": {"actors": len(actors), "forces": len(forces), "force_countries": len({f.get("country") for f in forces}),
                   "types": dict(Counter(a.get("actor_type") or "(blank)" for a in actors).most_common()),
                   "status": dict(Counter(a.get("status") or "(blank)" for a in actors).most_common())},
        "actors": rows, "geo": geo(actors, forces), "graph": g,
        "merged": _json(app / "build" / "merged.json", []), "pipeline": pipeline(app),
    }


def inputs(app):
    """Files whose change means the payload must be rebuilt."""
    app = Path(app)
    pats = ["build/actors.json", "build/forces.json", "build/merged.json", "CHANGELOG.md", "work/state.json", "work/checked.json",
            "work/retry", "work/ledger_*.json", "work/review_*.json", "work/logs/run_*.log", "data/add_20*_correlations.json"]
    return [q for p in pats for q in app.glob(p)]


def public_payload(app):
    """What the public page on kinryu.sh shows: the published rows in short form, the map and the links.
    Nothing about the pipeline's runs, costs or files leaves through here."""
    p = payload(app)
    hist = p["pipeline"]["history"]
    for row, a in zip(p["actors"], _json(Path(app) / "build" / "actors.json", [])):      # every other name, for the page's search
        names = [str(a.get(k) or "") for k in VENDORS + ["other_names", "mitre_id"]]
        row["k"] = "; ".join(n for n in names if n)
        row["o"] = countries.codes_of(a.get("country"))                 # origin and recorded targets as country codes,
        row["tg"] = sorted(set(countries.mentioned(a.get("target_regions"))) - set(row["o"]))      # for "who targets whom"
    return {"generated": p["generated"][:10], "published": hist[-1]["date"] if hist else "", "counts": p["counts"],
            "links": len(p["graph"]["edges"]), "actors": p["actors"], "geo": p["geo"], "graph": p["graph"],
            "history": hist}
