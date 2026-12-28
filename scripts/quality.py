#!/usr/bin/env python3
"""Has this cycle made the sheet worse?

    python scripts/quality.py --new build/actors.json [--old work/baseline_YYYYMMDD.json] [--golden data/golden.json] [--json]

Two checks, no network:

1. Fixed facts (data/golden.json): a few dozen rows everyone knows, each with its country, a few names it must
   carry, its ATT&CK ID and the lowest confidence it may have. A cycle that breaks one of these has gone wrong
   whatever else it did.
2. Row by row against the sheet as last published: a cell that was filled and is now empty, a country that
   changed, a row that lost links, a confidence that went up with no new link.

Prints one summary line and, with --json, the findings. The pipeline's gate takes back this cycle's updates to the
rows named here, rebuilds and checks again (pipeline/run.py). Exit code is always 0 unless the input cannot be read.
"""
import argparse, json, re, sys
from pathlib import Path

NAME_FIELDS = ("common_name", "other_names", "microsoft", "crowdstrike", "mandiant", "gtig", "unit42", "secureworks", "proofpoint",
               "kaspersky", "eset", "symantec", "trendmicro", "recordedfuture", "talos")
KEEP = ("country", "actor_type", "sponsor", "confidence", "status", "first_seen", "summary", "target_sectors", "target_regions", "tools",
        "mitre_id", "microsoft", "crowdstrike", "mandiant", "gtig", "unit42", "secureworks", "proofpoint", "kaspersky", "eset",
        "symantec", "trendmicro", "recordedfuture", "talos")       # a cell here that was filled must not come back empty
RANK = {"Low": 0, "Medium": 1, "High": 2, "Confirmed": 3}
FILL = ("sponsor", "first_seen", "tools", "target_sectors", "target_regions", "mitre_id")


def low(s):
    return re.sub(r"\s+", " ", str(s or "")).strip().lower()


def names_of(a):
    return low(" ; ".join(str(a.get(k, "")) for k in NAME_FIELDS))


def has_name(a, name):
    return re.search(r"(?<![a-z0-9])" + re.escape(low(name)) + r"(?![a-z0-9])", names_of(a)) is not None


def golden(rows, facts):
    """Each fact names a row (by its common name, or any name it carries) and what must be true of it."""
    out = []
    for f in facts:
        hit = [a for a in rows if a["common_name"] == f["row"]] or [a for a in rows if has_name(a, f["row"])]
        if len(hit) != 1:
            out.append(dict(kind="golden", row=f["row"], what="no row carries this name" if not hit else f"{len(hit)} rows carry this name")); continue
        a = hit[0]
        if f.get("country") and a.get("country") != f["country"]:
            out.append(dict(kind="golden", row=a["common_name"], field="country", was=f["country"], now=a.get("country", "")))
        for n in f.get("names", []):
            if not has_name(a, n):
                out.append(dict(kind="golden", row=a["common_name"], field="names", was=n, now="not on the row"))
        if f.get("mitre") and f["mitre"] not in str(a.get("mitre_id", "")):
            out.append(dict(kind="golden", row=a["common_name"], field="mitre_id", was=f["mitre"], now=a.get("mitre_id", "")))
        if f.get("confidence") and RANK.get(a.get("confidence"), -1) < RANK[f["confidence"]]:
            out.append(dict(kind="golden", row=a["common_name"], field="confidence", was="at least " + f["confidence"], now=a.get("confidence", "")))
    return out


def compare(old, new, dead=()):
    """Rows in both: what got worse. `old` and `new` are lists of row dicts; `dead` is the links known to be gone,
    which a row may lose. A vendor name that moved to other_names has not been lost, and a row that was
    Unattributed may gain a country. A confidence that rose with no new link is listed as `watch` only."""
    dead = set(dead)
    o = {a["common_name"]: a for a in old}
    out = []
    for a in new:
        b = o.get(a["common_name"])
        if not b:
            continue
        n = a["common_name"]
        for k in KEEP:
            if low(b.get(k)) and not low(a.get(k)) and not (k in NAME_FIELDS and all(
                    has_name(dict(other_names=a.get("other_names", "")), x) for x in re.split(r"\s*[;,]\s*", re.sub(r"\s*\([^)]*\)", "", str(b[k]))) if x.strip())):
                out.append(dict(kind="emptied", row=n, field=k, was=str(b.get(k))[:120], now=""))
        if low(b.get("country")) and low(a.get("country")) and low(a["country"]) != low(b["country"]) and low(b["country"]) != "unattributed":
            out.append(dict(kind="country", row=n, field="country", was=b["country"], now=a["country"]))
        lb, la = set(b.get("links") or []), set(a.get("links") or [])
        if len(la) < len(lb - dead):
            out.append(dict(kind="links", row=n, field="links", was=str(len(lb)), now=str(len(la))))
        if RANK.get(a.get("confidence"), -1) > RANK.get(b.get("confidence"), 9) and not (la - lb):
            out.append(dict(kind="watch", row=n, field="confidence", was=b.get("confidence", ""), now=a.get("confidence", "")))
    return out


def metrics(rows):
    st = [a for a in rows if str(a.get("actor_type", "")).startswith("State") or a.get("actor_type") == "Private-sector offensive actor"]
    m = dict(rows=len(rows), state=len(st), links=sum(len(a.get("links") or []) for a in rows),
             single_link=sum(1 for a in rows if len(a.get("links") or []) == 1), no_link=sum(1 for a in rows if not a.get("links")))
    for k in FILL:
        m["state_no_" + k] = sum(1 for a in st if not low(a.get(k)))
    m["state_no_vendor_name"] = sum(1 for a in st if not any(low(a.get(k)) for k in NAME_FIELDS[2:]) and not low(a.get("mitre_id")))
    return m


def check(new, old=None, facts=None, dead=()):
    g = golden(new, facts or [])
    r = compare(old, new, dead) if old else []
    return dict(golden=g, regressions=r, metrics=metrics(new), before=metrics(old) if old else {})


def line(res):
    m, b = res["metrics"], res["before"]
    d = lambda k: (f" ({m[k] - b[k]:+d})" if b and m[k] != b.get(k, m[k]) else "")
    kinds = {}
    for x in res["regressions"]:
        kinds[x["kind"]] = kinds.get(x["kind"], 0) + 1
    return (f"quality: {len(res['golden'])} fixed fact(s) broken, {len(res['regressions'])} row regression(s)"
            + (" (" + ", ".join(f"{v} {k}" for k, v in sorted(kinds.items())) + ")" if kinds else "")
            + f"; state rows {m['state']}{d('state')}: no vendor name {m['state_no_vendor_name']}{d('state_no_vendor_name')}, "
              f"no first_seen {m['state_no_first_seen']}{d('state_no_first_seen')}, no tools {m['state_no_tools']}{d('state_no_tools')}, "
              f"no sponsor {m['state_no_sponsor']}{d('state_no_sponsor')}; rows on one link {m['single_link']}{d('single_link')}, "
              f"links {m['links']}{d('links')}")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--new", required=True); ap.add_argument("--old"); ap.add_argument("--golden"); ap.add_argument("--json", action="store_true")
    ar = ap.parse_args(argv)
    try:
        new = json.loads(Path(ar.new).read_text())
        old = json.loads(Path(ar.old).read_text()) if ar.old and Path(ar.old).exists() else None
        facts = json.loads(Path(ar.golden).read_text()) if ar.golden and Path(ar.golden).exists() else []
    except (OSError, ValueError) as e:
        print(f"quality: cannot read input: {e}"); return 2
    res = check(new, old, facts)
    if ar.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    print(line(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
