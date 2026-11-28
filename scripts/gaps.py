"""Gap report: MITRE ATT&CK groups and Microsoft names not yet in the actor data."""
import json, glob, re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
A = []
for f in sorted(glob.glob(str(ROOT / "data" / "*.json"))):
    if "taxo" in f or "refer" in f: continue
    for a in json.load(open(f)): a["_f"] = Path(f).stem; A.append(a)
def names(a):
    s = " , ".join(str(a.get(k, "")) for k in a if k not in ("links", "summary", "recent", "ttps", "operations", "tools", "target_sectors", "target_regions", "_f", "overlaps"))
    return s.lower()
N = [(a, names(a)) for a in A]
def find(term):
    pat = re.compile(r"(?<![\w])" + re.escape(term.lower()) + r"(?![\w])")
    return [a for a, n in N if pat.search(n)]
if sys.argv[1] == "mitre":
    d = json.load(open(ROOT / "source/mitre/enterprise-attack.json"))
    ids = " ".join(a["mitre_id"] for a in A)
    for o in d["objects"]:
        if o["type"] != "intrusion-set" or o.get("revoked") or o.get("x_mitre_deprecated"): continue
        gid = [r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack"][0]
        if gid in ids: continue
        al = o.get("aliases", [])
        hit = sorted({a["_f"] + ":" + a["common_name"] for x in al for a in find(x)})
        print(gid, "|", o["name"], "|", ", ".join(al[1:]), "|", "ROW:" + "; ".join(hit) if hit else "MISSING", "|", o.get("modified", "")[:10])
else:
    t = json.load(open(ROOT / "data/taxonomies.json"))
    blob = " ".join(n for _, n in N)
    for m in t["microsoft_renames"]:
        cur = m["current"]
        if not cur or cur.lower() in blob: continue
        cands = [x.strip() for x in ([m["previous"]] + m["other_names"].split(",")) if x.strip()]
        hit = sorted({a["_f"] + ":" + a["common_name"] for x in cands for a in find(x)})
        print(cur, "|", m["origin"], "|", ", ".join(cands), "|", "ROW:" + "; ".join(hit) if hit else "MISSING")
