import json, re, sys
from pathlib import Path
D = Path("data")
files = ["china_a","china_b","china_new","russia_cis","korea_sea","iran","mena","south_asia","west_latam_africa","ecrime","unattributed"]
A = []
for f in files:
    p = D/f"{f}.json"
    if p.exists():
        for r in json.loads(p.read_text()): r["_f"] = f; A.append(r)
AL = ["microsoft","crowdstrike","mandiant","unit42","secureworks","proofpoint","kaspersky","eset","symantec","trendmicro","recordedfuture","talos","other_names"]
def toks(r, keys):
    out = set()
    for k in keys:
        for t in re.split(r"[,;/]| \(|\)", str(r.get(k,""))):
            t = re.sub(r"\s+"," ",t).strip().lower()
            if len(t) >= 5 and t not in ("formerly","legacy","reported","possibly"): out.add(t)
    return out
cmd = sys.argv[1]
if cmd == "merged":
    for r in A:
        if r.get("status") == "Merged": print(r["_f"], "|", r["common_name"], "|", r["orig_ref"], "|", r["overlaps"][:150])
if cmd == "alias":
    names = {}
    for r in A: names.setdefault(r["common_name"].strip().lower(), []).append(r)
    seen = set()
    for r in A:
        for t in toks(r, AL):
            for o in names.get(t, []):
                if o is r: continue
                key = tuple(sorted([r["common_name"], o["common_name"]]))
                if key in seen: continue
                seen.add(key)
                print(f'{r["_f"]}:{r["common_name"]} [{r["status"]},{r["orig_ref"][:25]}]  lists as alias -> {o["_f"]}:{o["common_name"]} [{o["status"]},{o["orig_ref"][:25]}]')
if cmd == "find":
    for q in sys.argv[2:]:
        hits = [f'{r["_f"]}:{r["common_name"]}' for r in A if q.lower() in json.dumps({k:r.get(k) for k in AL+["common_name"]}).lower()]
        print(q, "->", hits[:6] or "NONE")
if cmd == "countries":
    from collections import Counter
    for c, n in sorted(Counter((r["country"], ) for r in A).items()): print(n, c[0])
if cmd == "show":
    for r in A:
        if r["common_name"].lower() in [x.lower() for x in sys.argv[2:]]:
            print(json.dumps({k:v for k,v in r.items() if v}, indent=1, ensure_ascii=False)[:2500]); print("-----")
