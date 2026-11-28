import sys, json
d = json.load(open(sys.argv[1]))
for name in sys.argv[2:]:
    rows = d[name]
    print("=====", name)
    hdr = None
    for i, r in enumerate(rows):
        if r and r[0] and r[0].startswith("Common"):
            hdr = r; print("HDR:", " | ".join(str(h).replace("\n"," ") for h in r if h and not str(h).startswith("Link"))); continue
        if hdr is None:
            print(i, " | ".join(str(c).replace("\n"," / ")[:300] for c in r if c)); continue
        parts = []
        nlinks = 0
        for h, c in zip(hdr + [None]*(len(r)-len(hdr)), r):
            if not c: continue
            if h and str(h).strip().startswith("Link") or (h is None and "http" in c): nlinks += 1; continue
            parts.append(c.replace("\n"," / ")[:260])
        print(i, " | ".join(parts), f"[{nlinks}L]")
