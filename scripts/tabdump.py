import sys, json, re
d = json.load(open(sys.argv[1])); out = sys.argv[2]
for name, rows in d.items():
    slug = re.sub(r'[^a-z0-9]+', '_', name.lower()).strip('_')
    hdr = None; lines = []
    for i, r in enumerate(rows, start=1):
        if hdr is None and r and r[0] and (str(r[0]).startswith("Common") or str(r[0]).startswith("Name 1") or str(r[0]).startswith("Country") or str(r[0])=="Source" or str(r[0]).startswith("Previous")):
            hdr = [str(h).replace("\n"," ").strip() if h else "" for h in r]; lines.append(f"HEADER (sheet row {i}): " + " | ".join(hdr)); continue
        if not any(r): continue
        lines.append(f"\n### {name}:{i}")
        for j, c in enumerate(r):
            if not c: continue
            h = hdr[j] if hdr and j < len(hdr) and hdr[j] else f"col{j+1}"
            lines.append(f"{h}: {c.strip()}")
    open(f"{out}/{slug}.txt", "w").write("\n".join(lines) + "\n")
    print(slug, len("\n".join(lines)))
