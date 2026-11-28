import sys, json, openpyxl
wb = openpyxl.load_workbook(sys.argv[1])
out = {}
for ws in wb.worksheets:
    rows = []
    for r in ws.iter_rows():
        vals = []
        for c in r:
            v = c.value
            if v is None: vals.append(None); continue
            v = str(v)
            if c.hyperlink and c.hyperlink.target and c.hyperlink.target not in v:
                v = v + " <" + c.hyperlink.target + ">"
            vals.append(v)
        while vals and vals[-1] is None: vals.pop()
        rows.append(vals)
    while rows and not rows[-1]: rows.pop()
    out[ws.title] = rows
json.dump(out, open(sys.argv[2], "w"), ensure_ascii=False, indent=0)
for k, v in out.items():
    print(k, len(v), max((len(r) for r in v), default=0), sum(len(c) for r in v for c in r if c))
