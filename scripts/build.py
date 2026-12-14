#!/usr/bin/env python3
"""Assemble data/*.json into APT_Groups_and_Operations_V2.xlsx (one tab per country)."""
import json, re, sys, datetime
from pathlib import Path
from collections import defaultdict, Counter
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter
import fixups, forces

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
ACTOR_FILES = ["china_a", "china_b", "china_new", "russia_cis", "korea_sea", "iran", "mena",
               "south_asia", "west_latam_africa", "ecrime", "unattributed"]
ACTOR_FILES += sorted(p.stem for p in (Path(__file__).resolve().parent.parent / "data").glob("add_*.json") if not p.stem.endswith(("_updates", "_forces", "_correlations")))
ORIG_ACTOR_TABS = ["China", "Russia", "North Korea", "Iran", "Israel", "NATO", "Middle East", "Others", "Unknown"]
import datetime
from openpyxl.worksheet.hyperlink import Hyperlink
TODAY = datetime.date.today().isoformat()
MAX_LINKS = 8
PRIVATE = "Private-sector offensive actor"

COLS = [  # (header, key, width, wrap) - four blocks, left to right: who, what they do, what vendors call them, housekeeping
    ("Common Name", "common_name", 26, True),
    ("Type", "actor_type", 16, True),
    ("Sponsor / Unit (assessed)", "sponsor", 28, True),
    ("Attribution confidence", "confidence", 22, True),
    ("Status", "status", 10, False),
    ("First seen", "first_seen", 7, False),
    ("Last seen", "last_seen", 7, False),
    ("Summary", "summary", 55, True),
    ("Latest (newest first)", "recent", 70, True),
    ("Target sectors", "target_sectors", 32, True),
    ("Target regions", "target_regions", 28, True),
    ("Toolset / malware", "tools", 40, True),
    ("Modus operandi", "ttps", 45, True),
    ("Operations / incidents", "operations", 45, True),
    ("Overlaps / related", "overlaps", 34, True),
    ("Microsoft", "microsoft", 18, True),
    ("CrowdStrike", "crowdstrike", 18, True),
    ("Mandiant / Google (legacy)", "mandiant", 16, True),
    ("Google GTIG (2026 name)", "gtig", 16, True),
    ("Palo Alto Unit 42", "unit42", 16, True),
    ("Secureworks / Sophos", "secureworks", 16, True),
    ("Proofpoint", "proofpoint", 12, True),
    ("Kaspersky", "kaspersky", 15, True),
    ("ESET", "eset", 15, True),
    ("Symantec", "symantec", 14, True),
    ("Trend Micro", "trendmicro", 15, True),
    ("Recorded Future", "recordedfuture", 15, True),
    ("Cisco Talos", "talos", 13, True),
    ("Other names", "other_names", 36, True),
    ("MITRE ATT&CK", "mitre_id", 9, False),
    ("Curation notes (how the community sheet filed it)", "notes", 40, True),
]
TAIL = [("Row last updated", "updated", 11, False)]      # after the source links, with the original-sheet reference
COUNTRY_COL = ("Country (operator base)", "country", 18, False)
# header colour per block, so the eye can find where one block ends
WHO, WHAT, NAMES, REF = "1F2937", "1E3A5F", "14532D", "4B5563"
BLOCK = {"common_name": WHO, "country": WHO, "actor_type": WHO, "sponsor": WHO, "confidence": WHO, "status": WHO,
         "first_seen": WHO, "last_seen": WHO, "summary": WHAT, "recent": WHAT, "target_sectors": WHAT, "target_regions": WHAT,
         "tools": WHAT, "operations": WHAT, "ttps": WHAT, "overlaps": WHAT, "other_names": NAMES, "mitre_id": NAMES}
ROW_HEIGHT = 84          # fixed, so one long cell cannot make a row a screen tall; click a cell to read all of it
POS = {}                 # common name -> (sheet title, row), for the Index links


def fmt_recent(text):
    """One dated item per line, newest first."""
    if not text:
        return text
    parts = re.split(r"(?<![\d-])(?=(?:Late |Early |Mid-)?20\d\d(?:-\d\d){0,2}(?: \([^)]{0,20}\))?:)", text)
    items = [x.strip(" ;") for x in parts if x.strip(" ;")]
    if len(items) < 2:
        return text
    def key(x):
        m = re.search(r"20\d\d(?:-\d\d){0,2}", x[:24])
        return m.group(0) if m and x[:24].find(m.group(0)) < 8 else ""
    dated = sorted([x for x in items if key(x)], key=key, reverse=True)
    return "\n".join(dated + [x for x in items if not key(x)])


def link_label(url):
    h = re.sub(r"^https?://(www\.)?", "", url).split("/")[0]
    return h[:28]
KEYS = [c[1] for c in COLS + TAIL] + ["country", "links", "orig_ref"]
VENDOR_KEYS = ["microsoft", "crowdstrike", "mandiant", "gtig", "unit42", "secureworks", "proofpoint", "kaspersky",
               "eset", "symantec", "trendmicro", "recordedfuture", "talos"]

HDR_FILL = PatternFill("solid", fgColor="1F2937")
HDR_FONT = Font(bold=True, color="FFFFFF", size=10)
TITLE_FONT = Font(bold=True, size=14)
BODY_FONT = Font(size=10)
LINK_FONT = Font(size=10, color="1155CC", underline="single")
THIN = Side(style="thin", color="D1D5DB")
BORDER = Border(bottom=THIN, right=THIN)
STATUS_FILL = {"Active": "D1FAE5", "Dormant": "FEF3C7", "Historic": "E5E7EB", "Merged": "DBEAFE"}
CONF_FILL = {"Confirmed": "BBF7D0", "High": "D9F99D", "Medium": "FEF08A", "Low": "FED7AA", "Not attributed": "E5E7EB"}
CONF_LABEL = {"Confirmed": "Confirmed (government)", "High": "High (several sources)", "Medium": "Medium (partly corroborated)",
              "Low": "Low (single source)", "Not attributed": "Not attributed"}


def conf_of(a):
    """The column grades the attribution to a country. A row with no country has nothing to grade."""
    return "Not attributed" if a["country"] == "Unattributed" else a["confidence"]
TYPE_FILL = {"eCrime": "FCE7F3", "Hacktivist": "E0E7FF", "Hacktivist persona (state-linked)": "E0E7FF",
             "Private-sector offensive actor": "FAE8FF"}
ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

COUNTRY_FIX = {"usa": "United States", "us": "United States", "united states of america": "United States",
               "uk": "United Kingdom", "dprk": "North Korea", "prc": "China", "gaza": "Palestine",
               "palestinian territories": "Palestine", "russian federation": "Russia", "türkiye": "Turkey",
               "turkiye": "Turkey", "uae": "United Arab Emirates", "unknown": "Unattributed", "": "Unattributed",
               "republic of korea": "South Korea"}
PRIORITY = ["China", "Russia", "North Korea", "Iran"]


def clean(v):
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        v = ", ".join(str(x) for x in v if x)
    v = ILLEGAL.sub(" ", str(v)).replace("\r", " ").replace("\n", " ").strip()
    if v.startswith("="):
        v = "'" + v
    return v


def norm_country(c):
    c = clean(c)
    return COUNTRY_FIX.get(c.lower(), c)


def load_actors():
    actors, problems = [], []
    for f in ACTOR_FILES:
        p = DATA / f"{f}.json"
        if not p.exists():
            problems.append(f"MISSING FILE {p.name}")
            continue
        rows = json.loads(p.read_text())
        for i, r in enumerate(rows):
            extra = set(r) - set(KEYS)
            if extra:
                problems.append(f"{f}[{i}] extra keys {sorted(extra)}")
            a = {k: clean(r.get(k, "")) for k in KEYS if k != "links"}
            links = r.get("links") or []
            if isinstance(links, str):
                links = re.split(r"[\s,]+", links)
            a["links"] = [l.strip() for l in links if isinstance(l, str) and l.strip().startswith("http")][:MAX_LINKS]
            a["country"] = norm_country(a["country"])
            a["_file"] = f
            if not a["common_name"]:
                problems.append(f"{f}[{i}] no common_name")
                continue
            actors.append(a)
    return actors, problems


def coverage(actors):
    orig = json.loads((ROOT / "source" / "original.json").read_text())
    claimed = Counter()
    for a in actors:
        for tab, row in re.findall(r"([A-Za-z ]+?)\s*:\s*(\d+)", a["orig_ref"]):
            claimed[(tab.strip().lower(), int(row))] += 1
    missing = []
    total = 0
    for tab in ORIG_ACTOR_TABS:
        rows = orig[tab]
        for i, r in enumerate(rows, start=1):
            if i <= 2 or not any(r):
                continue
            total += 1
            if claimed[(tab.lower(), i)] == 0:
                missing.append(f"{tab}:{i}  {(r[0] or '?')[:40]} | {' | '.join(str(c)[:25] for c in r[1:4] if c)}")
    return total, missing


def sheet_title(name, used):
    t = re.sub(r"[\[\]\*\?/\\:]", "-", name)[:31]
    base, n = t, 2
    while t.lower() in used:
        t = f"{base[:28]} {n}"; n += 1
    used.add(t.lower())
    return t


def write_actor_sheet(wb, title, heading, rows, used, lead_country=False):
    ws = wb.create_sheet(sheet_title(title, used))
    cols = COLS[:1] + ([COUNTRY_COL] if lead_country else []) + COLS[1:]      # the name is always column A
    nlinks = max((len(r["links"]) for r in rows), default=0)
    # (header, key, width, wrap, header colour); a source column's key is its position in the row's link list
    layout = ([c + (BLOCK.get(c[1], NAMES if c[1] in VENDOR_KEYS else REF),) for c in cols]
              + [(f"Source {n + 1}", n, 20, False, REF) for n in range(nlinks)]
              + [c + (REF,) for c in TAIL] + [("Original sheet ref", "orig_ref", 16, False, REF)])
    ws.cell(1, 1, heading).font = TITLE_FONT
    ws.cell(1, 4, f"{len(rows)} actors - updated {TODAY}").font = Font(italic=True, size=10, color="6B7280")
    for j, (h, k, w, wrap, block) in enumerate(layout, start=1):
        c = ws.cell(2, j, h); c.fill = PatternFill("solid", fgColor=block); c.font = HDR_FONT
        c.alignment = Alignment(vertical="center", wrap_text=True)
        ws.column_dimensions[get_column_letter(j)].width = w
    ws.row_dimensions[2].height = 30
    for i, r in enumerate(rows, start=3):
        for j, (h, k, w, wrap, block) in enumerate(layout, start=1):
            if isinstance(k, int):                       # source link
                if k >= len(r["links"]):
                    continue
                c = ws.cell(i, j, link_label(r["links"][k]))
                try:
                    c.hyperlink = r["links"][k]
                except Exception:
                    pass
                c.font = LINK_FONT; c.alignment = Alignment(vertical="top"); c.border = BORDER
                continue
            v = fmt_recent(r[k]) if k == "recent" else r[k]
            raw = conf_of(r) if k == "confidence" else None
            if raw:
                v = CONF_LABEL[raw]
            c = ws.cell(i, j, v if v else None)
            c.alignment = Alignment(vertical="top", wrap_text=wrap)
            if k in ("updated", "orig_ref"):
                c.font = Font(size=9, color="6B7280")
                continue
            c.font = Font(size=10, bold=True) if k == "common_name" else BODY_FONT
            c.border = BORDER
            if k == "status" and v in STATUS_FILL:
                c.fill = PatternFill("solid", fgColor=STATUS_FILL[v])
            elif k == "confidence" and raw in CONF_FILL:
                c.fill = PatternFill("solid", fgColor=CONF_FILL[raw])
            elif k == "actor_type" and v in TYPE_FILL:
                c.fill = PatternFill("solid", fgColor=TYPE_FILL[v])
            elif k == "mitre_id" and re.fullmatch(r"G\d{4}", v or ""):
                c.hyperlink = f"https://attack.mitre.org/groups/{v}/"; c.font = LINK_FONT
        ws.row_dimensions[i].height = ROW_HEIGHT
        POS[r["common_name"]] = (ws.title, i)
    ws.freeze_panes = "B3"
    ws.auto_filter.ref = f"A2:{get_column_letter(len(layout))}{max(2, len(rows) + 2)}"
    return ws


def simple_sheet(wb, title, heading, headers, rows, widths, used, link_cols=()):
    ws = wb.create_sheet(sheet_title(title, used))
    ws.cell(1, 1, heading).font = TITLE_FONT
    for j, h in enumerate(headers, start=1):
        c = ws.cell(2, j, h); c.fill = HDR_FILL; c.font = HDR_FONT
        c.alignment = Alignment(vertical="center", wrap_text=True)
    for i, r in enumerate(rows, start=3):
        for j, v in enumerate(r, start=1):
            v = clean(v)
            c = ws.cell(i, j, v if v else None)
            c.font = BODY_FONT; c.alignment = Alignment(vertical="top", wrap_text=True); c.border = BORDER
            if (j - 1) in link_cols and v.startswith("http"):
                try:
                    c.hyperlink = v
                except Exception:
                    pass
                c.font = LINK_FONT; c.alignment = Alignment(vertical="top")
    for j, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(j)].width = w
    ws.freeze_panes = "A3"
    if rows:
        ws.auto_filter.ref = f"A2:{get_column_letter(len(headers))}{len(rows) + 2}"
    return ws


def all_names(a):
    parts = [a[k] for k in VENDOR_KEYS if a[k]] + ([a["other_names"]] if a["other_names"] else [])
    return ", ".join(parts)


def split_names(text):
    """Split an alias cell on commas and semicolons, but not inside brackets: 'Red Apollo (PwC), CVNX' -> 2 names."""
    out, cur, depth = [], "", 0
    for ch in text:
        depth += (ch in "([") - (ch in ")]")
        if ch in ",;" and depth <= 0:
            out.append(cur); cur = ""; depth = 0
        else:
            cur += ch
    return [x.strip() for x in out + [cur] if x.strip()]


NAME_SOURCES = [("common_name", "Common name")] + [(c[1], c[0]) for c in COLS if c[1] in VENDOR_KEYS] + \
               [("other_names", ""), ("mitre_id", "MITRE ATT&CK")]


def index_names(a):
    """Every name an actor is known by, as [name, who uses it], the common name first and no name twice."""
    seen = {}
    for key, label in NAME_SOURCES:
        for n in ([a[key]] if key == "common_name" else split_names(a[key])):
            k = re.sub(r"\W", "", n.lower())
            if not k:
                continue
            if k not in seen:
                seen[k] = [n, []]
            if label and label not in seen[k][1]:
                seen[k][1].append(label)
    return [[n, ", ".join(by)] for n, by in seen.values()]


def main():
    actors, problems = load_actors()
    fixlog = fixups.apply(actors, [k for k in KEYS if k != 'links'])
    # Per-row "last updated": the date a row's content last changed, kept across builds in data/row_dates.json.
    import hashlib
    dpath = DATA / "row_dates.json"
    dates = json.loads(dpath.read_text()) if dpath.exists() else {}
    for a in actors:
        body = json.dumps({k: v for k, v in sorted(a.items()) if k not in ("updated", "_file") and not (k == "notes" and not v)}, ensure_ascii=False, sort_keys=True)
        h = hashlib.sha256(body.encode()).hexdigest()[:16]
        d = dates.get(a["common_name"])
        if not d or d["hash"] != h:
            d = dates[a["common_name"]] = {"hash": h, "date": TODAY, "added": (d or {}).get("added", TODAY)}
        a["updated"] = d["date"]
    dpath.write_text(json.dumps({k: dates[k] for k in sorted(dates)}, ensure_ascii=False, indent=0))
    total, missing = coverage(actors)
    dup = [n for n, c in Counter(a["common_name"].lower() for a in actors).items() if c > 1]

    # Focus is state-sponsored activity: country tabs hold state, contractor, state-aligned, state-linked
    # persona and unknown-sponsor espionage rows. Private-sector offensive actors (spyware vendors, hack-for-hire
    # firms, exploit brokers) have their own tab: they sell to many states. Criminal and independent hacktivist
    # groups are kept, but in two tabs at the back.
    ecrime = [a for a in actors if a["actor_type"] == "eCrime"]
    hackt = [a for a in actors if a["actor_type"] == "Hacktivist"]
    private = [a for a in actors if a["actor_type"] == PRIVATE]
    rest = [a for a in actors if a["actor_type"] not in ("eCrime", "Hacktivist", PRIVATE)]
    by_country = defaultdict(list)
    for a in rest:
        by_country[a["country"]].append(a)
    unattr = by_country.pop("Unattributed", [])
    order = sorted(by_country, key=lambda c: (-len(by_country[c]), c))     # biggest country first
    status_rank = {"Active": 0, "Dormant": 1, "Merged": 2, "Historic": 3}
    sk = lambda a: (status_rank.get(a["status"], 4), a["common_name"].lower())

    wb = Workbook(); wb.remove(wb.active); used = set()

    # README
    ws = rws = wb.create_sheet(sheet_title("README", used))
    ws.column_dimensions["A"].width = 24; ws.column_dimensions["B"].width = 118
    n_active = sum(1 for a in actors if a["status"] == "Active")
    readme = [  # (topic, comment, url) - laid out like the original sheet's README: short topics, short comments
        ("APT Groups and Operations V2", None, None),
        ("Topic", "Comment", None),
        ("Motive", "Security vendors use different names for the same threat actors. This sheet maps the names to each other, "
                   "says who is believed to be behind each group and notes what it did recently.\n"
                   "V2 of the 'APT Groups and Operations' sheet, rebuilt and kept current by Kinryu Labs.", None),
        ("Search", "Use the Index tab. It has one line for every name and alias, A to Z. Ctrl+F / Command+F finds the name; "
                   "click it to jump to the group's row. Common names are in bold.", None),
        ("Columns", "Every actor tab has the same columns, in four blocks (the header colour changes with the block)\n"
                    "- Who: name, type, sponsor, attribution confidence, status, first and last seen\n"
                    "- What: summary, latest news, targets, tools, modus operandi, operations, overlaps\n"
                    "- Names: one column per vendor, then other names and the MITRE ATT&CK group\n"
                    "- Reference: curation notes, source links, date the row last changed, row in the original sheet", None),
        ("Hints", "- Each country has its own tab, biggest first\n"
                  "- A group is listed under the country it is attributed to, not the one it attacks\n"
                  "- 'Unattributed' is used for groups with no attribution\n"
                  "- 'Cyber forces' lists each country's military and intelligence cyber organisations. Having a cyber force is not "
                  "an attribution: a country gets a tab only when a source ties a group to it\n"
                  "- 'Offensive vendors' is xorl's list of zero-day and spyware companies: name, country, status\n"
                  "- 'Private sector' has full rows for the spyware vendors, hack-for-hire firms and exploit brokers with public reporting\n"
                  "- 'Hacktivists' and 'eCrime' are kept for name lookups; the focus is state-sponsored actors\n"
                  "- Hacktivist fronts run by a state are in that country's tab\n"
                  "- Tabs starting with '_' are reference tables\n"
                  "- Rows have a fixed height, click a cell to read all of it\n"
                  "- 'Curation notes' says how V2 changed a row of the original sheet", None),
        ("Confidence", "How well the attribution is corroborated, not how likely it is to be true\n"
                       "- Confirmed: named by a government (indictment, sanctions, advisory, official report). "
                       "Any government counts and the row says which. Accused, not proven\n"
                       "- High: several vendors, independently\n"
                       "- Medium: partly corroborated\n"
                       "- Low: single source, or disputed\n"
                       "- Not attributed: no country established", None),
        ("Status", "- Active: reported on since 2024\n"
                   "- Dormant: last reported 2021-2023\n"
                   "- Historic: older, or disbanded\n"
                   "- Merged: tracked under another row", None),
        ("Disclaimer", "Attribution is a very complex issue. This list maps together the findings of different vendors and is not a reliable source "
                       "on its own. Vendors disagree, and groups change their toolsets or share them with other groups. "
                       "Information published here may be wrong or quickly outdated. Check the linked sources.", None),
        ("Known Issues", "- Two names in one row mean the clusters overlap, not that they are identical\n"
                         "- Umbrella terms (Lazarus, Winnti) have their own rows next to their sub-groups\n"
                         "- Some rows are thin: a vendor name and little else\n"
                         "- Items marked '(unverified)' could not be checked against a source\n"
                         "- Some links are dead, mostly old FireEye and Kaspersky URLs from the original\n"
                         "- Coverage is deepest for China, Russia, Iran and North Korea", None),
        ("Support", "Corrections and additions: contact@kinryu.sh. Send the row name, what is wrong and a link that supports the fix.", None),
        ("Updates", f"Every two weeks. Last update: {TODAY}. 'Row last updated' shows when a row last changed.", None),
        ("Content", f"{len(actors)} actors ({n_active} active), {len(order)} country tabs", None),
        ("Data", "https://github.com/kinryulabs/APT-Groups-and-Operations (Excel file, JSON, changelog)",
         "https://github.com/kinryulabs/APT-Groups-and-Operations"),
        ("First Release", "2015-12-26 (original sheet), 2026-11 (V2)", None),
        ("License", "CC Creative Commons - Attribution 4.0 International (CC BY 4.0)\nhttps://creativecommons.org/licenses/by/4.0/", None),
        ("Original sheet", "https://docs.google.com/spreadsheets/d/1H9_xaxQHpWaa4O_Son4Gx0YOIzlcBWMsdvePFX68EKU/",
         "https://docs.google.com/spreadsheets/d/1H9_xaxQHpWaa4O_Son4Gx0YOIzlcBWMsdvePFX68EKU/"),
    ]
    for i, (k, v, url) in enumerate(readme, start=1):
        a = ws.cell(i, 1, k or None); a.font = TITLE_FONT if i == 1 else Font(bold=True, size=10)
        a.alignment = Alignment(vertical="top")
        if v:
            b = ws.cell(i, 2, v); b.font = LINK_FONT if url else BODY_FONT; b.alignment = Alignment(vertical="top", wrap_text=True)
            if url:
                b.hyperlink = url
            if i == 2:
                a.fill = b.fill = HDR_FILL; a.font = b.font = HDR_FONT
    r0 = len(readme) + 2
    ws.cell(r0, 1, "All tabs").font = Font(bold=True, size=11)
    for j, h in enumerate(["Tab", "What is in it"], start=1):
        c = ws.cell(r0 + 1, j, h); c.fill = HDR_FILL; c.font = HDR_FONT
    def count(rows):
        return f"{len(rows)} actor{'s' if len(rows) != 1 else ''}, {sum(1 for a in rows if a['status'] == 'Active')} active"
    tab_rows = ([("Index", f"Every name and alias of all {len(actors)} actors, one line per name, linked to the group's row")]
                + [(c, count(by_country[c])) for c in order]
                + [("Unattributed", count(unattr)), ("Cyber forces", "Military and intelligence cyber organisations by country, with sources"),
                   ("Offensive vendors", "Zero-day and spyware companies (xorl's inventory)"), ("Private sector", count(private)),
                   ("Hacktivists", count(hackt)), ("eCrime", count(ecrime))])
    tab_cells = []
    for i, (name, what) in enumerate(tab_rows, start=r0 + 2):
        ws.cell(i, 1, name).font = LINK_FONT
        tab_cells.append((i, name))
        ws.cell(i, 2, what).font = BODY_FONT
    c0 = r0 + 2 + len(tab_rows) + 1
    ws.cell(c0, 1, "Contributors").font = Font(bold=True, size=11)
    for k, (who, names) in enumerate([
        ("V2", "Kinryu Labs"),
        ("Original sheet", "Florian Roth (@cyb3rops), Pasquale Stirparo (@pstirparo), David Bizeul (@davidbizeul), Brian Bell, Ziv Chang (@Gasgas4Ggyy), "
                           "Joel Esler (@joelesler), Kristopher Bleich (@kc0iqx_bleich), Maite Moreno (@mmorenog), Monnappa K A (@monnappa22), "
                           "J. Capmany (@theweeZ), Paul Hutchinson (@AllAboutAPT), Boris Ivanov (@BlackCaesar1973), Andre Gironda (@andregironda), "
                           "Devon Ackerman (@aboutdfir), Carlos Fragoso (@cfragoso), Eyal Sela (@eyalsela), Florian Egloff (@egflo), "
                           "Ohad Zaidenberg (@ohad_mz), Gary Warner (@GarWarner), Efi Pecani (@Excited_Efi), and everyone who left comments on cells."),
    ], start=c0 + 1):
        ws.cell(k, 1, who).font = Font(bold=True, size=10); ws.cell(k, 1).alignment = Alignment(vertical="top")
        c = ws.cell(k, 2, names); c.font = BODY_FONT; c.alignment = Alignment(vertical="top", wrap_text=True)

    # Index: one line per name, so a search for any alias lands on a link to the group's row
    tab_of = lambda a: {"eCrime": "eCrime", "Hacktivist": "Hacktivists", PRIVATE: "Private sector"}.get(a["actor_type"], a["country"])
    funits, fproblems = forces.load(DATA)
    problems += fproblems
    # a unit is findable in the Index like a group; it opens its line in the Cyber forces tab
    fidx = [dict(common_name=u["unit"], country=u["country"], actor_type="State cyber force (organisation)", status="", last_seen="",
                 sponsor=u["parent"], _force=True, _names=[u["unit"]] + split_names(u["native_name"])) for u in funits]
    idx = sorted([(n, by, a) for a in actors for n, by in index_names(a)] + [(n, "", f) for f in fidx for n in f["_names"]],
                 key=lambda x: (re.sub(r"^\W+", "", x[0]).lower(), x[2]["common_name"].lower()))
    idx_rows = [[n, a["common_name"], by, "Cyber forces" if a.get("_force") else tab_of(a), a["country"], a["actor_type"],
                 "" if a.get("_force") else CONF_LABEL[conf_of(a)], a["status"], a["last_seen"], a["sponsor"]] for n, by, a in idx]
    iws = simple_sheet(wb, "Index", f"Index - {len(idx)} names for {len(actors)} actors and {len(funits)} state cyber forces. Ctrl+F for any name, click it to open the group's row.",
                       ["Name", "Group (row it opens)", "Name used by", "Tab", "Country", "Type", "Attribution confidence", "Status",
                        "Last seen", "Sponsor / Unit (assessed)"], idx_rows, [38, 30, 26, 16, 18, 22, 24, 10, 8, 60], used)
    for i, (n, by, a) in enumerate(idx, start=3):
        if a["status"] in STATUS_FILL:
            iws.cell(i, 8).fill = PatternFill("solid", fgColor=STATUS_FILL[a["status"]])
        if not a.get("_force"):
            iws.cell(i, 7).fill = PatternFill("solid", fgColor=CONF_FILL[conf_of(a)])
        for j in range(1, 11):
            iws.cell(i, j).alignment = Alignment(vertical="top")
    iws.freeze_panes = "B3"

    for c in order:
        write_actor_sheet(wb, c, c, sorted(by_country[c], key=sk), used)
    write_actor_sheet(wb, "Unattributed", "Unattributed espionage actors (no credible country)", sorted(unattr, key=sk), used)
    write_actor_sheet(wb, "Private sector", "Private-sector offensive actors: spyware vendors, hack-for-hire firms and exploit brokers, by home country",
                      sorted(private, key=lambda a: (a["country"], sk(a))), used, lead_country=True)
    write_actor_sheet(wb, "Hacktivists", "Hacktivist groups with no established state link (not the focus of this sheet)", sorted(hackt, key=sk), used, lead_country=True)
    write_actor_sheet(wb, "eCrime", "eCrime and ransomware (financially motivated, not the focus of this sheet)", sorted(ecrime, key=sk), used, lead_country=True)
    # Cyber forces: organisations, not groups. One line per unit, with what this workbook holds for the country.
    state_rows = Counter(a["country"] for a in rest)
    MAND_FILL = {"Offensive declared": "FECACA", "Defensive (stated)": "DBEAFE", "Not stated": "E5E7EB"}
    def held(c):
        n = state_rows.get(c, 0)
        return f"{n} group{'s' if n != 1 else ''} in the {c} tab" if n else "No publicly attributed group"
    nfl = max((len(u["links"]) for u in funits), default=0)
    fpos = {}                                              # unit -> its row; kept apart from POS, a unit can share a group's name
    fws = simple_sheet(wb, "Cyber forces", f"State cyber forces ({len(funits)} units, {len({u['country'] for u in funits})} countries) - military and "
                       "intelligence organisations with a cyber mission. A unit listed here is not a threat group: see the last column.",
                       ["Country", "Unit", "Native name", "Part of", "Kind", "Est.", "Offensive mandate", "What is publicly stated",
                        "Groups attributed to this country"] + [f"Source {i + 1}" for i in range(nfl)],
                       [[u["country"], u["unit"], u["native_name"], u["parent"], u["kind"], u["established"], u["mandate"],
                         u["summary"] + ("" if u["verified"] else " (unverified)"), held(u["country"])] + [link_label(l) for l in u["links"]]
                        for u in funits], [18, 38, 30, 34, 13, 6, 18, 80, 30] + [22] * nfl, used)
    for i, u in enumerate(funits, start=3):
        fws.cell(i, 2).font = Font(size=10, bold=True)
        fws.cell(i, 7).fill = PatternFill("solid", fgColor=MAND_FILL[u["mandate"]])
        if u["country"] in wb.sheetnames:
            for j in (1, 9):
                c = fws.cell(i, j); c.hyperlink = Hyperlink(ref=c.coordinate, location=f"'{u['country']}'!A1", display=str(c.value)); c.font = LINK_FONT
        for n, l in enumerate(u["links"]):
            c = fws.cell(i, 10 + n)
            try:
                c.hyperlink = l
            except Exception:
                pass
            c.font = LINK_FONT; c.alignment = Alignment(vertical="top")
        fpos[u["unit"]] = i
    fws.freeze_panes = "C3"
    # internal links: Index name -> its row; README tab list -> tab
    for i, (n, by, a) in enumerate(idx, start=3):
        if a.get("_force") or a["common_name"] in POS:           # a unit's link lands on its name, column B of Cyber forces
            t, r, col = (fws.title, fpos[a["common_name"]], "B") if a.get("_force") else POS[a["common_name"]] + ("A",)
            c = iws.cell(i, 1); c.hyperlink = Hyperlink(ref=c.coordinate, location=f"'{t}'!{col}{r}", display=str(c.value))
            c.font = Font(size=10, bold=(n == a["common_name"]), color="1155CC", underline="single")
    for i, name in tab_cells:
        if name in wb.sheetnames:
            rws.cell(i, 1).hyperlink = Hyperlink(ref=rws.cell(i, 1).coordinate, location=f"'{name}'!A1", display=name)

    # reference tabs
    tp = DATA / "taxonomies.json"
    if tp.exists():
        t = json.loads(tp.read_text())
        v = t.get("vendors", [])
        simple_sheet(wb, "_Naming schemes", "Vendor naming schemes", ["Vendor", "Scheme", "Generic / temporary clusters", "Notes", "Source"],
                     [[x.get("vendor"), x.get("scheme"), x.get("generic_or_temp"), x.get("notes"), x.get("source_url")] for x in v],
                     [24, 45, 28, 70, 50], used, link_cols=(4,))
        m = t.get("matrix", [])
        if m:
            vend = []
            for row in m:
                for k in row:
                    if k != "selector" and k not in vend:
                        vend.append(k)
            simple_sheet(wb, "_Naming matrix", "Naming matrix - country / motivation by vendor", ["Country / selector"] + vend,
                         [[row.get("selector")] + [row.get(k, "") for k in vend] for row in m], [24] + [18] * len(vend), used)
        mr = t.get("microsoft_renames", [])
        if mr:
            simple_sheet(wb, "_Microsoft names", "Microsoft threat actor names - previous to current", ["Previous name", "Current name", "Origin / threat", "Other names"],
                         [[x.get("previous"), x.get("current"), x.get("origin"), x.get("other_names")] for x in mr], [26, 26, 30, 70], used)
    rp = DATA / "reference.json"
    if rp.exists():
        t = json.loads(rp.read_text())
        mal = t.get("malware", [])
        if mal:
            nl = min(4, max((len(x.get("links") or []) for x in mal), default=0))
            simple_sheet(wb, "_Malware", "Malware / tool families and aliases", ["Name", "Aliases", "Family / type", "Used by", "Comment"] + [f"Link {i+1}" for i in range(nl)],
                         [[(x.get("names") or [""])[0], ", ".join((x.get("names") or [])[1:]), x.get("family"), x.get("used_by"), x.get("comment")]
                          + ((x.get("links") or []) + [""] * nl)[:nl] for x in mal], [24, 50, 26, 40, 60] + [30] * nl, used, link_cols=tuple(range(5, 5 + nl)))
        src = t.get("sources", [])
        if src:
            simple_sheet(wb, "_Sources", "Sources and standing references", ["Source", "URL", "What it is", "Status"],
                         [[x.get("name"), x.get("url"), x.get("what"), x.get("status")] for x in src], [44, 70, 70, 10], used, link_cols=(1,))

    # zero-day / spyware vendor inventory (xorl), cross-referenced to rows in this workbook
    vp = DATA / "vendors_xorl.txt"
    if vp.exists():
        norm = lambda x: re.sub(r"[^a-z0-9]", "", x.lower())
        STOP = ("ltd", "inc", "gmbh", "spa", "srl", "llc", "group", "technologies", "holdings", "zrt", "sl", "ag", "bv", "pty", "cjsc")
        def core(name):
            w = [x for x in re.sub(r"\(.*?\)", "", name).replace(",", " ").replace(".", "").split() if x.lower() not in STOP]
            return norm(" ".join(w))
        idxn = sorted(((a, norm(a["common_name"] + " " + all_names(a))) for a in actors
                       if a["actor_type"] in ("Private-sector offensive actor", "State-sponsored contractor")),
                      key=lambda x: len(x[1]))
        vrows, matched = [], 0
        for line in vp.read_text().splitlines():
            name, country, status, note = (line.split("|") + ["", "", ""])[:4]
            c = core(name)
            hit = [a["common_name"] for a, n in idxn if c and (c == core(a["common_name"]) or (len(c) >= 5 and c in n and name != "iDefense"))][:2]
            matched += bool(hit)
            vrows.append([name, country, status, note, "; ".join(hit)])
        vws = simple_sheet(wb, "Offensive vendors", f"Zero-day and spyware vendors ({len(vrows)}) - from xorl's Offensive Security Private Companies Inventory, "
                     "https://xorl.wordpress.com/offensive-security-private-companies-inventory/ (page dated 2026-03-07)",
                     ["Company", "Country (per xorl)", "Status (per xorl)", "Note", "Row in this workbook"], vrows, [36, 18, 40, 34, 44], used)
        for i, r in enumerate(vrows, start=3):          # rows that link to a full entry stand out
            if r[4]:
                vws.cell(i, 1).font = Font(size=10, bold=True)
        wb.move_sheet(vws, offset=wb.sheetnames.index("Unattributed") + 1 - wb.sheetnames.index(vws.title))
        print(f"vendor inventory: {len(vrows)} companies, {matched} matched to a row")
    wb.move_sheet(fws, offset=wb.sheetnames.index("Unattributed") + 1 - wb.sheetnames.index(fws.title))

    out = ROOT / "APT_Groups_and_Operations_V2.xlsx"
    for i, name in tab_cells:                    # again, for tabs created after the first pass (Offensive vendors)
        if name in wb.sheetnames and not rws.cell(i, 1).hyperlink:
            rws.cell(i, 1).hyperlink = Hyperlink(ref=rws.cell(i, 1).coordinate, location=f"'{name}'!A1", display=name)
    wb.save(out)
    # snapshot of the merged data for the harness (scripts/apt.py)
    bdir = ROOT / "build"; bdir.mkdir(exist_ok=True)
    (bdir / "actors.json").write_text(json.dumps(actors, ensure_ascii=False, indent=1))
    (bdir / "forces.json").write_text(json.dumps(funits, ensure_ascii=False, indent=1))
    (bdir / "merged.json").write_text(json.dumps(fixups.MERGED, ensure_ascii=False, indent=1))      # rows a correlation merged away
    (DATA / "existing_names.txt").write_text("\n".join(sorted(
        (f"{a['common_name']} [{a['country']}; {a['actor_type']}] :: {all_names(a)}" for a in actors), key=str.lower)) + "\n")

    print(f"actors: {len(actors)}  (new: {sum(1 for a in actors if a['orig_ref'].strip().lower() == 'new')})")
    print(f"tabs: {len(wb.sheetnames)} -> {out}")
    print(f"cyber forces: {len(funits)} units, {len({u['country'] for u in funits})} countries, "
          f"{len({u['country'] for u in funits if not state_rows.get(u['country'])})} of them with no attributed group")
    print("per tab:", "; ".join(f"{n}: {r}" for n, r in tab_rows[1:]))
    print(f"coverage: {total - len(missing)}/{total} original rows claimed; missing {len(missing)}")
    for m in missing:
        print("  MISSING", m)
    print(f"duplicate common names: {len(dup)}")
    for d in dup:
        print("  DUP", d, [(a['_file'], a['country']) for a in actors if a['common_name'].lower() == d])
    for p in problems:
        print("  PROBLEM", p)
    for l in fixlog:
        print('  FIX', l)
    odd = Counter(a["actor_type"] for a in actors); print("types:", dict(odd))
    print("status:", dict(Counter(a["status"] for a in actors)), "confidence:", dict(Counter(a["confidence"] for a in actors)))


if __name__ == "__main__":
    main()
