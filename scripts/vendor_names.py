#!/usr/bin/env python3
"""Compare the actor-name lists that vendors publish with the workbook's vendor columns.

    python scripts/vendor_names.py --actors build/actors.json [--out work/vendor_gaps.json]
        [--dir source/vendors] [--offline] [--verbose] [--timeout 30] [--allow-restricted]

Each source in SOURCES is one public page or file in which a vendor lists its own actor names. A call
downloads every source into --dir (one file per source, size-capped, the previous good copy kept when a
download fails, is refused or does not parse), reads each into entries of the form
    {vendor, column, name, origin, criminal, aliases, url, source}
and writes a JSON report with three lists:

  missing   a vendor's name that belongs to an existing row but is not in that row's vendor column. The row
            is found either because it already carries the name somewhere else (other_names, another column)
            or through the vendor's own stated "also known as" names. kind is "empty" or "different".
  unlisted  a vendor's name that no row carries, and none of whose stated aliases any row carries, with the
            vendor's origin label and criminal=true where the vendor files it under crime.
  stale     a name in a row's vendor column that the vendor's list no longer has as a current name. Only for
            sources marked complete, and only for names in that vendor's naming scheme or names the list
            itself gives as an alias of a current name.

Two more lists keep doubtful material out of those three: "ambiguous" (the vendor's aliases point at more than
one row, so nothing is claimed) and "community" (the MISP galaxy's per-vendor name attributions, where they
put a vendor's name on a row whose column for that vendor is empty: a community mapping, not the vendor's word).

Nothing is guessed: an item is listed only when the vendor's data supports it, and every item carries the URL
it rests on. Downloads are untrusted data, read with json, html.parser and re only. The agent string is honest;
a site that refuses is recorded as refusing and is not asked again in any other way.

Terms: every source has a "terms" word. "open" is an open licence (Microsoft's feed CC BY 4.0, MISP CC0, KEV
CC0); "robots" is a site whose terms tie automated reading to robots.txt, which allows these pages (Google);
"reuse" is a site whose terms restrict reproduction but were not found to forbid automated reading (Unit 42);
"no-robots" is a site whose terms of use forbid robots outright although its robots.txt allows the page
(CrowdStrike, Sophos, Dragos). "no-robots" sources are NOT downloaded unless --allow-restricted is given, which
is the owner's decision to make; a copy already on disk is still read.

Also downloads CISA's Known Exploited Vulnerabilities catalogue (kev.json); kev_index() reads it.

Exit status is 0 unless the arguments or the actors file are wrong: an outage must not fail a pipeline.
Standard library only."""
import argparse, datetime as dt, html, http.client, json, os, re, socket, ssl, sys, time, unicodedata
import urllib.error, urllib.parse, urllib.request
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

USER_AGENT = "apt-sheet/1.0 (+https://kinryu.sh/apt/)"
COLUMNS = ["microsoft", "crowdstrike", "mandiant", "gtig", "unit42", "secureworks", "proofpoint", "kaspersky",
           "eset", "symantec", "trendmicro", "recordedfuture", "talos"]
NAME_FIELDS = ["common_name"] + COLUMNS + ["other_names", "mitre_id"]
MAX_BYTES = 8 * 1024 * 1024
MODAL_LIMIT = 200                                   # most per-adversary requests one call makes to CrowdStrike
CS_MODAL = re.compile(r"https://www\.crowdstrike\.com/en-us/adversaries/([a-z0-9-]{1,80})/_jcr_content/root/"
                      r"container/container/adversary\.modal/")


# ---------------------------------------------------------------- names

def strip_parens(s):
    """The text outside round brackets: "APT41 (FireEye)" -> "APT41"."""
    out, depth = [], 0
    for ch in str(s or ""):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    return " ".join("".join(out).split())


def norm(name):
    """Comparison key: brackets dropped, accents folded, case folded, everything but letters and digits removed.
    "APT 28", "apt-28" and "APT28 (Mandiant)" all give "apt28"."""
    s = unicodedata.normalize("NFKD", strip_parens(name))
    return "".join(ch for ch in s.casefold() if ch.isalnum())


def usable(key):
    """Keys too short or purely numeric match by accident, so they are never used to find a row."""
    return len(key) >= 3 and not key.isdigit()


def split_names(cell):
    """(primary, bracketed): the names in a cell, split on commas and semicolons. Text inside brackets is a
    remark ("formerly Thrip", "malware name") and is returned apart, split the same way."""
    primary, inner, buf, ibuf, depth = [], [], [], [], 0
    for ch in str(cell or ""):
        if ch in "([":
            depth += 1
            if depth == 1:
                continue
        elif ch in ")]" and depth:
            depth -= 1
            if depth == 0:
                inner.append("".join(ibuf)); ibuf = []
                continue
        if depth:
            if ch in ",;":
                inner.append("".join(ibuf)); ibuf = []
            else:
                ibuf.append(ch)
        elif ch in ",;":
            primary.append("".join(buf)); buf = []
        else:
            buf.append(ch)
    primary.append("".join(buf))                               # an unclosed bracket still ends the cell
    inner.append("".join(ibuf))
    clean = lambda xs: [" ".join(x.split()) for x in xs if x.strip()]
    return clean(primary), clean(inner)


def cell_has(cell, key):
    """True when the cell names `key` anywhere, inside brackets too: as a whole segment or as a run of whole
    words in one ("subclusters Earth Longzhi" has earthlongzhi; "APT41" does not have apt4)."""
    if not key:
        return False
    primary, inner = split_names(cell)
    for seg in primary + inner:
        words = [w for w in (norm(x) for x in re.split(r"[\s/]+", seg)) if w]
        for i in range(len(words)):
            run = ""
            for w in words[i:]:
                run += w
                if run == key:
                    return True
                if len(run) >= len(key):
                    break
    return False


COUNTRY = {"russianfederation": "russia", "prc": "china", "peoplesrepublicofchina": "china", "dprk": "north korea",
           "northkorea": "north korea", "korea": "", "turkiye": "turkey", "southkorea": "south korea",
           "unitedstates": "united states", "usa": "united states", "uae": "united arab emirates",
           "unitedarabemirates": "united arab emirates", "palestine": "palestine", "cn": "china", "ru": "russia",
           "ir": "iran", "kp": "north korea", "in": "india", "pk": "pakistan", "vn": "vietnam", "kr": "south korea",
           "tr": "turkey", "by": "belarus", "il": "israel", "lb": "lebanon", "ua": "ukraine", "us": "united states"}
NOT_A_COUNTRY = {"", "unattributed", "unknown", "ecrime", "hacktivism", "cybercriminal", "cybercrime", "ransomware",
                 "financiallymotivated", "groupindevelopment", "privatesectoroffensiveactor", "influenceoperations",
                 "covertnetwork", "international", "multiple"}


def canon_country(text):
    """One lower-case country for an origin label, or "" when the label names none or more than one thing."""
    found = set()
    for part in re.split(r"[,;/]", strip_parens(text)):
        k = norm(part)
        if k in NOT_A_COUNTRY:
            continue
        found.add(COUNTRY.get(k, " ".join(part.casefold().split())))
    found.discard("")
    return found.pop() if len(found) == 1 else ""


class Index:
    """The workbook's rows by name key. A row is identified by the primary names in common_name, every vendor
    column, other_names and mitre_id; bracketed remarks never identify a row."""

    def __init__(self, rows):
        self.rows = [r for r in rows if isinstance(r, dict)]
        self.keys = {}
        for i, row in enumerate(self.rows):
            for field in NAME_FIELDS:
                for name in split_names(row.get(field))[0]:
                    k = norm(name)
                    if usable(k) and (i, field) not in self.keys.setdefault(k, []):
                        self.keys[k].append((i, field))

    def find(self, key):
        """[(row number, field), ...] for a key."""
        return self.keys.get(key, [])


# ---------------------------------------------------------------- parsers (untrusted input, never executed)

class _Blocks(HTMLParser):
    """Flat list of {tag, attrs, text} for headings, paragraphs, list items, table cells, links and buttons, in
    document order. Script and style content is dropped."""
    TAGS = {"h1", "h2", "h3", "h4", "h5", "h6", "p", "li", "td", "th", "tr", "a", "button"}
    CLOSES_P = {"h1", "h2", "h3", "h4", "h5", "h6", "p", "li", "td", "th", "tr", "ul", "ol", "div", "table"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.open, self.skip = [], [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
            return
        if tag in self.CLOSES_P:
            self._close("p")
        if tag in self.TAGS:
            b = {"tag": tag, "attrs": {k: (v or "") for k, v in attrs}, "text": []}
            self.out.append(b)
            self.open.append(b)

    def _close(self, tag):
        for i in range(len(self.open) - 1, -1, -1):
            if self.open[i]["tag"] == tag:
                del self.open[i:]
                return

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip = max(0, self.skip - 1)
        elif tag in self.TAGS:
            self._close(tag)

    def handle_data(self, data):
        if not self.skip:
            for b in self.open:
                b["text"].append(data)


def blocks(text):
    p = _Blocks()
    p.feed(text)
    p.close()
    for b in p.out:
        b["text"] = " ".join("".join(b["text"]).split())
    return p.out


def entry(src, name, origin="", criminal=False, aliases=(), url=""):
    seen, out = {norm(name)}, []
    for a in aliases:
        a = " ".join(str(a).split())
        if a and norm(a) not in seen:
            seen.add(norm(a)); out.append(a)
    return {"vendor": src["vendor"], "column": src.get("column"), "name": " ".join(str(name).split()),
            "origin": " ".join(str(origin or "").split()), "criminal": bool(criminal), "aliases": out,
            "url": url or src.get("page") or src["url"], "source": src["id"]}


def parse_microsoft(text, src, aux=None):
    """MicrosoftMapping.json: a list of {"Threat actor name", "Origin/Threat", "Other names"}."""
    out = []
    for o in json.loads(text):
        name = (o.get("Threat actor name") or "").strip()
        if name:
            origin = o.get("Origin/Threat") or ""
            out.append(entry(src, name, origin, "financially motivated" in origin.casefold(),
                             split_names(o.get("Other names"))[0]))
    return out


def parse_crowdstrike(text, src, aux=None):
    """The adversaries page: <h4>Group (n)</h4> then <li data-modal-path=...><button>Name</button>. `aux` is
    {slug: modal html}; a modal gives the "Community Identifiers" (aliases) under id adversaryIdentifiers."""
    out, group = [], ""
    for b in blocks(text):
        if b["tag"] == "h4":
            m = re.fullmatch(r"(.+?)\s*\(\d+\)", b["text"])
            group = m.group(1) if m else group
        elif b["tag"] == "li" and "data-modal-path" in b["attrs"] and b["text"]:
            m = CS_MODAL.fullmatch(b["attrs"]["data-modal-path"].strip())
            slug = m.group(1) if m else ""
            aliases = []
            modal = (aux or {}).get(slug)
            if isinstance(modal, str):
                for mb in blocks(modal):
                    if mb["attrs"].get("id") == "adversaryIdentifiers":
                        aliases = split_names(mb["text"])[0]
            out.append(entry(src, b["text"], group, norm(group) == "ecrime", aliases,
                             f"https://www.crowdstrike.com/en-us/adversaries/{slug}/" if slug else ""))
    return out


def crowdstrike_modal_urls(text):
    """{slug: url} for the per-adversary fragments the list page names. Only URLs of the one expected shape."""
    out = {}
    for b in blocks(text):
        m = CS_MODAL.fullmatch(b["attrs"].get("data-modal-path", "").strip()) if b["tag"] == "li" else None
        if m:
            out[m.group(1)] = m.group(0)
    return out


def parse_unit42(text, src, aux=None):
    """The Unit 42 list: a heading "Constellation – Origin", then per group a heading "Adjective Constellation",
    a heading "Also Known As" and a paragraph of names. Per-group links are /tag/<slug>/ in the page's index."""
    bl = blocks(text)
    tags = {norm(b["text"]): b["attrs"]["href"] for b in bl if b["tag"] == "a" and
            re.fullmatch(r"https://unit42\.paloaltonetworks\.com/tag/[a-z0-9-]+/", b["attrs"].get("href", ""))}
    out, const, origin, crime, cur, want = [], "", "", False, None, False
    for b in bl:
        t = b["text"]
        if b["tag"] in ("h2", "h3", "h4"):
            want = False
            m = re.fullmatch(r"(\w+)\s+[–—-]\s+(.+)", t)
            if b["tag"] == "h2" and "cybercrime" in t.casefold():
                crime, const, cur = True, "", None
            elif m:
                const, origin, cur = m.group(1), m.group(2), None
            elif t.casefold() == "also known as":
                want = cur is not None
            elif const and len(t.split()) >= 2 and t.split()[-1].casefold() == const.casefold():
                cur = entry(src, t, origin, crime, (), tags.get(norm(t), ""))
                out.append(cur)
            elif b["tag"] in ("h2", "h3"):
                cur = None
        elif b["tag"] == "p" and want and cur is not None and t:
            fresh = entry(src, cur["name"], cur["origin"], cur["criminal"], split_names(t)[0], cur["url"])
            cur.update(fresh)
            want = False
    return out


def parse_secureworks(text, src, aux=None):
    """The Sophos threat-profiles page carries every profile as JSON inside its script payload:
    {"uniqueId", "title", "url", "objectives", "stateSponsored", "aliases": ["APT41 (FireEye)", ...]}."""
    chunks = re.findall(r'self\.__next_f\.push\(\[1,("(?:[^"\\]|\\.)*")\]\)', text)
    payload = "".join(json.loads(c) for c in chunks)
    dec, out, seen = json.JSONDecoder(), [], set()
    for m in re.finditer(r'\{"uniqueId":', payload):
        try:
            o, _ = dec.raw_decode(payload, m.start())
        except ValueError:
            continue
        name = o.get("title")
        if not isinstance(name, str) or not name.strip() or norm(name) in seen or "aliases" not in o:
            continue
        seen.add(norm(name))
        state = [s for s in (o.get("stateSponsored") or []) if isinstance(s, str)]
        goals = " ".join(g for g in (o.get("objectives") or []) if isinstance(g, str)).casefold()
        url = o.get("url") if isinstance(o.get("url"), str) and o["url"].startswith("https://www.sophos.com/") else ""
        out.append(entry(src, name, ", ".join(state), not state and ("financial" in goals or "ransom" in goals),
                         [a for a in (o.get("aliases") or []) if isinstance(a, str)], url))
    return out


def parse_gtig(text, src, aux=None):
    """Google's renaming table: rows of three cells, origin or type / previously used names / new name."""
    out, cells = [], []
    for b in blocks(text) + [{"tag": "tr", "text": "", "attrs": {}}]:
        if b["tag"] == "tr":
            if len(cells) == 3 and all(cells) and "new name" not in cells[2].casefold():
                origin = re.sub(r"^PRC$", "People's Republic of China (PRC)", cells[0])
                out.append(entry(src, cells[2], origin, "criminal" in cells[0].casefold(), split_names(cells[1])[0]))
            cells = []
        elif b["tag"] in ("td", "th"):
            cells.append(b["text"])
    return out


def parse_mandiant(text, src, aux=None):
    """Google Cloud's APT groups page: a paragraph that is only "APT41" or "APT 41", optionally "Also known as:
    ...", then "Suspected attribution: ...". The section heading "Global threats - China" gives the origin."""
    out, seen, section, cur = [], set(), "", None
    for b in blocks(text):
        t = b["text"]
        if b["tag"] == "h2":
            m = re.fullmatch(r"Global threats\s*[-–]\s*(.+)", t)
            section, cur = (m.group(1).strip() if m else ""), None
        elif b["tag"] == "p":
            if re.fullmatch(r"(APT|FIN|UNC)\s?\d{1,5}", t):
                name = re.sub(r"\s", "", t)
                cur = None
                if name not in seen:
                    seen.add(name)
                    cur = entry(src, name, "" if "rest of world" in section.casefold() else section)
                    out.append(cur)
            elif cur is not None and t.casefold().startswith("also known as:"):
                cur.update(entry(src, cur["name"], cur["origin"], False, split_names(t.split(":", 1)[1])[0]))
            elif cur is not None and t.casefold().startswith("suspected attribution:"):
                said = t.split(":", 1)[1].strip()
                if len(said) <= 40 and not cur["origin"]:
                    cur["origin"] = said
                cur = None
    return out


def parse_dragos(text, src, aux=None):
    """Dragos threat groups: <a href="https://www.dragos.com/threat/<slug>">NAME</a>. Names only; Dragos gives
    neither aliases nor an origin on this page."""
    out, seen = [], set()
    for b in blocks(text):
        href = b["attrs"].get("href", "")
        if b["tag"] == "a" and re.fullmatch(r"https://www\.dragos\.com/threat/[a-z0-9-]+/?", href):
            t = b["text"]
            if re.fullmatch(r"[A-Z][A-Z0-9]{3,}", t) and norm(t) == norm(href.rstrip("/").rsplit("/", 1)[1]) \
                    and t not in seen:
                seen.add(t)
                out.append(entry(src, t, "", False, (), href))
    return out


MISP_ORIGINS = {"microsoft": ("Microsoft", "microsoft"), "mandiant": ("Mandiant", "mandiant"),
                "fireeye": ("Mandiant", "mandiant"), "secureworks": ("Secureworks", "secureworks"),
                "trendmicro": ("Trend Micro", "trendmicro"), "proofpoint": ("Proofpoint", "proofpoint"),
                "googlethreatintelligencegroup": ("Google Threat Intelligence", "gtig"),
                "crowdstrike": ("CrowdStrike", "crowdstrike"), "kaspersky": ("Kaspersky", "kaspersky"),
                "eset": ("ESET", "eset"), "symantec": ("Symantec", "symantec"), "talos": ("Cisco Talos", "talos"),
                "ciscotalos": ("Cisco Talos", "talos"), "recordedfuture": ("Recorded Future", "recordedfuture"),
                "paloaltonetworks": ("Palo Alto Unit 42", "unit42"), "unit42": ("Palo Alto Unit 42", "unit42")}


def parse_misp(text, src, aux=None):
    """MISP galaxy threat-actor clusters. meta["origin:<name>"] = "<vendor>" says which vendor a name belongs to;
    only those labelled names become entries, each with the cluster's other names as its aliases."""
    out = []
    for v in json.loads(text).get("values") or []:
        meta = v.get("meta") if isinstance(v, dict) and isinstance(v.get("meta"), dict) else None
        if not meta or not isinstance(v.get("value"), str):
            continue
        names = [v["value"]] + [s for s in (meta.get("synonyms") or []) if isinstance(s, str)]
        for k, who in meta.items():
            if not k.startswith("origin:") or not isinstance(who, str) or norm(who) not in MISP_ORIGINS:
                continue
            vendor, column = MISP_ORIGINS[norm(who)]
            e = entry(dict(src, vendor=vendor, column=column), k[7:], meta.get("country") or "", False, names)
            if isinstance(v.get("uuid"), str) and re.fullmatch(r"[0-9a-f-]{36}", v["uuid"]):
                e["url"] = src["page"] + "#" + v["uuid"]
            e["cluster"] = v["value"]
            out.append(e)
    return out


def parse_kev(text, src=None, aux=None):
    """{CVE id: {"date_added": "YYYY-MM-DD", "ransomware": bool}} from CISA's catalogue."""
    out = {}
    for v in json.loads(text).get("vulnerabilities") or []:
        cve = v.get("cveID") if isinstance(v, dict) else None
        if isinstance(cve, str) and re.fullmatch(r"CVE-\d{4}-\d{4,}", cve.strip().upper()):
            out[cve.strip().upper()] = {"date_added": str(v.get("dateAdded") or ""),
                                        "ransomware": str(v.get("knownRansomwareCampaignUse") or "").casefold() == "known"}
    return out


def kev_index(path="source/vendors/kev.json"):
    """The downloaded KEV catalogue as {CVE id: {"date_added", "ransomware"}}; {} when it is missing or broken."""
    try:
        return parse_kev(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


# `complete` means the list claims to be all of the vendor's current public names, so a column name in the same
# scheme that is absent from it can be called stale. `community` sources never feed the three main lists.
SOURCES = [
    {"id": "microsoft", "terms": "open", "vendor": "Microsoft", "column": "microsoft", "file": "microsoft.json", "parse": parse_microsoft,
     "url": "https://raw.githubusercontent.com/microsoft/mstic/master/PublicFeeds/ThreatActorNaming/MicrosoftMapping.json",
     "page": "https://learn.microsoft.com/en-us/defender-xdr/microsoft-threat-actor-naming",
     "complete": True, "min": 50},
    {"id": "crowdstrike", "terms": "no-robots", "vendor": "CrowdStrike", "column": "crowdstrike", "file": "crowdstrike.html",
     "parse": parse_crowdstrike, "url": "https://www.crowdstrike.com/en-us/adversaries/", "aux": "crowdstrike_modals.json",
     "complete": False, "min": 20},
    {"id": "gtig", "terms": "robots", "vendor": "Google Threat Intelligence", "column": "gtig", "file": "gtig.html", "parse": parse_gtig,
     "url": "https://cloud.google.com/blog/topics/threat-intelligence/updated-cyber-threat-actor-naming-system",
     "complete": False, "min": 10},
    {"id": "mandiant", "terms": "robots", "vendor": "Mandiant", "column": "mandiant", "file": "mandiant.html", "parse": parse_mandiant,
     "url": "https://cloud.google.com/security/resources/insights/apt-groups", "complete": False, "min": 10},
    {"id": "unit42", "terms": "reuse", "vendor": "Palo Alto Unit 42", "column": "unit42", "file": "unit42.html", "parse": parse_unit42,
     "url": "https://unit42.paloaltonetworks.com/threat-actor-groups-tracked-by-palo-alto-networks-unit-42/",
     "complete": False, "min": 20},
    {"id": "secureworks", "terms": "no-robots", "vendor": "Secureworks / Sophos CTU", "column": "secureworks", "file": "secureworks.html",
     "parse": parse_secureworks, "url": "https://www.sophos.com/en-us/threat-profiles", "complete": True, "min": 50},
    {"id": "dragos", "terms": "no-robots", "vendor": "Dragos", "column": None, "file": "dragos.html", "parse": parse_dragos,
     "url": "https://www.dragos.com/threat-groups/", "complete": False, "min": 5},
    {"id": "misp", "terms": "open", "vendor": "MISP galaxy", "column": None, "file": "misp.json", "parse": parse_misp, "community": True,
     "url": "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json",
     "page": "https://github.com/MISP/misp-galaxy/blob/main/clusters/threat-actor.json", "complete": False, "min": 20},
    {"id": "kev", "terms": "open", "vendor": "CISA", "column": None, "file": "kev.json", "parse": parse_kev, "kev": True,
     "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "min": 100},
]


# ---------------------------------------------------------------- network

def _error_word(e):
    r = getattr(e, "reason", e) if isinstance(e, urllib.error.URLError) else e
    if isinstance(r, socket.gaierror):
        return "dns"
    if isinstance(r, ssl.SSLError):
        return "tls"
    if isinstance(r, (TimeoutError, socket.timeout)) or "timed out" in str(r).lower():
        return "timeout"
    if isinstance(r, (ValueError, UnicodeError)) and not isinstance(r, http.client.HTTPException):
        return "badurl"
    return "conn"


def classify(code):
    if 200 <= code < 300:
        return "ok"
    if code in (404, 410):
        return "gone"
    if code == 408 or 500 <= code < 600:
        return "error"
    return "refused"


def http_get(url, timeout=30, max_bytes=MAX_BYTES):
    """One honest GET. (status, body bytes or None, detail): status is ok, refused (401/403/429 and other 4xx),
    gone (404/410), too-big or error; detail is the HTTP code or an error word. The only identity ever sent is
    USER_AGENT; no cookies, no other headers."""
    if urllib.parse.urlsplit(url).scheme != "https":
        return "error", None, "badurl"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if urllib.parse.urlsplit(resp.geturl()).scheme != "https":
                return "error", None, "redirect"
            body = resp.read(max_bytes + 1)
            if len(body) > max_bytes:
                return "too-big", None, f"over {max_bytes} bytes"
            return classify(resp.status), (body if 200 <= resp.status < 300 else None), str(resp.status)
    except urllib.error.HTTPError as e:
        try:
            e.close()
        except Exception:
            pass
        return classify(e.code), None, str(e.code)
    except Exception as e:
        return "error", None, _error_word(e)


def get(url, fetch, timeout, max_bytes, sleep, retry_pause=3.0):
    """fetch with one more try after a pause for errors only. A refusal is final: it is never asked twice."""
    status, body, detail = fetch(url, timeout, max_bytes)
    if status == "error" and detail in ("timeout", "conn", "dns") or (status == "error" and detail.isdigit()):
        sleep(retry_pause)
        status, body, detail = fetch(url, timeout, max_bytes)
    return status, body, detail


# ---------------------------------------------------------------- files

def write_bytes(path, data):
    """Atomic: write beside the target, then os.replace."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def write_json(path, obj):
    write_bytes(path, (json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))


def read_aux(directory, src):
    if not src.get("aux"):
        return None
    try:
        data = json.loads((Path(directory) / src["aux"]).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def count_parsed(src, text, aux=None):
    """How many entries a download gives; -1 when it does not parse at all."""
    try:
        return len(src["parse"](text, src, aux))
    except Exception:
        return -1


def load_entries(src, directory):
    """(entries, note) from the copy on disk. A missing or broken file gives no entries and says why."""
    path = Path(directory) / src["file"]
    if not path.exists():
        return [], "no download"
    try:
        got = src["parse"](path.read_text(encoding="utf-8", errors="replace"), src, read_aux(directory, src))
    except Exception as e:
        return [], f"download does not parse ({type(e).__name__})"
    if len(got) < src.get("min", 1):
        return [], f"download gives {len(got)} entries, fewer than the {src.get('min', 1)} expected: not used"
    return got, None


def download(src, directory, fetch=http_get, timeout=30, sleep=time.sleep, modal_delay=0.5):
    """Fetch one source into the directory. The file on disk is replaced only by a download that parses into at
    least src["min"] entries; otherwise the previous copy stays. Returns {status, detail, replaced}."""
    path = Path(directory) / src["file"]
    status, body, detail = get(src["url"], fetch, timeout, src.get("max_bytes", MAX_BYTES), sleep)
    if status != "ok" or body is None:
        return {"status": status, "detail": detail, "replaced": False}
    text = body.decode("utf-8", errors="replace")
    n = count_parsed(src, text)
    if n < src.get("min", 1):
        return {"status": "unparsable", "detail": "did not parse" if n < 0 else f"{n} entries", "replaced": False}
    write_bytes(path, body)
    res = {"status": "ok", "detail": detail, "replaced": True}
    if src["id"] == "crowdstrike":
        res["modals"] = fetch_modals(text, Path(directory) / src["aux"], fetch, timeout, sleep, modal_delay)
    return res


def fetch_modals(list_text, aux_path, fetch, timeout, sleep, delay):
    """CrowdStrike keeps each adversary's aliases in a small fragment named by the list page. Fetch them one at a
    time with a pause; keep the earlier copy of any that fails; stop at the first refusal."""
    try:
        old = json.loads(Path(aux_path).read_text(encoding="utf-8"))
        old = old if isinstance(old, dict) else {}
    except (OSError, ValueError):
        old = {}
    urls, new, got, note = crowdstrike_modal_urls(list_text), {}, 0, None
    for n, (slug, url) in enumerate(sorted(urls.items())[:MODAL_LIMIT]):
        if note is None:
            if n:
                sleep(delay)
            status, body, detail = get(url, fetch, timeout, 200_000, sleep)
            if status == "ok" and body and b"adversaryIdentifiers" in body:
                new[slug] = body.decode("utf-8", errors="replace")
                got += 1
                continue
            if status == "refused":
                note = f"refused ({detail}) at {slug}; no further requests made"
        if isinstance(old.get(slug), str):
            new[slug] = old[slug]
    write_json(aux_path, new)
    return {"wanted": len(urls), "fetched": got, "kept": len(new) - got, "note": note}


# ---------------------------------------------------------------- comparison

def scheme_words(entries):
    """(first words, last words) that at least three of a vendor's multi-word names share: BRONZE, Typhoon."""
    first, last = Counter(), Counter()
    for e in entries:
        w = strip_parens(e["name"]).casefold().split()
        if len(w) >= 2:
            first[w[0]] += 1
            last[w[-1]] += 1
    return {k for k, n in first.items() if n >= 3}, {k for k, n in last.items() if n >= 3}


def locate(e, ix):
    """Where a vendor entry belongs in the workbook. Returns (verdict, row number or None, info):
    present     the row's vendor column already has the name
    by-name     exactly one row carries the name outside that column; info = the field
    by-alias    the vendor's stated aliases point at one row; info = the aliases that hit
    ambiguous   they point at several rows with no clear winner; info = {row name: [aliases]}
    none        no row carries the name or any stated alias."""
    key, col = norm(e["name"]), e.get("column")
    hits = ix.find(key) if usable(key) else []
    rows = sorted({i for i, _ in hits})
    if rows:
        if col and any(cell_has(ix.rows[i].get(col), key) for i in rows):
            return "present", None, None
        if len(rows) == 1:
            return ("by-name" if col else "present"), rows[0], sorted({f for _, f in hits})
        return "ambiguous", None, {ix.rows[i].get("common_name") or "": [e["name"]] for i in rows}
    by_row = {}
    for a in e["aliases"]:
        k = norm(a)
        for i in sorted({i for i, _ in ix.find(k)}) if usable(k) else []:
            if strip_parens(a) not in by_row.setdefault(i, []):
                by_row[i].append(strip_parens(a))
    if not by_row:
        return "none", None, None
    ranked = sorted(by_row.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    if len(ranked) > 1 and not (len(ranked[0][1]) >= 2 and len(ranked[0][1]) >= 2 * len(ranked[1][1])):
        return "ambiguous", None, {ix.rows[i].get("common_name") or "": al for i, al in ranked}
    i, al = ranked[0]
    if col and cell_has(ix.rows[i].get(col), key):
        return "present", None, None
    return ("by-alias" if col else "present"), i, al


def compare(rows, sources_entries):
    """The lists. `sources_entries` is [(source spec, entries)]. Pure: no files, no network."""
    ix = Index(rows)
    missing, unlisted, stale, ambiguous, community = [], [], [], [], []
    for src, entries in sources_entries:
        if src.get("kev"):
            continue
        for e in entries:
            verdict, i, info = locate(e, ix)
            base = {"vendor": e["vendor"], "column": e.get("column"), "name": e["name"], "origin": e["origin"],
                    "evidence_url": e["url"], "source": e["source"]}
            if verdict in ("by-name", "by-alias"):
                row = ix.rows[i]
                cell = str(row.get(e["column"]) or "")
                item = dict(base, common_name=row.get("common_name") or "", row_country=row.get("country") or "",
                            kind="different" if cell.strip() else "empty", cell=cell,
                            basis="row already carries the name" if verdict == "by-name" else "vendor's stated aliases",
                            matched_on=info, strength="strong" if verdict == "by-name" or len(info) >= 2 else "single")
                want, have = canon_country(e["origin"]), canon_country(row.get("country"))
                item["origin_conflict"] = bool(want and have and want != have)
                if cell.strip():
                    listed = {norm(x["name"]) for x in entries}
                    item["cell_name_listed"] = any(norm(p) in listed for p in split_names(cell)[0])
                if not src.get("community"):
                    missing.append(item)
                elif not cell.strip():                          # a community label says nothing about currency,
                    community.append(item)                      # so it is only a hint where the column is empty
            elif verdict == "none" and not src.get("community"):
                unlisted.append(dict(base, criminal=e["criminal"], aliases=e["aliases"]))
            elif verdict == "ambiguous" and not src.get("community"):
                ambiguous.append(dict(base, candidates=info))
        if src.get("complete") and src.get("column") and entries:
            current = {norm(e["name"]): e["name"] for e in entries}
            alias_of = {}
            for e in entries:
                for a in e["aliases"]:
                    alias_of.setdefault(norm(a), e["name"])
            first, last = scheme_words(entries)
            for row in ix.rows:
                cell = str(row.get(src["column"]) or "")
                for name in split_names(cell)[0]:
                    k, w = norm(name), name.casefold().split()
                    if not usable(k) or k in current:
                        continue
                    in_scheme = len(w) >= 2 and (w[0] in first or w[-1] in last)
                    if in_scheme or k in alias_of:
                        stale.append({"vendor": src["vendor"], "column": src["column"], "name": name, "cell": cell,
                                      "common_name": row.get("common_name") or "", "source": src["id"],
                                      "listed_as_alias_of": alias_of.get(k, ""),
                                      "current_name_in_cell": bool(alias_of.get(k)) and cell_has(cell, norm(alias_of[k])),
                                      "reason": "the list gives it as another name of a current one" if k in alias_of
                                      else "in the vendor's naming scheme but not on its list",
                                      "evidence_url": src.get("page") or src["url"]})
    order = lambda r: (r.get("column") or r["vendor"], r.get("criminal", False), r["name"].casefold(), r.get("common_name", ""))
    for lst in (missing, unlisted, stale, ambiguous, community):
        lst.sort(key=order)
    return {"missing": missing, "unlisted": unlisted, "stale": stale, "ambiguous": ambiguous, "community": community}


def counts(lists):
    """{vendor column or vendor: {"missing": n, "unlisted": n, "stale": n}}."""
    out = {}
    for kind in ("missing", "unlisted", "stale"):
        for r in lists[kind]:
            out.setdefault(r.get("column") or r["vendor"], {"missing": 0, "unlisted": 0, "stale": 0})[kind] += 1
    return out


def summary_line(s):
    src = s["sources"]
    read = sum(1 for v in src.values() if v["entries"])
    line = (f"vendor-names: {read} of {len(src)} lists read; missing {len(s['missing'])}, unlisted {len(s['unlisted'])}, "
            f"stale {len(s['stale'])}; ambiguous {len(s['ambiguous'])}, community hints {len(s['community'])}")
    bad = [f"{k} {v['status']} ({v['detail']})" for k, v in sorted(src.items()) if v["status"] not in ("ok", "offline")]
    if bad:
        line += "; not downloaded: " + ", ".join(bad)
    return line


def run(actors, out_path, directory, offline=False, fetch=http_get, today=None, sleep=time.sleep, sources=None,
        timeout=30, allow_restricted=False):
    """One call: download (unless offline), parse, compare, write the report. `actors` is the row list. Returns
    the report dict: generated, actors, sources {id: {vendor, column, url, status, detail, entries, complete,
    used_previous_copy, note}}, counts, missing, unlisted, stale, ambiguous, community."""
    today = today or dt.date.today()
    sources = SOURCES if sources is None else sources
    info, pairs = {}, []
    for src in sources:
        had = (Path(directory) / src["file"]).exists()
        if offline:
            res = {"status": "offline", "detail": "", "replaced": False}
        elif src.get("terms") == "no-robots" and not allow_restricted:
            res = {"status": "not-permitted", "detail": "site terms forbid robots", "replaced": False}
        else:
            try:
                res = download(src, directory, fetch, timeout, sleep)
            except Exception as e:                              # one source must never stop the others
                res = {"status": "error", "detail": f"internal: {type(e).__name__}", "replaced": False}
        if src.get("kev"):
            entries, note = kev_index(Path(directory) / src["file"]), None
            if len(entries) < src.get("min", 1):
                entries, note = {}, "no usable download"
        else:
            entries, note = load_entries(src, directory)
            pairs.append((src, entries))
        info[src["id"]] = {"vendor": src["vendor"], "column": src.get("column"), "url": src["url"],
                           "status": res["status"], "detail": res["detail"], "entries": len(entries),
                           "complete": bool(src.get("complete")), "note": note,
                           "terms": src.get("terms", ""),
                           "used_previous_copy": bool(had and not res["replaced"] and not offline and entries)}
        if res.get("modals"):
            info[src["id"]]["modals"] = res["modals"]
    report = dict(compare(actors, pairs), generated=today.isoformat(), actors=len(actors), sources=info)
    report["counts"] = counts(report)
    write_json(out_path, report)
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description="Compare vendors' published actor-name lists with the workbook; "
                                             "see the module docstring.")
    ap.add_argument("--actors", required=True)
    ap.add_argument("--out", default="work/vendor_gaps.json", help="where the report is written")
    ap.add_argument("--dir", default="source/vendors", help="download directory")
    ap.add_argument("--offline", action="store_true", help="use the downloads already in --dir; fetch nothing")
    ap.add_argument("--timeout", type=float, default=30)
    ap.add_argument("--allow-restricted", action="store_true",
                    help="also download from sites whose terms of use forbid robots (CrowdStrike, Sophos, Dragos)")
    ap.add_argument("--verbose", action="store_true", help="also print per-source and per-vendor lines")
    a = ap.parse_args(argv)
    if a.timeout <= 0:
        ap.error("--timeout must be above 0")
    try:
        rows = json.loads(Path(a.actors).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        ap.error(f"cannot read {a.actors}: {e}")
    if not isinstance(rows, list):
        ap.error(f"{a.actors} is not a list of rows")
    try:
        s = run(rows, a.out, a.dir, offline=a.offline, timeout=a.timeout, allow_restricted=a.allow_restricted)
    except Exception as e:                                      # never fail the pipeline over this check
        print(f"vendor-names: stopped without a report: {type(e).__name__}: {e}")
        return 0
    if a.verbose:
        for k, v in s["sources"].items():
            extra = "".join(f"; {x}" for x in (v["note"], "previous copy used" if v["used_previous_copy"] else None,
                                               json.dumps(v["modals"]) if v.get("modals") else None) if x)
            print(f"  {k:12} {v['status']:13} {v['detail']:8} entries {v['entries']}{extra}")
        for k, c in sorted(s["counts"].items()):
            print(f"  {k:28} missing {c['missing']:3}  unlisted {c['unlisted']:3}  stale {c['stale']:3}")
    print(summary_line(s))
    return 0


if __name__ == "__main__":
    sys.exit(main())
