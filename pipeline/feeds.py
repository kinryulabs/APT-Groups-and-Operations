#!/usr/bin/env python3
"""Collect what vendors and governments published since the last refresh, from their RSS/Atom feeds.

The research session cannot open several vendor sites (they refuse automated page fetches), and left to itself it
samples listings instead of reading them. This gives it a complete, dated list to work through:

    work/feeds.json   [{source, lang, title, link, date, summary, rows}]   newest first

`rows` names the existing rows a post mentions (by common name or alias), so the researcher knows where it belongs.
Feeds are untrusted input: size-capped, parsed as data, never executed. A feed that fails is logged and skipped.

pipeline/feeds.txt lines are `name | language | url` with an optional fourth column of options:
    filtered   a general feed (press releases, news, a whole company blog): a post is kept only if it names an
               existing row or reads as state activity (STATE below)
    cap=N      keep at most N posts from this feed per run (default CAP)
    stale=N    days without a new item before the feed counts as stale (default STALE_DAYS), for slow publishers

Health: collect() leaves per-feed numbers in STATS; update_health() folds them into work/feed_health.json, which
remembers the newest item each feed has shown and for how many runs in a row it has been failing or stale. A feed that
answers but has stopped publishing is as much a gap as one that fails, and is handed to the listings pass the same way.

Requests carry the plain User-Agent below and nothing else about this project. A site that refuses is listed as
refusing; it is never worked around.
"""
import concurrent.futures, datetime as dt, email.utils, html, html.entities, json, os, re, sys, threading, time
import urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAX_BYTES = 12_000_000
UA = "feed-reader/1.0"
CAP = 40             # posts kept per feed per run, unless the feed's line says cap=N
STALE_DAYS = 45      # a feed whose newest item is older than this is stale, unless its line says stale=N
WORKERS = 10         # feeds read side by side; never two requests to one host at a time
CHRONIC_RUNS = 3     # failing or stale this many runs in a row: worth telling the owner
HEALTH = ROOT / "work/feed_health.json"


def feed_specs(text=None):
    """[{name, lang, url, filtered, cap, stale}] from feeds.txt. The fourth column is optional; a line with a missing
    column or an unknown option is skipped with a warning on stderr, never fatal."""
    out, names = [], set()
    for line in (ROOT / "pipeline/feeds.txt").read_text().splitlines() if text is None else text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [x.strip() for x in line.split("|")]
        if len(parts) > 3 and not re.fullmatch(r"(?:(?:filtered|cap=\d+|stale=\d+)\s*)*", parts[-1]):
            parts = parts[:2] + ["|".join(parts[2:])]            # a "|" inside the URL, not an options column
        if len(parts) > 4:
            parts = parts[:2] + ["|".join(parts[2:-1]), parts[-1]]
        if len(parts) < 3 or not parts[0] or not parts[2].startswith(("http://", "https://")) or parts[0] in names:
            print(f"feeds.txt: line skipped: {line[:100]}", file=sys.stderr); continue
        spec = dict(name=parts[0], lang=parts[1], url=parts[2], filtered=False, cap=CAP, stale=STALE_DAYS)
        for opt in (parts[3].split() if len(parts) > 3 else []):
            if opt == "filtered":
                spec["filtered"] = True
            else:
                k, v = opt.split("="); spec[k] = max(1, int(v))
        names.add(spec["name"]); out.append(spec)
    return out


def feed_list():
    """[(name, language, url)], the shape older callers expect."""
    return [(f["name"], f["lang"], f["url"]) for f in feed_specs()]


def _text(s):
    s = re.sub(r"(?s)<(script|style)\b.*?</\1>", " ", s or "")
    s = html.unescape(re.sub(r"<[^>]+>", " ", s))
    return " ".join(s.split())


def _date(s):
    s = (s or "").strip()
    if not s:
        return ""
    try:
        return email.utils.parsedate_to_datetime(s).date().isoformat()
    except Exception:
        m = re.match(r"(\d{4})[-/.](\d\d)[-/.](\d\d)", s)
        try:
            return dt.date(*map(int, m.groups())).isoformat() if m else ""
        except ValueError:
            return ""


_XML_ENTITIES = {"amp", "lt", "gt", "quot", "apos"}


def _repair(raw):
    """A second chance for a feed that is not well-formed XML, limited to repairs that cannot change its meaning:
    HTML entities XML does not define (&nbsp; &rsquo;) become the character they stand for, a bare & becomes &amp;,
    control characters XML forbids are dropped, and anything before the first tag is cut."""
    if isinstance(raw, bytes):
        m = re.match(rb"\s*(?:\xef\xbb\xbf)?\s*<\?xml[^>]*?encoding=[\"']([\w.-]+)[\"']", raw[:300])
        enc = m.group(1).decode("ascii") if m else "utf-8"
        try:
            text = raw.decode(enc, errors="replace")
        except LookupError:
            text = raw.decode("utf-8", errors="replace")
    else:
        text = raw
    text = re.sub(r"^[^<]*", "", text, count=1)
    text = re.sub(r"^<\?xml[^>]*\?>", "", text, count=1)       # the text is now a str: its encoding declaration no longer holds
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", text)

    def entity(m):
        name = m.group(1)
        if name in _XML_ENTITIES:
            return m.group(0)
        ch = html.entities.html5.get(name + ";")
        return "".join(f"&#{ord(c)};" for c in ch) if ch else "&amp;" + name + ";"
    text = re.sub(r"&([A-Za-z][A-Za-z0-9]{0,31});", entity, text)
    return re.sub(r"&(?!(?:[A-Za-z][A-Za-z0-9]{0,31}|#\d{1,7}|#x[0-9A-Fa-f]{1,6});)", "&amp;", text)


def parse(raw):
    """RSS 2.0, RSS 1.0 and Atom -> [(title, link, date, summary)]. Namespaces are ignored. A feed that is not
    well-formed gets one repaired attempt (see _repair); if that fails too, the first error is the one raised."""
    head = raw[:400].lstrip().lower() if isinstance(raw, (bytes, str)) else ""
    if head.startswith((b"<!doctype html", b"<html") if isinstance(head, bytes) else ("<!doctype html", "<html")):
        raise ValueError("an HTML page, not a feed")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as first_error:
        try:
            root = ET.fromstring(_repair(raw))
        except Exception:
            raise first_error from None
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    items = []
    for it in list(root.iter("item")) + list(root.iter("entry")):
        def first(*names):
            for n in names:
                e = it.find(n)
                if e is not None and (e.text or "").strip():
                    return e.text
            return ""
        link = first("link")
        if not link:
            for e in it.findall("link"):
                if e.get("href") and e.get("rel", "alternate") == "alternate":
                    link = e.get("href"); break
        body = first("encoded", "content", "description", "summary")
        date = ""
        for n in ("pubDate", "published", "updated", "date", "issued", "modified"):      # the first one that reads as a date
            e = it.find(n)
            date = _date(e.text) if e is not None else ""
            if date:
                break
        items.append((_text(first("title")), (link or "").strip(), date, _text(body)))
    return items


WEAK = set()         # lower-cased names that are also ordinary words ("Anonymous", "Kingdom"), from the last name_index()


def name_index():
    """lower-cased name or alias -> common name, for names specific enough to match in running text. Fills WEAK with
    the ones that are ordinary dictionary words kept because they are a row's own name: good enough to tag a post from
    a research feed, not good enough to keep a post from a filtered one."""
    idx = {}; WEAK.clear()
    generic = {"group", "team", "operation", "unknown", "apt", "the", "cyber", "army", "project", "shadow", "ghost", "lazarus group"}
    words = Path("/usr/share/dict/words")      # an alias that is an ordinary English word ("Backdoor", "Quantum") matches everything
    plain = {w.strip().lower() for w in words.read_text(errors="ignore").splitlines()} if words.exists() else set()
    plain |= {"backdoor", "quantum", "protect", "ability", "eight", "twelve", "unsafe", "combine", "moses", "silence", "chaos"}
    p = ROOT / "data/existing_names.txt"
    for line in (p.read_text().splitlines() if p.exists() else []):
        head, _, aliases = line.partition(" :: ")
        common = head.split(" [")[0].strip()
        for n in [common] + [a.strip() for a in aliases.split(",")]:
            n = re.sub(r"\s*\(.*?\)|\s*\([^)]*$", "", n).strip()      # "Name (Vendor)", and the first half of "Name (Vendor, 2026)"
            if len(n) < 5 or n.lower() in generic or n.isdigit():
                continue
            if "(" in n or ")" in n or sum(c.isalpha() for c in n) < 3:      # the second half of it: "2026)"
                continue
            if " " not in n and n.lower() in plain and not (n == common and n.lower() not in ("silence", "chaos", "twelve")):
                continue
            if " " not in n and n.lower() in plain:
                WEAK.add(n.lower())
            idx.setdefault(n.lower(), common)
    return idx


def name_pattern(idx):
    """One pattern for every name in the index, to be run over lower-cased text (several times faster than a
    case-insensitive pattern of this size, with the same matches)."""
    return re.compile(r"(?<![\w-])(" + "|".join(re.escape(n) for n in sorted(idx, key=len, reverse=True)) + r")(?![\w-])") if idx else None


ABOUT = re.compile(r"\bAPT|espionage|state[- ]sponsored|nation[- ]state|threat actor|intrusion|backdoor|malware|campaign|attribut|"
                   r"sanction|indict|spyware|zero[- ]day|North Korea|China|Chinese|Russia|Iran|DPRK|\bPRC\b|\bGRU\b|\bFSB\b|\bMSS\b|"
                   r"IRGC|hacktivis|phishing|ransomware|exploit|CVE-|advisory|wiper|botnet|stealer|implant|\bC2\b|supply chain", re.I)

# What a post on a general feed (press releases, news, a whole company blog) has to say to be kept when it names no
# existing row: state-directed or state-attributed activity, in the wording those sources use. Deliberately narrower than
# ABOUT above, which only decides how much of a kept post's summary is worth carrying.
_WHO = (r"(?:Chin(?:a|ese)|PRC|Russian?|Kremlin|Iran(?:ian)?|Tehran|North[- ]Korean?|DPRK|Pyongyang|Belarus(?:ian)?|Pakistani?|"
        r"India(?:n)?|Vietnam(?:ese)?|Turk(?:ey|ish)|Israeli?|Hamas|Hezbollah|Houthi|Syrian?|Ukrain(?:e|ian)|Taiwan(?:ese)?|"
        r"South[- ]Korean?)")
_CYBER = (r"(?:hack(?:er|ers|ed|ing)?|cyber[\w-]*|malware|ransomware|intrusions?|threat actors?|threat groups?|phishing|"
          r"botnet|spyware|computer (?:fraud|intrusion|network)|IT workers?|data breach|zero[- ]day)")
_CRIME = r"(?:hack(?:er|ers|ed|ing)?|cyber[\w-]*|malware|ransomware|intrusions?|computer (?:fraud|intrusion|network)|IT workers?)"
_LAW = r"(?:indict\w*|sanction\w*|charg(?:ed|es|ing)|unseal\w*|designat\w+|extradit\w+|arrest\w*|sentenc\w+|plead\w*|pleaded|reward)"
STATE = re.compile(
    r"(?-i:(?<![A-Za-z])APT(?:[- ]?[A-Z]?\d+|s)?(?![A-Za-z]))|advanced persistent threat|espionage|spyware|cyber[- ]?sp(?:y|ies|ying)|"
    r"state[- ](?:sponsored|backed|linked|aligned|affiliated|nexus|actors?|hackers?)|nation[- ]state|\w+-nexus\b|"
    r"government[- ]backed|foreign intelligence|intelligence (?:service|agency|agencies|officer)|military intelligence|"
    r"hacktivis|\bwiper\b|intrusion set|threat (?:group|cluster)|cyber ?(?:warfare|command|attack on)|influence operation|"
    r"\bUNC\d{3,5}\b|\bStorm-\d{4}\b|\bTA\d{3,4}\b|\bUAC-\d{4}\b|"
    r"\bGRU\b|\bFSB\b|\bSVR\b|\bMOIS\b|\bIRGC\b|Ministry of State Security|"
    r"Reconnaissance General Bureau|Revolutionary Guard|People's Liberation Army|"
    rf"\b{_WHO}\b[^.]{{0,60}}\b{_CYBER}|\b{_CYBER}\b[^.]{{0,60}}\b{_WHO}\b|"
    rf"\b{_LAW}\b.{{0,160}}\b{_CRIME}|\b{_CRIME}\b.{{0,160}}\b{_LAW}\b|"
    # the same in the languages the feeds are written in (no word boundaries: several of these scripts have none)
    r"шпионаж|кибершпион|шпионск|хактивис|прогосударствен|проправительствен|целев(?:ая|ые|ых|ой|ую) атак|APT-группир|"
    r"кибергруппир|хакерск\w+ групп|группировк\w+ (?-i:[A-Z])|"
    r"шпигун|кібершпигун|хакерськ\w+ угруповання|кібератак\w* на|"
    r"间谍|間諜|窃密|竊密|国家级|國家級|国家背景|國家支持|攻击组织|攻擊組織|黑客组织|駭客組織|駭客組織|境外势力|境外勢力|中國駭客|APT组织|APT組織|"
    r"定向攻击|針對性攻擊|(?:中國|中国|北韓|朝鲜|朝鮮|俄羅斯|俄罗斯|伊朗|國家|国家|政府)\S{0,6}(?:駭客|黑客)|(?:駭客|黑客)(?:組織|组织|集團|集团)|"
    r"(?:北朝鮮|中国|ロシア|イラン)[^。]{0,12}(?:攻撃|ハッカー|グループ|関与)|"
    r"標的型|攻撃グループ|攻撃者グループ|攻撃キャンペーン|スパイ|国家支援|国家背景|サイバー攻撃グループ|"
    r"북한|해킹\s?조직|해킹\s?그룹|공격\s?그룹|위협\s?그룹|스파이|첩보|국가\s?배후|김수키|라자루스|안다리엘|코니\b|"
    r"ריגול|איראנ|קבוצת תקיפה|קבוצת התקיפה|מדינתי|جاسوس|هکر|گروه هکری|حمله سایبری|"
    r"gián điệp|nhóm tin tặc|tấn công có chủ đích|tin tặc (?:Trung Quốc|Triều Tiên|Nga)", re.I | re.S)
FAILED = {}          # feed name -> why, for the feeds that gave nothing on the last collect()
STATS = {}           # feed name -> {items, kept, filtered_out, capped, newest, error}, from the last collect()
RETRY_WAIT = 8       # seconds before the one retry of a dropped connection


def fetch(url):
    """The feed's bytes. A dropped connection or a server error is tried once more (the uplink here drops for seconds
    at a time); a refusal (HTTP 4xx) is not, and neither is an oversized feed."""
    for attempt in (1, 2):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"})
            with urllib.request.urlopen(req, timeout=40) as r:
                raw = r.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("feed larger than the size cap")
            return raw
        except ValueError:
            raise
        except Exception as e:
            if attempt == 2 or 400 <= getattr(e, "code", 0) < 500:
                raise
            time.sleep(RETRY_WAIT)


def collect(since, log=print, today=None, fetch=None):
    """Posts dated `since` or later from every feed, newest first. Fills FAILED and STATS. `fetch` and `today` are
    for the self-test."""
    FAILED.clear(); STATS.clear()
    get = fetch or globals()["fetch"]
    ahead = ((today or dt.date.today()) + dt.timedelta(days=2)).isoformat()     # a date further ahead than this is a typo or an event notice
    idx = name_index()
    pat = name_pattern(idx)
    out, seen = [], set()
    specs = feed_specs()
    # read side by side, one request per host at a time; everything after the read happens in feeds.txt order, so the
    # result, the duplicates dropped and the log lines do not depend on which feed answered first
    locks = {urllib.parse.urlsplit(f["url"]).netloc.lower(): threading.Lock() for f in specs}

    def read(f):
        with locks[urllib.parse.urlsplit(f["url"]).netloc.lower()]:
            try:
                return parse(get(f["url"]))
            except Exception as e:
                return e
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(WORKERS, len(specs) or 1))) as pool:
        answers = list(pool.map(read, specs))
    for f, items in zip(specs, answers):
        name = f["name"]
        st = STATS[name] = dict(items=0, kept=0, filtered_out=0, capped=0, newest="", error="")
        if isinstance(items, Exception):
            e = items; code = getattr(e, "code", 0)
            why = f"refused (HTTP {code})" if code in (401, 403, 406, 429, 451) else f"{type(e).__name__}: {str(e)[:80]}"
            FAILED[name] = st["error"] = why
            log(f"feed FAILED {name}: {why}"); continue
        st["items"] = len(items)
        st["newest"] = max((d for _, _, d, _ in items if d and d <= ahead), default="")
        mine = []
        for title, link, date, body in items:
            if not link.startswith("http") or link in seen or not date or date < since or date > ahead:
                continue
            seen.add(link)
            named = {m.group(1) for m in pat.finditer((title + " " + body).lower())} if pat else set()
            rows = sorted({idx[n] for n in named})
            if f["filtered"] and not (named - WEAK) and not STATE.search(title + " " + body[:1500]):
                st["filtered_out"] += 1; continue
            # the research session reads this whole file, and re-reads it on every turn: a post that names a row or
            # is plainly about threat activity keeps a summary, anything else (product news, how-tos) only its title
            cut = 900 if rows else 500 if ABOUT.search(title + " " + body[:600]) else 0
            mine.append(dict(source=name, lang=f["lang"], title=title[:300], link=link, date=date, summary=body[:cut], rows=rows[:12]))
        if len(mine) > f["cap"]:                 # over the cap: posts naming a row first, then the newest
            mine.sort(key=lambda x: (bool(x["rows"]), x["date"]), reverse=True)
            st["capped"] = len(mine) - f["cap"]; mine = mine[:f["cap"]]
        st["kept"] = len(mine); out += mine
        log(f"feed {name}: {st['kept']} of {len(items)} since {since}"
            + (f", {st['filtered_out']} filtered out" if st["filtered_out"] else "") + (f", {st['capped']} over the cap" if st["capped"] else "")
            + (f", newest {st['newest']}" if st["newest"] else ", no dated items"))
    out.sort(key=lambda x: x["date"], reverse=True)
    return out


def update_health(path=None, today=None, count=True, stats=None, specs=None):
    """Fold the last collect() into the health file and return it:

        {feed name: {status: ok|stale|failed, why, newest, checked, last_ok, bad_runs}}

    `newest` is the newest item date the feed has ever shown here (kept through a failed run), `bad_runs` how many runs
    in a row it has been failing or stale. count=False records this run without counting it (a run where the network
    was down says nothing about the feeds). Feeds no longer in feeds.txt are dropped."""
    path = Path(path or HEALTH); today = today or dt.date.today()
    stats = STATS if stats is None else stats
    try:
        old = json.loads(path.read_text())
        old = old if isinstance(old, dict) else {}
    except (OSError, ValueError):
        old = {}
    new = {}
    for f in (feed_specs() if specs is None else specs):
        name = f["name"]; was = old.get(name) if isinstance(old.get(name), dict) else {}
        st = stats.get(name)
        if st is None:                           # not collected this run: carried over untouched
            if was:
                new[name] = was
            continue
        newest = max(st.get("newest") or "", str(was.get("newest") or ""))
        if st.get("error"):
            status, why = "failed", st["error"]
        elif not st.get("newest"):
            status, why = "stale", "no dated items in the feed"
        else:
            age = (today - dt.date.fromisoformat(st["newest"])).days
            status, why = ("stale", f"newest item {st['newest']}, {age} days old (limit {f['stale']})") if age > f["stale"] else ("ok", "")
        bad = 0 if status == "ok" else int(was.get("bad_runs") or 0) + (1 if count else 0)
        new[name] = dict(status=status, why=why, newest=newest, checked=today.isoformat(),
                         last_ok=today.isoformat() if status == "ok" else str(was.get("last_ok") or ""), bad_runs=bad)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(new, ensure_ascii=False, indent=1)); fh.flush(); os.fsync(fh.fileno())
    os.replace(tmp, path)
    return new


def load_health(path=None):
    try:
        h = json.loads(Path(path or HEALTH).read_text())
        return h if isinstance(h, dict) else {}
    except (OSError, ValueError):
        return {}


def unhealthy(health=None):
    """{feed name: why} for the feeds failing or stale on the last run."""
    health = load_health() if health is None else health
    return {n: f"{h['status']}: {h.get('why', '')}" for n, h in health.items() if isinstance(h, dict) and h.get("status") in ("failed", "stale")}


def chronic(health=None, runs=CHRONIC_RUNS):
    """{feed name: "N runs in a row, why"} for the feeds failing or stale for `runs` runs in a row or more: the ones
    worth a line in the owner's notification, because waiting has not fixed them."""
    health = load_health() if health is None else health
    return {n: f"{h['bad_runs']} runs in a row, {h['status']}: {h.get('why', '')}" for n, h in health.items()
            if isinstance(h, dict) and h.get("status") in ("failed", "stale") and int(h.get("bad_runs") or 0) >= runs}


def health_line(health=None):
    """One log line: how many feeds are failing or stale, by name."""
    health = load_health() if health is None else health
    failed = sorted(n for n, h in health.items() if h.get("status") == "failed")
    stale = sorted(n for n, h in health.items() if h.get("status") == "stale")
    if not failed and not stale:
        return f"all {len(health)} feeds answering and current"
    line = f"{len(failed) + len(stale)} of {len(health)} feeds failing or stale"
    line += f"; failing ({len(failed)}): {', '.join(failed)}" if failed else ""
    line += f"; stale ({len(stale)}): {', '.join(stale)}" if stale else ""
    again = sorted(chronic(health))
    return line + (f"; {CHRONIC_RUNS} or more runs in a row ({len(again)}): {', '.join(again)}" if again else "")


if __name__ == "__main__":
    # a look at the feeds by hand: writes work/feeds.json but leaves the health file and its run counts alone
    since = sys.argv[1] if len(sys.argv) > 1 else (dt.date.today() - dt.timedelta(days=16)).isoformat()
    res = collect(since)
    dst = ROOT / "work/feeds.json"; dst.parent.mkdir(exist_ok=True)
    dst.write_text(json.dumps(res, ensure_ascii=False, indent=1))
    print(f"{len(res)} posts -> {dst}; {sum(1 for x in res if x['rows'])} mention an existing row")
