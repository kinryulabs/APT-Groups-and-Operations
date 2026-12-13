#!/usr/bin/env python3
"""Collect what vendors and governments published since the last refresh, from their RSS/Atom feeds.

The research session cannot open several vendor sites (they refuse automated page fetches), and left to itself it
samples listings instead of reading them. This gives it a complete, dated list to work through:

    work/feeds.json   [{source, lang, title, link, date, summary, rows}]   newest first

`rows` names the existing rows a post mentions (by common name or alias), so the researcher knows where it belongs.
Feeds are untrusted input: size-capped, parsed as data, never executed. A feed that fails is logged and skipped.
"""
import datetime as dt, email.utils, html, json, re, sys, time, urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAX_BYTES = 12_000_000
UA = "feed-reader/1.0"


def feed_list():
    out = []
    for line in (ROOT / "pipeline/feeds.txt").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            name, lang, url = [x.strip() for x in line.split("|", 2)]
            out.append((name, lang, url))
    return out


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
        m = re.match(r"(\d{4})-(\d\d)-(\d\d)", s)
        return "-".join(m.groups()) if m else ""


def parse(raw):
    """RSS 2.0, RSS 1.0 and Atom -> [(title, link, date, summary)]. Namespaces are ignored."""
    root = ET.fromstring(raw)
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
        items.append((_text(first("title")), (link or "").strip(), _date(first("pubDate", "published", "updated", "date")), _text(body)))
    return items


def name_index():
    """lower-cased name or alias -> common name, for names specific enough to match in running text."""
    idx = {}
    generic = {"group", "team", "operation", "unknown", "apt", "the", "cyber", "army", "project", "shadow", "ghost", "lazarus group"}
    words = Path("/usr/share/dict/words")      # an alias that is an ordinary English word ("Backdoor", "Quantum") matches everything
    plain = {w.strip().lower() for w in words.read_text(errors="ignore").splitlines()} if words.exists() else set()
    plain |= {"backdoor", "quantum", "protect", "ability", "eight", "twelve", "unsafe", "combine", "moses", "silence", "chaos"}
    p = ROOT / "data/existing_names.txt"
    for line in (p.read_text().splitlines() if p.exists() else []):
        head, _, aliases = line.partition(" :: ")
        common = head.split(" [")[0].strip()
        for n in [common] + [a.strip() for a in aliases.split(",")]:
            n = re.sub(r"\s*\(.*?\)", "", n).strip()
            if len(n) < 5 or n.lower() in generic or n.isdigit():
                continue
            if " " not in n and n.lower() in plain and not (n == common and n.lower() not in ("silence", "chaos", "twelve")):
                continue
            idx.setdefault(n.lower(), common)
    return idx


ABOUT = re.compile(r"\bAPT|espionage|state[- ]sponsored|nation[- ]state|threat actor|intrusion|backdoor|malware|campaign|attribut|"
                   r"sanction|indict|spyware|zero[- ]day|North Korea|China|Chinese|Russia|Iran|DPRK|\bPRC\b|\bGRU\b|\bFSB\b|\bMSS\b|"
                   r"IRGC|hacktivis|phishing|ransomware|exploit|CVE-|advisory|wiper|botnet|stealer|implant|\bC2\b|supply chain", re.I)
FAILED = {}          # feed name -> why, for the feeds that gave nothing on the last collect()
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


def collect(since, log=print):
    FAILED.clear()
    idx = name_index()
    pat = re.compile(r"(?<![\w-])(" + "|".join(re.escape(n) for n in sorted(idx, key=len, reverse=True)) + r")(?![\w-])", re.I) if idx else None
    out, seen = [], set()
    for name, lang, url in feed_list():
        try:
            items = parse(fetch(url))
        except Exception as e:
            FAILED[name] = f"{type(e).__name__}: {str(e)[:80]}"
            log(f"feed FAILED {name}: {FAILED[name]}"); continue
        kept = 0
        for title, link, date, body in items:
            if not link.startswith("http") or link in seen or not date or date < since:
                continue
            seen.add(link); kept += 1
            rows = sorted({idx[m.group(1).lower()] for m in pat.finditer(title + " " + body)}) if pat else []
            # the research session reads this whole file, and re-reads it on every turn: a post that names a row or
            # is plainly about threat activity keeps a summary, anything else (product news, how-tos) only its title
            cut = 900 if rows else 500 if ABOUT.search(title + " " + body[:600]) else 0
            out.append(dict(source=name, lang=lang, title=title[:300], link=link, date=date, summary=body[:cut], rows=rows[:12]))
        log(f"feed {name}: {kept} of {len(items)} since {since}")
    out.sort(key=lambda x: x["date"], reverse=True)
    return out


if __name__ == "__main__":
    since = sys.argv[1] if len(sys.argv) > 1 else (dt.date.today() - dt.timedelta(days=16)).isoformat()
    res = collect(since)
    dst = ROOT / "work/feeds.json"; dst.parent.mkdir(exist_ok=True)
    dst.write_text(json.dumps(res, ensure_ascii=False, indent=1))
    print(f"{len(res)} posts -> {dst}; {sum(1 for x in res if x['rows'])} mention an existing row")
