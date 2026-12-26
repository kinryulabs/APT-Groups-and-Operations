#!/usr/bin/env python3
"""Check whether the workbook's source links still resolve, a slice at a time.

    python scripts/linkcheck.py --actors build/actors.json --forces build/forces.json \
        --state work/links.json --limit 300 [--out work/dead_links.json] [--workers 8] [--timeout 20]

Each call checks the --limit URLs checked longest ago (never-checked first) and keeps, per URL, in the
state file: checked (date), status, detail, failures (consecutive checks that were not "ok"),
first_failure (date that run of failures began) and gone_since (date of the first "gone" not followed
by an "ok"). A link is dead only when it is "gone" now and gone_since is at least 7 days back, so it
takes two checks a week apart to flag anything.

Statuses: ok (2xx/3xx), gone (404, 410, host name does not exist), refused (401/403/429/999 and other
4xx: the site turned an honest robot away, which says nothing about the page), error (timeout, 5xx,
TLS, connection). The agent string is honest and nothing here tries to get round a refusal.

Exit status is 0 unless the arguments or input files are wrong: an outage must not fail a pipeline.
When more than half of a call's checks could not reach anything, nothing is recorded.
Standard library only."""
import argparse, datetime as dt, hashlib, http.client, json, os, socket, ssl, sys, threading, time
import urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

USER_AGENT = "apt-sheet-linkcheck/1.0"
CONFIRM_DAYS = 7
HEAD_FALLBACK = {400, 403, 404, 405, 410, 501}   # HEAD answers worth asking again with GET; never 401/429
GET_BYTES = 2048


# ---------------------------------------------------------------- pure parts

def collect_links(actors, forces):
    """{url: [(kind, name), ...]} for every http(s) link in the two row lists, in row order."""
    out = {}
    for kind, key, rows in (("actor", "common_name", actors), ("force", "unit", forces)):
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            links = row.get("links") or []
            for url in ([links] if isinstance(links, str) else links):
                if not isinstance(url, str):
                    continue
                url = url.strip()
                if urllib.parse.urlsplit(url).scheme.lower() not in ("http", "https") or not host_of(url):
                    continue
                owner = (kind, str(row.get(key) or ""))
                if owner not in out.setdefault(url, []):
                    out[url].append(owner)
    return out


def host_of(url):
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def choose(urls, state, limit):
    """The `limit` URLs checked longest ago, never-checked first. Ties are broken by a hash of the URL,
    so one call's slice is spread over many hosts instead of walking one site alphabetically."""
    def key(u):
        return ((state.get(u) or {}).get("checked") or "", hashlib.sha1(u.encode("utf-8", "replace")).hexdigest())
    return sorted(set(urls), key=key)[:max(0, limit)]


def classify(code, err=None):
    """Status for one final answer: an HTTP code, or (code None) an error word from the fetch function."""
    if err:
        return "gone" if err == "dns" else "error"
    if code is None:
        return "error"
    if 200 <= code < 400:
        return "ok"
    if code in (404, 410):
        return "gone"
    if code == 408 or 500 <= code < 600:
        return "error"
    if 400 <= code < 500 or code == 999:
        return "refused"
    return "error"


def detail_of(code, err=None):
    return err or (str(code) if code is not None else "none")


def record(entry, status, detail, today):
    """The state entry after one more check. `today` is a date; `entry` may be None."""
    day = today.isoformat()
    new = {"checked": day, "status": status, "detail": detail, "failures": 0, "first_failure": None, "gone_since": None}
    old = entry or {}
    if status != "ok":
        new["failures"] = int(old.get("failures") or 0) + 1
        new["first_failure"] = old.get("first_failure") or day
        # refused/error say nothing either way, so they neither start nor clear a run of "gone"; only "ok" clears it
        new["gone_since"] = old.get("gone_since") or (day if status == "gone" else None)
    return new


def is_dead(entry, min_days=CONFIRM_DAYS):
    """Gone at the last check, and first seen gone at least `min_days` before that check."""
    if not entry or entry.get("status") != "gone" or not entry.get("gone_since") or not entry.get("checked"):
        return False
    try:
        return (dt.date.fromisoformat(entry["checked"]) - dt.date.fromisoformat(entry["gone_since"])).days >= min_days
    except (TypeError, ValueError):
        return False


def network_down(results):
    """True when more than half of a call's checks reached nothing. A resolver that cannot be reached makes
    every name look missing, so name failures count here along with errors."""
    bad = sum(1 for status, detail in results.values() if status == "error" or detail == "dns")
    return bool(results) and bad * 2 > len(results)


def dead_links(links, state):
    """Rows for dead_links.json: one per (actor or unit, URL) whose URL is confirmed dead, sorted by name."""
    out = []
    for url, owners in links.items():
        e = state.get(url)
        if is_dead(e):
            for kind, name in owners:
                out.append({("common_name" if kind == "actor" else "unit"): name, "kind": kind, "url": url,
                            "status": f"gone ({e.get('detail')})", "since": e["gone_since"]})
    return sorted(out, key=lambda r: ((r.get("common_name") or r.get("unit") or "").casefold(), r["kind"], r["url"]))


class HostLimiter:
    """At most `per_host` requests in flight to one host, and their starts at least `delay` seconds apart.
    Use as: with limiter.request(host): ... The clock and sleep can be swapped for tests."""

    def __init__(self, per_host=2, delay=1.0, clock=time.monotonic, sleep=time.sleep):
        self.per_host, self.delay, self.clock, self.sleep = per_host, delay, clock, sleep
        self._lock, self._slots, self._next = threading.Lock(), {}, {}

    def wait_for(self, host):
        """Book the next start time for `host` and return how long the caller must wait for it."""
        with self._lock:
            now = self.clock()
            start = max(now, self._next.get(host, now))
            self._next[host] = start + self.delay
            return start - now

    def request(self, host):
        with self._lock:
            slot = self._slots.setdefault(host, threading.BoundedSemaphore(self.per_host))
        return _Slot(self, host, slot)


class _Slot:
    def __init__(self, limiter, host, slot):
        self.limiter, self.host, self.slot = limiter, host, slot

    def __enter__(self):
        self.slot.acquire()
        wait = self.limiter.wait_for(self.host)
        if wait > 0:
            self.limiter.sleep(wait)

    def __exit__(self, *exc):
        self.slot.release()


def check_url(url, fetch, limiter=None, timeout=20, sleep=time.sleep, retry_pause=3.0):
    """(status, detail) for one URL. `fetch(url, method, timeout)` returns (code, None) or (None, error word),
    the words being dns, dns-temp, timeout, tls, conn, badurl. HEAD first; GET when HEAD is not allowed,
    turned away or failed; one retry after a pause for timeouts, connection errors and 5xx."""
    host = host_of(url)

    def ask(method):
        if limiter is None:
            return fetch(url, method, timeout)
        with limiter.request(host):
            return fetch(url, method, timeout)

    def attempt():
        code, err = ask("HEAD")
        if (err and err not in ("dns", "badurl")) or code in HEAD_FALLBACK:
            code, err = ask("GET")
        return code, err

    code, err = attempt()
    if err in ("timeout", "conn", "dns-temp") or (code is not None and (code == 408 or 500 <= code < 600)):
        sleep(retry_pause)
        code, err = attempt()
    return classify(code, err), detail_of(code, err)


def check_many(urls, fetch, workers=8, timeout=20, limiter=None, sleep=time.sleep, retry_pause=3.0):
    """{url: (status, detail)} for the given URLs, checked by a small pool under the per-host limiter."""
    limiter = limiter or HostLimiter()

    def one(u):
        try:
            return check_url(u, fetch, limiter, timeout, sleep, retry_pause)
        except Exception as e:                                  # a fault in one check must not lose the call
            return "error", f"internal: {type(e).__name__}"

    if not urls:
        return {}
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        return dict(zip(urls, pool.map(one, urls)))


# ---------------------------------------------------------------- network

def request_url(url):
    """The URL as it is sent: no fragment, host in IDNA form, other non-ASCII characters and spaces percent-encoded."""
    p = urllib.parse.urlsplit(url)
    host = p.hostname.encode("idna").decode("ascii")
    if ":" in host:
        host = f"[{host}]"
    netloc = host + (f":{p.port}" if p.port else "")
    if p.username:
        netloc = urllib.parse.quote(p.username) + (":" + urllib.parse.quote(p.password) if p.password else "") + "@" + netloc
    safe = "/%:@!$&'()*+,;=~-._"
    return urllib.parse.urlunsplit((p.scheme.lower(), netloc, urllib.parse.quote(p.path, safe=safe),
                                    urllib.parse.quote(p.query, safe=safe + "?"), ""))


def _error_word(e):
    r = getattr(e, "reason", e) if isinstance(e, urllib.error.URLError) else e
    if isinstance(r, socket.gaierror):
        return "dns" if r.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)) else "dns-temp"
    if isinstance(r, ssl.SSLError):                             # before OSError: certificate and handshake faults
        return "tls"
    if isinstance(r, (TimeoutError, socket.timeout)) or "timed out" in str(r).lower():
        return "timeout"
    if isinstance(r, (ValueError, UnicodeError)) and not isinstance(r, http.client.HTTPException):
        return "badurl"
    return "conn"


def http_fetch(url, method, timeout):
    """One real request, redirects followed. (final HTTP code, None) or (None, error word). GET asks for the
    first bytes only and reads no more than one of them."""
    try:
        headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        if method == "GET":
            headers["Range"] = f"bytes=0-{GET_BYTES - 1}"
        req = urllib.request.Request(request_url(url), headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if method == "GET":
                resp.read(1)
            return resp.status, None
    except urllib.error.HTTPError as e:
        try:
            e.close()
        except Exception:
            pass
        return e.code, None
    except Exception as e:
        return None, _error_word(e)


# ---------------------------------------------------------------- files and the call itself

def load_state(path):
    """The per-URL state, {} when there is none. A file that does not parse is moved aside, not overwritten."""
    path = Path(path)
    if not path.exists():
        return {}, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        urls = data["urls"]
        if not isinstance(urls, dict):
            raise ValueError("urls is not an object")
        return urls, None
    except (ValueError, KeyError, TypeError) as e:
        aside = path.with_name(path.name + ".corrupt")
        os.replace(path, aside)
        return {}, f"state file did not parse ({type(e).__name__}); moved to {aside} and starting again"


def write_json(path, obj):
    """Atomic: write beside the target, then os.replace."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=1, ensure_ascii=False, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def summary_line(s):
    line = (f"linkcheck: checked {s['checked']} of {s['total']}: ok {s['ok']}, gone {s['gone']}, refused {s['refused']}, "
            f"error {s['error']}, dead-confirmed {s['dead']}")
    if s["network_down"]:
        line += "; more than half could not be reached, so the network is taken to be down: nothing recorded for this call"
    return line


def run(actors, forces, state_path, out_path, limit=300, workers=8, timeout=20, fetch=http_fetch, today=None,
        limiter=None, sleep=time.sleep, retry_pause=3.0):
    """One call: choose, check, record, write both files. `actors` and `forces` are the row lists. Returns a dict:
    total, checked, ok, gone, refused, error, dead (confirmed-dead URLs among the current links), network_down,
    results {url: (status, detail)}, dead_rows (what was written to out_path), note."""
    today = today or dt.date.today()
    links = collect_links(actors, forces)
    state, note = load_state(state_path)
    results = check_many(choose(links, state, limit), fetch, workers, timeout, limiter, sleep, retry_pause)
    down = network_down(results)
    if not down:
        for url, (status, detail) in results.items():
            state[url] = record(state.get(url), status, detail, today)
    rows = dead_links(links, state)
    if not down:
        write_json(state_path, {"version": 1, "urls": state})
        write_json(out_path, rows)
    s = {"total": len(links), "checked": len(results), "network_down": down, "results": results, "dead_rows": rows,
         "dead": len({r["url"] for r in rows}), "note": note}
    for name in ("ok", "gone", "refused", "error"):
        s[name] = sum(1 for status, _ in results.values() if status == name)
    return s


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check a slice of the workbook's links; see the module docstring.")
    ap.add_argument("--actors", required=True)
    ap.add_argument("--forces", required=True)
    ap.add_argument("--state", required=True, help="per-URL state file, e.g. work/links.json")
    ap.add_argument("--out", default="work/dead_links.json", help="where the confirmed-dead list is written")
    ap.add_argument("--limit", type=int, default=300)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--timeout", type=float, default=20)
    ap.add_argument("--host-delay", type=float, default=1.0, help="seconds between request starts to one host")
    ap.add_argument("--verbose", action="store_true", help="also list every result that was not ok")
    a = ap.parse_args(argv)
    if a.limit < 0 or a.workers < 1 or a.timeout <= 0 or a.host_delay < 0:
        ap.error("--limit must be 0 or more, --workers 1 or more, --timeout above 0, --host-delay 0 or more")
    rows = []
    for name in (a.actors, a.forces):
        try:
            data = json.loads(Path(name).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            ap.error(f"cannot read {name}: {e}")
        if not isinstance(data, list):
            ap.error(f"{name} is not a list of rows")
        rows.append(data)
    try:
        s = run(rows[0], rows[1], a.state, a.out, a.limit, a.workers, a.timeout, limiter=HostLimiter(2, a.host_delay))
    except Exception as e:                                      # never fail the pipeline over a link check
        print(f"linkcheck: stopped without recording: {type(e).__name__}: {e}")
        return 0
    if s["note"]:
        print(f"linkcheck: {s['note']}")
    if a.verbose:
        for url, (status, detail) in sorted(s["results"].items(), key=lambda kv: (kv[1][0], host_of(kv[0]), kv[0])):
            if status != "ok":
                print(f"  {status:8} {detail:10} {url}")
    print(summary_line(s))
    return 0


if __name__ == "__main__":
    sys.exit(main())
