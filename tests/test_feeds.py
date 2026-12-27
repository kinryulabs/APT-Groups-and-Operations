#!/usr/bin/env python3
"""Self-test for the feed intake. Run: python tests/test_feeds.py
Never touches the network: feeds.txt, the fetch function, the name list and the date are all faked."""
import datetime as dt, json, sys, tempfile, threading, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "pipeline"))
import feeds as F                                               # noqa: E402

TODAY = dt.date(2026, 12, 28)


def day(n):
    """The date n days before TODAY, ISO."""
    return (TODAY - dt.timedelta(days=n)).isoformat()


def rss(items):
    """An RSS document from [(title, link, iso date, body)]."""
    out = ["<?xml version='1.0' encoding='UTF-8'?><rss version='2.0'><channel><title>t</title>"]
    for title, link, date, body in items:
        out.append(f"<item><title>{title}</title><link>{link}</link><pubDate>{date}</pubDate><description>{body}</description></item>")
    return ("".join(out) + "</channel></rss>").encode()


class World:
    """feeds.txt, the name list and the fetch function replaced for one test; everything is put back on exit."""

    def __init__(self, lines, answers, names=("Sandworm Team :: Voodoo Bear, Seashell Blizzard", "KINGDOM :: ", "APT28 :: Fancy Bear (CrowdStrike, 2026)")):
        self.lines, self.answers, self.names, self.calls = lines, answers, names, []

    def __enter__(self):
        self.dir = tempfile.TemporaryDirectory()
        root = Path(self.dir.name)
        (root / "pipeline").mkdir(); (root / "data").mkdir()
        (root / "pipeline/feeds.txt").write_text("\n".join(self.lines) + "\n")
        (root / "data/existing_names.txt").write_text("\n".join(self.names) + "\n")
        self.saved = (F.ROOT, F.HEALTH)
        F.ROOT, F.HEALTH = root, root / "work/feed_health.json"
        self.health = F.HEALTH
        return self

    def __exit__(self, *a):
        F.ROOT, F.HEALTH = self.saved
        self.dir.cleanup()

    def fetch(self, url):
        self.calls.append(url)
        ans = self.answers[url]
        if isinstance(ans, Exception):
            raise ans
        return ans

    def collect(self, since=None, **kw):
        self.log = []
        return F.collect(since or day(21), log=self.log.append, today=TODAY, fetch=self.fetch, **kw)


class Refused(Exception):
    code = 403


# ---------------------------------------------------------------- feeds.txt

def test_three_column_lines_still_read():
    specs = F.feed_specs("# comment\n\nOld Vendor | en | https://v.example/feed\n")
    assert specs == [dict(name="Old Vendor", lang="en", url="https://v.example/feed", filtered=False, cap=F.CAP, stale=F.STALE_DAYS)], specs


def test_fourth_column_options():
    specs = F.feed_specs("A | en | https://a.example/f | filtered\nB | ru | https://b.example/f | cap=7 stale=120\nC | ja | https://c.example/f | stale=90 filtered cap=3\n")
    assert [(s["filtered"], s["cap"], s["stale"]) for s in specs] == [(True, F.CAP, F.STALE_DAYS), (False, 7, 120), (True, 3, 90)], specs


def test_pipe_inside_a_url_is_not_an_options_column():
    specs = F.feed_specs("A | en | https://a.example/f?tags=x|y\nB | en | https://b.example/f?tags=x|y | filtered\n")
    assert [(s["url"], s["filtered"]) for s in specs] == [("https://a.example/f?tags=x|y", False), ("https://b.example/f?tags=x|y", True)], specs


def test_bad_lines_are_skipped_not_fatal():
    import contextlib, io
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        specs = F.feed_specs("only two | columns\nNo URL | en | ftp://x\nGood | en | https://g.example/f\nGood | en | https://again.example/f\n")
    assert [s["name"] for s in specs] == ["Good"], specs
    assert err.getvalue().count("line skipped") == 3, err.getvalue()


def test_feed_list_keeps_its_old_shape():
    with World(["A | en | https://a.example/f | filtered cap=2"], {}):
        assert F.feed_list() == [("A", "en", "https://a.example/f")], F.feed_list()


def test_the_real_feeds_txt_parses_and_has_no_duplicates():
    import contextlib, io
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        specs = F.feed_specs()
    assert not err.getvalue(), err.getvalue()
    assert len(specs) >= 29 and len({s["url"] for s in specs}) == len(specs) == len({s["name"] for s in specs})


# ---------------------------------------------------------------- parsing

def test_undefined_html_entities_are_tolerated():
    raw = b"<?xml version='1.0' encoding='UTF-8'?><rss><channel><item><title>Caf&eacute;&nbsp;&mdash; A&amp;B</title><link>https://v.example/a</link><pubDate>Tue, 01 Dec 2026 10:00:00 GMT</pubDate><description>R&rsquo;s &bogus; text</description></item></channel></rss>"
    assert F.parse(raw) == [("Caf\u00e9 \u2014 A&B", "https://v.example/a", "2026-12-01", "R\u2019s &bogus; text")], F.parse(raw)


def test_bare_ampersand_junk_before_the_xml_and_control_characters():
    raw = b"\xef\xbb\xbf\n  <?xml version='1.0'?><rss><channel><item><title>AT&T \x0b breach</title><link>https://v.example/a?x=1&y=2</link><pubDate>2026-12-02T08:00:00Z</pubDate></item></channel></rss>"
    assert F.parse(raw) == [("AT&T breach", "https://v.example/a?x=1&y=2", "2026-12-02", "")], F.parse(raw)


def test_declared_encoding_survives_the_repair():
    raw = "<?xml version='1.0' encoding='windows-1251'?><rss><channel><item><title>Шпионаж&nbsp;APT</title><link>https://v.example/r</link><pubDate>2026-12-03</pubDate></item></channel></rss>".encode("cp1251")
    assert F.parse(raw) == [("Шпионаж APT", "https://v.example/r", "2026-12-03", "")], F.parse(raw)


def test_well_formed_feeds_are_not_touched_by_the_repair():
    real, calls = F._repair, []
    F._repair = lambda raw: calls.append(1) or real(raw)
    try:
        F.parse(rss([("T", "https://v.example/a", "2026-12-01", "B")]))
    finally:
        F._repair = real
    assert not calls


def test_a_feed_broken_beyond_repair_raises_the_first_error():
    try:
        F.parse(b"<rss><channel><item><title>x</item></channel></rss>")
    except F.ET.ParseError as e:
        assert "mismatched" in str(e), e
    else:
        raise AssertionError("must raise")


def test_an_html_page_is_not_a_feed():
    for raw in (b"<!DOCTYPE html><html><head></head><body><item><title>x</title></item></body></html>", b"\n <html><body>challenge</body></html>"):
        try:
            F.parse(raw)
        except ValueError as e:
            assert "HTML page" in str(e), e
        else:
            raise AssertionError("an HTML page must not parse as an empty feed")


def test_dates_in_other_shapes():
    assert F._date("2026/12/05 10:00") == "2026-12-05" and F._date("2026.12.05") == "2026-12-05"
    assert F._date("2026-13-45") == "" and F._date("yesterday") == "" and F._date("") == ""
    raw = b"<feed xmlns='http://www.w3.org/2005/Atom'><entry><title>T</title><link href='https://v.example/b'/><published>not a date</published><updated>2026-11-30T00:00:00Z</updated></entry></feed>"
    assert F.parse(raw) == [("T", "https://v.example/b", "2026-11-30", "")], F.parse(raw)


# ---------------------------------------------------------------- filter and cap

NOISE = [("Quarterly results and a new office", "https://n.example/1", day(1), "Nothing to see."),
         ("Man sentenced for wire fraud", "https://n.example/2", day(2), "A fraud case."),
         ("Patch Tuesday fixes 80 bugs", "https://n.example/3", day(2), "Update now.")]
SIGNAL = [("Two nationals indicted for hacking campaign", "https://n.example/4", day(3), "Charges unsealed."),
          ("New loader seen", "https://n.example/5", day(3), "Seashell Blizzard is behind it."),
          ("State-sponsored actors target telecoms", "https://n.example/6", day(4), "Espionage."),
          ("Treasury sanctions firm behind cyber intrusions", "https://n.example/7", day(5), "Designated today.")]


def test_filtered_feed_keeps_only_rows_and_state_activity():
    with World(["News | en | https://n.example/feed | filtered"], {"https://n.example/feed": rss(NOISE + SIGNAL)}) as w:
        res = w.collect()
        assert sorted(x["link"][-1] for x in res) == ["4", "5", "6", "7"], [x["title"] for x in res]
        assert [x["rows"] for x in res if x["link"].endswith("/5")] == [["Sandworm Team"]], res
        st = F.STATS["News"]
        assert (st["items"], st["kept"], st["filtered_out"], st["capped"]) == (7, 4, 3, 0), st
        assert "3 filtered out" in w.log[0], w.log


def test_unfiltered_feed_keeps_everything_in_the_window():
    with World(["Vendor | en | https://n.example/feed"], {"https://n.example/feed": rss(NOISE + SIGNAL + [("Old", "https://n.example/old", day(40), "x")])}) as w:
        res = w.collect()
        assert len(res) == 7 and F.STATS["Vendor"]["filtered_out"] == 0, F.STATS
        assert res == sorted(res, key=lambda x: x["date"], reverse=True)


def test_an_ordinary_word_that_is_also_a_row_does_not_pass_the_filter():
    items = [("A statement on the United Kingdom budget", "https://n.example/k", day(1), "The kingdom of spreadsheets.")]
    with World(["News | en | https://n.example/feed | filtered", "Vendor | en | https://v.example/feed"],
               {"https://n.example/feed": rss(items), "https://v.example/feed": rss([(t, l + "v", d, b) for t, l, d, b in items])}) as w:
        real = F.name_index

        def with_weak():
            idx = real(); F.WEAK.add("kingdom"); return idx
        F.name_index = with_weak
        try:
            res = w.collect()
        finally:
            F.name_index = real
        assert [(x["source"], x["rows"]) for x in res] == [("Vendor", ["KINGDOM"])], res


def test_half_an_alias_in_parentheses_is_not_a_name():
    with World([], {}):
        idx = F.name_index()
    assert "2026)" not in idx and "fancy bear" in idx and idx["voodoo bear"] == "Sandworm Team" and idx["fancy bear"] == "APT28", sorted(idx)


def test_state_pattern():
    yes = ["APT41 moves to edge devices", "A cyber-espionage campaign", "state-backed hackers", "Nation-state actors", "North Korean IT workers scheme",
           "Chinese hackers breach ministry", "malware linked to Iran", "GRU officers charged", "UNC5221 exploits a VPN", "Storm-2603 ransomware",
           "Sanctions on a cyber actor", "indicted over computer intrusion", "Кибершпионаж против госорганов", "APT-группировка атакует", "UAC-0050 атакує",
           "的APT组织攻击", "中國駭客入侵電信商", "北朝鮮のハッカー集団による攻撃", "標的型攻撃の分析", "북한 해킹조직 김수키", "קבוצת תקיפה איראנית", "گروه هکری وابسته",
           "nhóm tin tặc tấn công"]
    no = ["Patch Tuesday fixes a zero-day", "Man sentenced for drug trafficking", "apt-get upgrade tips", "ADAPTIVE security posture", "Quarterly earnings",
          "Ransomware hits a hospital", "China opens a new trade office", "How to choose a password manager", "세일 이벤트 안내", "新製品のお知らせ", "RGB keyboards compared"]
    wrong = [t for t in yes if not F.STATE.search(t)] + ["!" + t for t in no if F.STATE.search(t)]
    assert not wrong, wrong


def test_cap_keeps_posts_that_name_a_row_then_the_newest():
    items = [(f"Report {i}", f"https://b.example/{i}", day(i), "Sandworm Team again" if i == 9 else "text") for i in range(1, 11)]
    with World(["Big | en | https://b.example/feed | cap=4"], {"https://b.example/feed": rss(items)}) as w:
        res = w.collect()
        assert [x["link"].rsplit("/", 1)[1] for x in res] == ["1", "2", "3", "9"], [x["link"] for x in res]
        assert F.STATS["Big"]["capped"] == 6 and F.STATS["Big"]["kept"] == 4 and "6 over the cap" in w.log[0], (F.STATS, w.log)


def test_default_cap_stops_a_flood():
    items = [(f"Report {i}", f"https://b.example/{i}", day(i % 20), "text") for i in range(800)]
    with World(["Flood | en | https://b.example/feed"], {"https://b.example/feed": rss(items)}) as w:
        assert len(w.collect()) == F.CAP and F.STATS["Flood"]["capped"] == 800 - F.CAP


def test_future_and_undated_items_do_not_count():
    items = [("Event next spring", "https://e.example/1", "2027-03-01", "x"), ("No date", "https://e.example/2", "", "x"), ("Real", "https://e.example/3", day(50), "x")]
    with World(["E | en | https://e.example/feed"], {"https://e.example/feed": rss(items)}) as w:
        assert w.collect() == [] and F.STATS["E"]["newest"] == day(50), F.STATS


# ---------------------------------------------------------------- health

def health_world(extra=()):
    lines = ["Fresh | en | https://f.example/feed", "Quiet | en | https://q.example/feed", "Slow | en | https://s.example/feed | stale=120",
             "Down | en | https://d.example/feed", "Empty | en | https://e.example/feed", "Wall | en | https://w.example/feed", *extra]
    answers = {"https://f.example/feed": rss([("a", "https://f.example/1", day(3), "x")]),
               "https://q.example/feed": rss([("a", "https://q.example/1", day(89), "x"), ("b", "https://q.example/2", day(200), "x")]),
               "https://s.example/feed": rss([("a", "https://s.example/1", day(89), "x")]),
               "https://d.example/feed": ConnectionResetError("reset by peer"),
               "https://e.example/feed": rss([]),
               "https://w.example/feed": Refused("HTTP Error 403: Forbidden")}
    return World(lines, answers)


def test_stale_failed_and_ok():
    with health_world() as w:
        w.collect()
        h = F.update_health(today=TODAY)
        assert {n: x["status"] for n, x in h.items()} == dict(Fresh="ok", Quiet="stale", Slow="ok", Down="failed", Empty="stale", Wall="failed"), h
        assert h["Quiet"]["newest"] == day(89) and "89 days old (limit 45)" in h["Quiet"]["why"], h["Quiet"]
        assert h["Empty"]["why"] == "no dated items in the feed" and h["Wall"]["why"] == "refused (HTTP 403)", h
        assert h["Fresh"]["bad_runs"] == 0 and h["Fresh"]["last_ok"] == TODAY.isoformat() and h["Down"]["bad_runs"] == 1 and h["Down"]["last_ok"] == ""
        assert json.loads(w.health.read_text()) == h and F.load_health() == h
        assert set(F.FAILED) == {"Down", "Wall"} and sorted(F.unhealthy(h)) == ["Down", "Empty", "Quiet", "Wall"], (F.FAILED, F.unhealthy(h))
        line = F.health_line(h)
        assert line == "4 of 6 feeds failing or stale; failing (2): Down, Wall; stale (2): Empty, Quiet", line


def test_all_well_line():
    with World(["Fresh | en | https://f.example/feed"], {"https://f.example/feed": rss([("a", "https://f.example/1", day(3), "x")])}) as w:
        w.collect()
        assert F.health_line(F.update_health(today=TODAY)) == "all 1 feeds answering and current"


def test_three_runs_in_a_row_is_called_out():
    with health_world() as w:
        for run in (1, 2):
            w.collect(); h = F.update_health(today=TODAY + dt.timedelta(days=14 * (run - 1)))
            assert F.chronic(h) == {} and h["Quiet"]["bad_runs"] == run, (run, h)
        w.collect(); h = F.update_health(today=TODAY + dt.timedelta(days=28))
        again = F.chronic(h)
        assert sorted(again) == ["Down", "Empty", "Quiet", "Wall"] and again["Down"].startswith("3 runs in a row, failed: ConnectionResetError"), again
        assert F.chronic() == again                                     # read back from the file, for the notification
        assert F.health_line(h).endswith("; 3 or more runs in a row (4): Down, Empty, Quiet, Wall"), F.health_line(h)
        # Slow went past its own limit by now (89 + 28 days = 117 is still inside 120): not stale, never chronic
        assert h["Slow"]["status"] == "ok" and h["Slow"]["bad_runs"] == 0


def test_a_good_run_resets_the_count_and_newest_is_remembered():
    with health_world() as w:
        w.collect(); F.update_health(today=TODAY)
        w.collect(); h = F.update_health(today=TODAY)
        assert h["Down"]["bad_runs"] == 2 and h["Down"]["newest"] == ""
        w.answers["https://d.example/feed"] = rss([("back", "https://d.example/1", day(1), "x")])
        w.collect(); h = F.update_health(today=TODAY)
        assert h["Down"] == dict(status="ok", why="", newest=day(1), checked=TODAY.isoformat(), last_ok=TODAY.isoformat(), bad_runs=0), h["Down"]
        w.answers["https://d.example/feed"] = ConnectionResetError("reset")
        w.collect(); h = F.update_health(today=TODAY)
        assert h["Down"]["bad_runs"] == 1 and h["Down"]["newest"] == day(1) and h["Down"]["last_ok"] == TODAY.isoformat(), h["Down"]
        assert sorted(F.chronic(h)) == ["Empty", "Quiet", "Wall"], F.chronic(h)       # Down starts counting again from one


def test_a_run_with_the_network_down_is_recorded_but_not_counted():
    with health_world() as w:
        w.collect(); F.update_health(today=TODAY)
        w.collect(); h = F.update_health(today=TODAY, count=False)
        assert h["Down"]["status"] == "failed" and h["Down"]["bad_runs"] == 1 and h["Quiet"]["bad_runs"] == 1, h


def test_health_file_survives_garbage_and_drops_removed_feeds():
    with health_world() as w:
        w.health.parent.mkdir(parents=True, exist_ok=True); w.health.write_text("{not json")
        assert F.load_health() == {} and F.unhealthy() == {} and F.chronic() == {}
        w.collect(); F.update_health(today=TODAY)
        w.lines[:] = ["Fresh | en | https://f.example/feed"]
        (F.ROOT / "pipeline/feeds.txt").write_text(w.lines[0] + "\n")
        w.collect(); h = F.update_health(today=TODAY)
        assert list(h) == ["Fresh"], h


# ---------------------------------------------------------------- side by side

def test_feeds_are_read_side_by_side_but_one_host_at_a_time():
    hosts = [f"h{i}.example" for i in range(6)]
    lines = [f"F{i}{p} | en | https://{h}/{p} | cap=5" for i, h in enumerate(hosts) for p in "abc"]
    lock, active, state = threading.Lock(), {}, dict(peak=0, same_host=0)

    def fetch(url):
        host = url.split("/")[2]
        with lock:
            active[host] = active.get(host, 0) + 1
            state["same_host"] = max(state["same_host"], active[host])
            state["peak"] = max(state["peak"], sum(active.values()))
        time.sleep(0.03)
        with lock:
            active[host] -= 1
        return rss([("t", url + "/post", day(1), "x")])
    with World(lines, {}) as w:
        t = time.time(); w.log = []
        res = F.collect(day(21), log=w.log.append, today=TODAY, fetch=fetch)
        took = time.time() - t
    assert state["same_host"] == 1, state                       # never two requests to one host at once
    assert state["peak"] > 1 and state["peak"] <= F.WORKERS, state
    assert took < 18 * 0.03, took                               # faster than one after another
    assert len(res) == 18 and [m.split(":")[0] for m in w.log] == [f"feed F{i}{p}" for i in range(6) for p in "abc"], w.log


def test_order_does_not_depend_on_which_feed_answers_first():
    lines = ["Slow | en | https://slow.example/f", "Fast | en | https://fast.example/f", "Dead | en | https://dead.example/f"]
    same = ("Shared story", "https://shared.example/story", day(2), "x")

    def fetch(url):
        if "dead" in url:
            raise ConnectionResetError("reset")
        time.sleep(0.08 if "slow" in url else 0)
        return rss([same, ("Own", url + "/own", day(2), "x")])
    with World(lines, {}) as w:
        runs = []
        for _ in range(3):
            log = []
            res = F.collect(day(21), log=log.append, today=TODAY, fetch=fetch)
            runs.append((res, log, dict(F.FAILED), json.dumps(F.STATS, sort_keys=True)))
    assert runs[0] == runs[1] == runs[2]
    res, log, failed, _ = runs[0]
    # the duplicate goes to the feed listed first, not to the one that answered first
    assert [(x["source"], x["title"]) for x in res] == [("Slow", "Shared story"), ("Slow", "Own"), ("Fast", "Own")], res
    assert [m.split(":")[0] for m in log] == ["feed Slow", "feed Fast", "feed FAILED Dead"] and list(failed) == ["Dead"], log


def test_real_fetch_is_used_with_its_retry():
    """collect() goes through fetch(), so a dropped connection is still tried once more and a refusal is not."""
    calls, real, wait = [], F.urllib.request.urlopen, F.RETRY_WAIT

    class Resp:
        def __init__(self, body): self.body = body
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n): return self.body

    def urlopen(req, timeout=0):
        calls.append(req.full_url)
        assert req.get_header("User-agent") == F.UA == "feed-reader/1.0", req.header_items()
        assert not [h for h in req.header_items() if h[0].lower() in ("cookie", "referer", "from", "x-forwarded-for")]
        if "flaky" in req.full_url and calls.count(req.full_url) == 1:
            raise ConnectionResetError("reset")
        if "refuses" in req.full_url:
            raise F.urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)
        return Resp(rss([("t", req.full_url + "/p", day(1), "x")]))
    import urllib.error                                         # noqa: F401
    with World(["Flaky | en | https://flaky.example/f", "Wall | en | https://refuses.example/f"], {}):
        F.urllib.request.urlopen, F.RETRY_WAIT = urlopen, 0
        try:
            res = F.collect(day(21), log=lambda m: None, today=TODAY)
        finally:
            F.urllib.request.urlopen, F.RETRY_WAIT = real, wait
    assert [x["source"] for x in res] == ["Flaky"] and calls.count("https://flaky.example/f") == 2 and calls.count("https://refuses.example/f") == 1, calls
    assert F.FAILED == {"Wall": "refused (HTTP 403)"}, F.FAILED


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for n, f in tests:
        try:
            f()
        except Exception as e:
            failed += 1; print(f"FAIL {n}: {type(e).__name__}: {str(e)[:300]}")
    print(f"feeds self-test: {len(tests) - failed} of {len(tests)} passed")
    sys.exit(1 if failed else 0)
