#!/usr/bin/env python3
"""Self-test for the link checker. Run: python tests/test_linkcheck.py
Never touches the network: every check goes through a fake fetch function and a fake date."""
import contextlib, datetime as dt, io, json, sys, tempfile, threading, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import linkcheck as lc                                          # noqa: E402

D0 = dt.date(2026, 12, 1)


def day(n):
    return D0 + dt.timedelta(days=n)


def fake(table, calls=None):
    """fetch(url, method, timeout) answering from {url: answer}; an answer is a code, an error word, a
    {"HEAD": .., "GET": ..} dict, or a list of those used one per request."""
    lock = threading.Lock()

    def fetch(url, method, timeout):
        with lock:
            if calls is not None:
                calls.append((method, url))
            ans = table.get(url, 200)
            if isinstance(ans, list):
                ans = ans.pop(0) if len(ans) > 1 else ans[0]
        if isinstance(ans, dict):
            ans = ans[method]
        return (None, ans) if isinstance(ans, str) else (ans, None)
    return fetch


def no_sleep(_):
    pass


def tmp():
    return Path(tempfile.mkdtemp())


def call(d, actors, forces, table, n, **kw):
    kw.setdefault("limiter", lc.HostLimiter(2, 0))
    return lc.run(actors, forces, d / "links.json", d / "dead_links.json", fetch=fake(table), today=day(n),
                  sleep=no_sleep, **kw)


def test_classification():
    for code in (200, 204, 206, 301, 304):
        assert lc.classify(code) == "ok", code
    assert lc.classify(404) == "gone" and lc.classify(410) == "gone" and lc.classify(None, "dns") == "gone"
    for code in (401, 403, 429, 999, 406, 451, 400):
        assert lc.classify(code) == "refused", code
    for code in (500, 502, 503, 520, 408):
        assert lc.classify(code) == "error", code
    for err in ("timeout", "tls", "conn", "dns-temp", "badurl"):
        assert lc.classify(None, err) == "error", err
    assert lc.classify(None) == "error"


def test_collects_http_links_only_and_remembers_every_owner():
    links = lc.collect_links(
        [{"common_name": "Alpha", "links": ["https://a.example/1", " https://a.example/1 ", "ftp://a.example/f", "mailto:x@y.z", None, 7, ""]},
         {"common_name": "Beta", "links": ["https://a.example/1", "HTTP://B.example/2"]}, {"common_name": "NoLinks"},
         {"common_name": "Null", "links": None}],
        [{"unit": "Unit 1", "links": ["https://a.example/1", "https://c.example/"]}])
    assert sorted(links) == ["HTTP://B.example/2", "https://a.example/1", "https://c.example/"]
    assert links["https://a.example/1"] == [("actor", "Alpha"), ("actor", "Beta"), ("force", "Unit 1")]


def test_rotation_takes_never_checked_first_then_oldest_and_covers_the_set():
    urls = [f"https://h{i}.example/" for i in range(10)]
    state = {urls[0]: {"checked": "2026-12-03"}, urls[1]: {"checked": "2026-12-01"}, urls[2]: {"checked": "2026-12-02"}}
    first = lc.choose(urls, state, 8)
    assert set(first[:7]) == set(urls[3:]) and first[7] == urls[1]
    assert lc.choose(urls, state, 0) == [] and len(lc.choose(urls, state, 99)) == 10
    assert lc.choose(urls, state, 8) == first                   # same inputs, same slice
    state, seen = {}, []
    for n in range(4):                                          # 10 URLs at 3 a call: all covered by the fourth
        for u in lc.choose(urls, state, 3):
            state[u] = {"checked": day(n).isoformat()}; seen.append(u)
    assert set(seen) == set(urls) and len(seen[:9]) == len(set(seen[:9]))
    assert seen[10] == seen[0]                                  # the fourth call wraps round to the oldest


def test_head_first_then_get_when_head_is_refused_or_fails():
    for head in (405, 403, 501, 404, "conn", "tls"):
        calls = []
        assert lc.check_url("https://a.example/x", fake({"https://a.example/x": {"HEAD": head, "GET": 200}}, calls), sleep=no_sleep) == ("ok", "200")
        assert [m for m, _ in calls] == ["HEAD", "GET"], head
    calls = []
    assert lc.check_url("https://a.example/x", fake({}, calls), sleep=no_sleep) == ("ok", "200") and [m for m, _ in calls] == ["HEAD"]
    for head, want in ((429, ("refused", "429")), (401, ("refused", "401")), ("dns", ("gone", "dns"))):
        calls = []                                              # a refusal or a missing name is not asked again
        assert lc.check_url("https://a.example/x", fake({"https://a.example/x": {"HEAD": head, "GET": 200}}, calls), sleep=no_sleep) == want
        assert [m for m, _ in calls] == ["HEAD"], head
    assert lc.check_url("https://a.example/x", fake({"https://a.example/x": {"HEAD": 403, "GET": 403}}), sleep=no_sleep) == ("refused", "403")
    assert lc.check_url("https://a.example/x", fake({"https://a.example/x": {"HEAD": 404, "GET": 404}}), sleep=no_sleep) == ("gone", "404")


def test_one_retry_after_a_pause_for_timeouts_connection_errors_and_5xx():
    for first in ("timeout", "conn", 503):
        calls, pauses = [], []
        got = lc.check_url("https://a.example/x", fake({"https://a.example/x": [first, 200] if first == 503 else [first, first, 200]}, calls), sleep=pauses.append, retry_pause=3)
        want_calls = ["HEAD", "HEAD"] if first == 503 else ["HEAD", "GET", "HEAD"]
        assert got == ("ok", "200") and pauses == [3] and [m for m, _ in calls] == want_calls, first
    calls, pauses = [], []
    assert lc.check_url("https://a.example/x", fake({"https://a.example/x": "timeout"}, calls), sleep=pauses.append) == ("error", "timeout")
    assert len(calls) == 4 and len(pauses) == 1                 # HEAD, GET, pause, HEAD, GET: once, not for ever
    for final in (404, 403, "tls"):
        pauses = []
        lc.check_url("https://a.example/x", fake({"https://a.example/x": final}), sleep=pauses.append)
        assert pauses == [], final


def test_state_entry_counts_failures_and_keeps_first_dates():
    e = lc.record(None, "ok", "200", day(0))
    assert e == {"checked": "2026-12-01", "status": "ok", "detail": "200", "failures": 0, "first_failure": None, "gone_since": None}
    e = lc.record(e, "error", "timeout", day(1))
    assert (e["failures"], e["first_failure"], e["gone_since"]) == (1, "2026-12-02", None)
    e = lc.record(e, "gone", "404", day(3))
    assert (e["failures"], e["first_failure"], e["gone_since"]) == (2, "2026-12-02", "2026-12-04")
    e = lc.record(e, "refused", "403", day(5))
    assert (e["failures"], e["gone_since"], e["status"]) == (3, "2026-12-04", "refused")
    e = lc.record(e, "ok", "200", day(6))
    assert (e["failures"], e["first_failure"], e["gone_since"]) == (0, None, None)


def test_dead_needs_gone_twice_at_least_seven_days_apart():
    e = lc.record(None, "gone", "404", day(0))
    assert not lc.is_dead(e)                                    # one bad day flags nothing
    assert not lc.is_dead(lc.record(e, "gone", "404", day(6)))
    assert lc.is_dead(lc.record(e, "gone", "404", day(7)))
    assert not lc.is_dead(lc.record(lc.record(e, "ok", "200", day(3)), "gone", "404", day(8)))     # ok in between starts again
    assert not lc.is_dead(lc.record(e, "refused", "403", day(9)))                                   # not gone now
    assert not lc.is_dead(lc.record(e, "error", "timeout", day(9)))
    assert lc.is_dead(lc.record(lc.record(e, "error", "503", day(4)), "gone", "404", day(9)))      # an error between does not clear it
    assert not lc.is_dead(lc.record(lc.record(None, "refused", "403", day(0)), "refused", "403", day(30)))
    assert not lc.is_dead(None) and not lc.is_dead({"status": "gone", "checked": "x", "gone_since": "y"})


def test_per_host_pacing_with_a_fake_clock():
    now, sleeps = [100.0], []
    lim = lc.HostLimiter(per_host=2, delay=1.5, clock=lambda: now[0], sleep=sleeps.append)
    for _ in range(3):
        with lim.request("a.example"):
            pass
    with lim.request("b.example"):                              # another host does not wait for a.example
        pass
    assert sleeps == [1.5, 3.0]
    now[0] += 10
    with lim.request("a.example"):
        pass
    assert sleeps == [1.5, 3.0]


def test_never_more_than_two_requests_in_flight_per_host():
    lock, live, peak = threading.Lock(), {}, {}

    def fetch(url, method, timeout):
        h = lc.host_of(url)
        with lock:
            live[h] = live.get(h, 0) + 1; peak[h] = max(peak.get(h, 0), live[h])
        time.sleep(0.01)
        with lock:
            live[h] -= 1
        return 200, None
    urls = [f"https://busy.example/{i}" for i in range(16)] + [f"https://h{i}.example/" for i in range(6)]
    res = lc.check_many(urls, fetch, workers=8, limiter=lc.HostLimiter(2, 0), sleep=no_sleep)
    assert len(res) == 22 and peak["busy.example"] == 2 and all(v == ("ok", "200") for v in res.values())


def test_a_call_records_state_and_reports_dead_only_on_the_second_gone():
    d = tmp()
    actors = [{"common_name": "zeta", "links": ["https://dead.example/a", "https://ok.example/"]},
              {"common_name": "Alpha", "links": ["https://dead.example/a", "https://wall.example/", "https://nx.example/"]}]
    forces = [{"unit": "Mu Unit", "links": ["https://nx.example/", "https://slow.example/", "ftp://skip.example/"]}]
    table = {"https://dead.example/a": 404, "https://wall.example/": 403, "https://nx.example/": "dns", "https://slow.example/": "timeout"}
    s = call(d, actors, forces, table, 0)
    assert (s["total"], s["checked"], s["ok"], s["gone"], s["refused"], s["error"], s["dead"]) == (5, 5, 1, 2, 1, 1, 0)
    assert json.loads((d / "dead_links.json").read_text()) == []
    st = json.loads((d / "links.json").read_text())["urls"]
    assert st["https://dead.example/a"] == {"checked": "2026-12-01", "status": "gone", "detail": "404", "failures": 1,
                                            "first_failure": "2026-12-01", "gone_since": "2026-12-01"}
    assert call(d, actors, forces, table, 3)["dead"] == 0       # three days later: still not enough
    s = call(d, actors, forces, table, 8)
    assert s["dead"] == 2 and "dead-confirmed 2" in lc.summary_line(s)
    rows = json.loads((d / "dead_links.json").read_text())
    assert rows == [{"common_name": "Alpha", "kind": "actor", "url": "https://dead.example/a", "status": "gone (404)", "since": "2026-12-01"},
                    {"common_name": "Alpha", "kind": "actor", "url": "https://nx.example/", "status": "gone (dns)", "since": "2026-12-01"},
                    {"unit": "Mu Unit", "kind": "force", "url": "https://nx.example/", "status": "gone (dns)", "since": "2026-12-01"},
                    {"common_name": "zeta", "kind": "actor", "url": "https://dead.example/a", "status": "gone (404)", "since": "2026-12-01"}]
    table["https://dead.example/a"] = 200                       # it comes back: off the list
    assert [r["url"] for r in call(d, actors, forces, table, 9)["dead_rows"]] == ["https://nx.example/"] * 2
    assert not [p for p in d.iterdir() if p.name.endswith(".tmp")]


def test_a_call_checks_only_the_limit_and_rotates_on_the_next():
    d = tmp()
    actors = [{"common_name": "A", "links": [f"https://h{i}.example/" for i in range(7)]}]
    a = call(d, actors, [], {}, 0, limit=3); b = call(d, actors, [], {}, 1, limit=3); c = call(d, actors, [], {}, 2, limit=3)
    assert (a["checked"], b["checked"], c["checked"]) == (3, 3, 3)
    assert not set(a["results"]) & set(b["results"]) and len(set(a["results"]) | set(b["results"]) | set(c["results"])) == 7
    assert len(set(c["results"]) & set(a["results"])) == 2      # the third call wraps round to the oldest two


def test_network_down_records_nothing_and_says_so():
    d = tmp()
    actors = [{"common_name": "A", "links": [f"https://h{i}.example/" for i in range(6)]}]
    call(d, actors, [], {"https://h0.example/": 404}, 0)
    before = (d / "links.json").read_text(); (d / "dead_links.json").write_text('["kept"]')
    for word in ("timeout", "dns-temp", "dns", "conn"):         # a dead resolver looks like missing names everywhere
        s = call(d, actors, [], {u: word for u in actors[0]["links"][:4]}, 8)
        assert s["network_down"] and "nothing recorded" in lc.summary_line(s), word
        assert (d / "links.json").read_text() == before and (d / "dead_links.json").read_text() == '["kept"]'
    s = call(d, actors, [], {u: "timeout" for u in actors[0]["links"][:3]}, 8)     # exactly half is not more than half
    assert not s["network_down"] and s["error"] == 3 and (d / "links.json").read_text() != before
    assert not lc.network_down({})


def test_state_file_that_does_not_parse_is_moved_aside():
    d = tmp(); (d / "links.json").write_text("{not json")
    s = call(d, [{"common_name": "A", "links": ["https://a.example/"]}], [], {}, 0)
    assert "moved" in s["note"] and (d / "links.json.corrupt").read_text() == "{not json"
    assert json.loads((d / "links.json").read_text())["urls"]["https://a.example/"]["status"] == "ok"


def test_request_url_is_sendable():
    assert lc.request_url("https://Example.com/a b/é?q=x y&z=1#frag") == "https://example.com/a%20b/%C3%A9?q=x%20y&z=1"
    assert lc.request_url("http://bücher.example:8080/%7Ex") == "http://xn--bcher-kva.example:8080/%7Ex"
    assert lc.request_url("https://a.example/x?u=https://b.example/?p=1") == "https://a.example/x?u=https://b.example/?p=1"


def test_command_line_exits_0_on_an_outage_and_2_on_bad_arguments():
    d = tmp()
    (d / "a.json").write_text(json.dumps([{"common_name": "A", "links": ["https://a.example/", "https://b.example/"]}]))
    (d / "f.json").write_text("[]")
    real = lc.http_fetch
    lc.http_fetch = None                                        # main must not reach the network here
    real_run, seen = lc.run, {}

    def run(actors, forces, state, out, limit, workers, timeout, **kw):
        seen.update(limit=limit, workers=workers, out=str(out))
        return real_run(actors, forces, state, out, limit, workers, timeout, fetch=fake({"https://a.example/": "timeout", "https://b.example/": "conn"}),
                        today=day(0), sleep=no_sleep, limiter=lc.HostLimiter(2, 0))
    lc.run = run
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = lc.main(["--actors", str(d / "a.json"), "--forces", str(d / "f.json"), "--state", str(d / "s.json"),
                            "--out", str(d / "dead.json"), "--limit", "5", "--workers", "3"])
        assert code == 0 and "nothing recorded" in buf.getvalue() and buf.getvalue().startswith("linkcheck: checked 2 of 2: ok 0")
        assert seen == {"limit": 5, "workers": 3, "out": str(d / "dead.json")} and not (d / "s.json").exists()
        for bad in (["--actors", str(d / "missing.json"), "--forces", str(d / "f.json"), "--state", str(d / "s.json")],
                    ["--actors", str(d / "a.json"), "--forces", str(d / "f.json")],
                    ["--actors", str(d / "a.json"), "--forces", str(d / "f.json"), "--state", str(d / "s.json"), "--limit", "x"]):
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    lc.main(bad)
                raise AssertionError("no exit")
            except SystemExit as e:
                assert e.code == 2
    finally:
        lc.run, lc.http_fetch = real_run, real


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for n, f in tests:
        try:
            f()
        except Exception as e:
            failed += 1; print(f"FAIL {n}: {type(e).__name__}: {str(e)[:300]}")
    print(f"linkcheck self-test: {len(tests) - failed} of {len(tests)} passed")
    sys.exit(1 if failed else 0)
