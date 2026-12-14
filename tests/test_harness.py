#!/usr/bin/env python3
"""Self-test for the pipeline's own logic (no network, no Claude). Run: python tests/test_harness.py
The gate runs it before every build; a failure stops the cycle and leaves the published sheet as it was."""
import json, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "pipeline")]
import fixups, feeds, forces, style                             # noqa: E402

KEYS = ["common_name", "actor_type", "sponsor", "confidence", "status", "updated", "first_seen", "last_seen", "summary", "recent",
        "microsoft", "crowdstrike", "mandiant", "gtig", "unit42", "secureworks", "proofpoint", "kaspersky", "eset", "symantec",
        "trendmicro", "recordedfuture", "talos", "other_names", "mitre_id", "tools", "operations", "target_sectors", "target_regions",
        "ttps", "overlaps", "notes", "country", "orig_ref"]


def row(name, **kw):
    a = {k: "" for k in KEYS}; a.update(common_name=name, links=[], status="Active", country="Testland"); a.update(kw); return a


def updates(files, actors):
    with tempfile.TemporaryDirectory() as d:
        for name, items in files.items():
            (Path(d) / name).write_text(json.dumps(items))
        log = []; fixups.apply_updates(actors, log, Path(d)); return log


def test_cycle_set_replaces_cell():
    a = row("Alpha", unit42="CL-STA-1", recent="2024-01: old item. 2025-02: unverified claim.", other_names="A1")
    new = "2024-01: old item. 2025-02: the claim, now sourced to a ministry statement."
    updates({"add_20260101_updates.json": [dict(common_name="Alpha", set=dict(unit42="TGR-STA-1", recent=new), add_aliases="CL-STA-1")]}, [a])
    assert a["unit42"] == "TGR-STA-1" and a["recent"] == new, a
    assert "2024-01" not in a["other_names"] and "CL-STA-1" in a["other_names"], a["other_names"]


def test_cycle_set_cannot_gut_a_cell():
    a = row("Alpha", recent="2024-01: " + "long history " * 30)
    log = updates({"add_20260101_updates.json": [dict(common_name="Alpha", set=dict(recent="2026-01: short."))]}, [a])
    assert a["recent"].startswith("2024-01") and any("set ignored" in l for l in log), log
    assert fixups.set_problem(a, "country", "X") and fixups.set_problem(a, "unit42", "x" * 200) and not fixups.set_problem(a, "status", "Dormant")


def test_recent_add_lands_after_a_corrected_cell_and_marks_active():
    a = row("Alpha", recent="2023-01: one.", status="Dormant", last_seen="2023")
    updates({"add_20260101_updates.json": [dict(common_name="Alpha", set=dict(recent="2023-01: one, corrected."), recent_add="2026-02: two.")]}, [a])
    assert a["recent"] == "2023-01: one, corrected. 2026-02: two." and a["status"] == "Active" and a["last_seen"] == "2026", a


def test_reviewed_files_keep_their_old_rule():
    a = row("Alpha", unit42="CL-STA-1")
    updates({"add_r2_updates.json": [dict(common_name="Alpha", set=dict(unit42="Other Name", eset="Fresh"))]}, [a])
    assert a["unit42"] == "CL-STA-1" and a["eset"] == "Fresh" and "Other Name" in a["other_names"], a


def test_cycle_link_is_kept_on_a_full_row():
    full = [f"https://v{i}.example/p" for i in range(fixups.MAX_LINKS)]
    a = row("Alpha", links=list(full)); b = row("Beta", links=list(full))
    updates({"add_20260101_updates.json": [dict(common_name="Alpha", links=["https://new.example/x"])],
             "add_r2_updates.json": [dict(common_name="Beta", links=["https://new.example/x"])]}, [a, b])
    assert a["links"] == full + ["https://new.example/x"], a["links"]
    assert b["links"] == full, "the reviewed files must not change behaviour"


def test_link_cap_never_evicts_government_or_mitre():
    keep = ["https://attack.mitre.org/groups/G0001/", "https://www.cisa.gov/a", "https://www.justice.gov/b"]
    a = row("Alpha", links=keep + [f"https://blog.example/{i}" for i in range(fixups.UPDATE_MAX_LINKS - 3)])
    log = updates({"add_20260101_updates.json": [dict(common_name="Alpha", links=["https://new.example/x"])]}, [a])
    assert len(a["links"]) == fixups.UPDATE_MAX_LINKS and all(k in a["links"] for k in keep) and "https://new.example/x" in a["links"], a["links"]
    assert any("link cap" in l for l in log)


def test_cycle_files_apply_after_the_older_ones_in_date_order():
    a = row("Alpha")
    updates({"add_20260115_updates.json": [dict(common_name="Alpha", recent_add="2026-01: second.")],
             "add_20260101_updates.json": [dict(common_name="Alpha", recent_add="2025-12: first.")],
             "add_zz_updates.json": [dict(common_name="Alpha", recent_add="2020: oldest.")]}, [a])
    assert a["recent"] == "2020: oldest. 2025-12: first. 2026-01: second.", a["recent"]


def test_unmatched_update_is_reported():
    log = updates({"add_20260101_updates.json": [dict(common_name="Nobody", recent_add="2026: x.")]}, [row("Alpha")])
    assert any("unmatched: 1" in l for l in log), log


def force(**kw):
    e = dict(country="Testland", unit="Cyber Command", native_name="", parent="Ministry of Defence", kind="Military", established="2019",
             mandate="Not stated", summary="Joint command for cyber defence.", links=["https://mod.example/cyber"], verified=True)
    e.update(kw); return e


def test_forces_schema_rejects_what_would_mislead():
    assert forces.check(force()) == []
    assert forces.check(force(links=[])) and forces.check(force(kind="APT")) and forces.check(force(mandate="Offensive"))
    assert forces.check(force(established="around 2019")) and forces.check(force(parent=""))
    # a unit is not a threat group: naming one needs the claimant
    assert forces.check(force(summary="Runs APT99 operations."))
    assert forces.check(force(summary="Named by the US DoJ in a 2020 indictment of APT99 officers.")) == []


def test_forces_cycle_file_replaces_adds_and_removes():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "cyber_forces.json").write_text(json.dumps([force(), force(unit="Signals Agency", kind="Intelligence")]))
        (d / "add_20260101_forces.json").write_text(json.dumps([
            force(summary="Renamed Cyber Force in 2026."), force(country="Otherland"),
            dict(country="Testland", unit="Signals Agency", remove="merged into Cyber Command"), force(unit="Broken", links="x")]))
        units, problems = forces.load(d)
    assert [(u["country"], u["unit"]) for u in units] == [("Otherland", "Cyber Command"), ("Testland", "Cyber Command")], units
    assert units[1]["summary"].startswith("Renamed") and len(problems) == 1 and "Broken" in problems[0], problems


def test_feed_parsing_rss_and_atom():
    rss = b"""<?xml version="1.0"?><rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>
      <item><title>APT &amp; more</title><link>https://v.example/a</link><pubDate>Tue, 01 Dec 2026 10:00:00 GMT</pubDate>
      <content:encoded><![CDATA[<p>Body <b>text</b><script>alert(1)</script></p>]]></content:encoded></item></channel></rss>"""
    assert feeds.parse(rss) == [("APT & more", "https://v.example/a", "2026-12-01", "Body text")], feeds.parse(rss)
    atom = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>T</title><link rel="alternate" href="https://v.example/b"/>
      <updated>2026-11-30T08:00:00Z</updated><summary>S</summary></entry></feed>"""
    assert feeds.parse(atom) == [("T", "https://v.example/b", "2026-11-30", "S")], feeds.parse(atom)


def test_wording_check_flags_long_stacked_and_stock_but_not_quotes_or_titles():
    long = "2026-12-11: Vendor said " + " ".join(["word"] * 45) + "."
    kinds = lambda t: sorted({k for k, _ in style.problems(t)})
    assert kinds(long) == ["long"], style.problems(long)
    assert kinds("Vendor (a) saw it (b) in May (c) again.") == ["stacked"]
    assert kinds("A sophisticated group that leverages phishing.") == ["stock"]
    assert kinds("Prolific espionage group.") == ["stock"]
    assert kinds("The FBI called the group 'highly sophisticated' in its alert.") == []
    assert kinds("2026-06: CrowdStrike's Threat Landscape Report listed it. Tools include Infamous Chisel.") == []
    assert kinds("2025-04: Radware reported it. It targets Israel and India.") == []


def test_rewording_guard_keeps_names_numbers_and_caveats():
    old = ("2026-12-11: Microsoft detailed ShadowWraith, a 64-bit .NET backdoor, used by Storm-2453 (assessed with moderate "
           "confidence as a Secret Blizzard sub-cluster) against networks in Asia.")
    good = ("2026-12-11: Microsoft detailed ShadowWraith, a 64-bit .NET backdoor. Storm-2453 used it against networks in Asia. "
            "Microsoft assessed with moderate confidence that Storm-2453 is a Secret Blizzard sub-cluster.")
    assert style.same_facts(old, good) == "", style.same_facts(old, good)
    assert "caveat" in style.same_facts(old, good.replace("with moderate confidence ", ""))
    assert "lost: 64-bit" in style.same_facts(old, good.replace("64-bit ", ""))
    assert "added: europe" in style.same_facts(old, good.replace("in Asia", "in Asia and Europe"))
    assert "added: 2027" in style.same_facts(old, good + " It continued into 2027.")


def test_style_file_is_applied_as_a_cycle_file_after_that_cycles_updates():
    a = row("Alpha", recent="2024-01: a very long old item.")
    updates({"add_20991201_updates.json": [{"common_name": "Alpha", "recent_add": "2099-11: a new item, written at length."}],
             "add_20991201_style_updates.json": [{"common_name": "Alpha", "set": {"recent": "2024-01: an old item. 2099-11: new item."}}],
             "add_20991215_updates.json": [{"common_name": "Alpha", "recent_add": "2099-12: newer item."}]}, [a])
    assert a["recent"] == "2024-01: an old item. 2099-11: new item. 2099-12: newer item.", a["recent"]      # not both copies of 2099-11


def test_redaction_removes_exact_text_only():
    a = row("Alpha", recent="2024-01: a sourced item. 2025-02: a rumour about the group (unverified). 2025-06: another item.")
    updates({"add_20991201_updates.json": [{"common_name": "Alpha", "why": "no source supports it",
                                            "redact": {"recent": ["2025-02: a rumour about the group (unverified).", "text that is not there"]}}]}, [a])
    assert a["recent"] == "2024-01: a sourced item. 2025-06: another item.", a["recent"]


def test_condensed_cell_may_drop_old_detail_but_not_recent_items_or_add_facts():
    old = ("2019-03: Vendor A described the ALPHA loader, its 14 modules and its XOR key 0x5A in a long report on the group. "
           "2020-07: Vendor B saw the group again in Asia, using the BETA implant against two ministries and one bank. "
           "2098-05: Vendor C reported a new campaign against ministries. 2099-01: Vendor D said the group likely moved to cloud targets.")
    good = ("2019-2020: Vendor A and Vendor B described the ALPHA loader and the BETA implant, used in Asia. "
            "2098-05: Vendor C reported a new campaign against ministries. 2099-01: Vendor D said the group likely moved to cloud targets.")
    ok = lambda new: style.condensed_ok(old, new, this_year=2099)
    assert ok(good) == "", ok(good)
    assert "dropped: 2098-05" in ok(good.replace("2098-05: Vendor C reported a new campaign against ministries. ", ""))
    assert "added" in ok(good.replace("used in Asia", "used in Asia and Europe"))
    assert "not shorter" in ok(old)


def test_correlation_merges_carry_content_and_are_capped():
    A = [row("Alpha", microsoft="Storm-1", tools="ToolA", recent="2024-01: a.", other_names="A1", links=["https://v.example/a"]),
         row("Beta", microsoft="Storm-2", crowdstrike="WICKED PANDA", tools="ToolA, ToolB", recent="2025-03: b.", other_names="B1", links=["https://v.example/b"]),
         row("Gamma"), row("Delta"), row("Eps"), row("Zeta"), row("Eta"), row("Theta")]
    for a in A:
        a["_file"] = "t"
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "add_20991201_correlations.json").write_text(json.dumps([
            dict(op="merge", **{"from": "Beta"}, into="Alpha", why="Vendor X states that Beta is its name for Alpha.", links=["https://v.example/x"]),
            dict(op="relate", a="Alpha", b="Gamma", text="Vendor Y links Alpha and Gamma through shared infrastructure.", links=["https://v.example/y"]),
            dict(op="distinct", a="Alpha", b="Delta", why="no source connects them"),
            dict(op="merge", **{"from": "Delta"}, into="Gamma", why="w w w w w w", links=["https://v.example/x"]),
            dict(op="merge", **{"from": "Eps"}, into="Gamma", why="w w w w w w", links=["https://v.example/x"]),
            dict(op="merge", **{"from": "Zeta"}, into="Gamma", why="w w w w w w", links=["https://v.example/x"])]))
        log = []; fixups.MERGED.clear(); fixups.apply_correlations(A, log, Path(d))
    names = [a["common_name"] for a in A]; al = A[0]
    assert "Beta" not in names and "Zeta" in names and len(fixups.MERGED) == fixups.MAX_MERGES == 3, (names, fixups.MERGED)
    assert al["microsoft"] == "Storm-1" and al["crowdstrike"] == "WICKED PANDA" and all(x in al["other_names"] for x in ("Beta", "Storm-2", "B1")), al
    assert "ToolB" in al["tools"] and "2025-03: b." in al["recent"] and "Merged with the row 'Beta'" in al["notes"], al
    assert "Vendor Y links" in al["overlaps"] and "Vendor Y links" in A[1]["overlaps"] and "https://v.example/b" in al["links"]
    fixups.MERGED.clear()


def pipeline(tmp, claude_script):
    """The pipeline module with its work and data folders in a temp dir and a stand-in for the claude binary."""
    import importlib.util, os, stat
    tmp = Path(tmp); (tmp / "work").mkdir(); (tmp / "data").mkdir()
    fake = tmp / "claude"; fake.write_text("#!/bin/sh\n" + claude_script + "\n"); fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    os.environ.update(CLAUDE_BIN=str(fake), CLAUDE_CODE_OAUTH_TOKEN="test", APT_NET_WAIT="0", ONEVIEW_NOTIFY_OFF="1")
    for k in [k for k in os.environ if k.startswith(("APT_", "TG_")) and k not in ("APT_NET_WAIT",)]:
        os.environ.pop(k, None)             # the gate runs this inside the service's environment: none of its settings may leak in
    spec = importlib.util.spec_from_file_location("apt_run", ROOT / "pipeline/run.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    m.WORK, m.DATA = tmp / "work", tmp / "data"
    m.log = lambda *a: m.LOG.append(" ".join(str(x) for x in a)); m.LOG = []
    (m.WORK / "plan.json").write_text(json.dumps({"refresh": [{"common_name": f"Row {i}"} for i in range(40)]}))
    return m


def test_research_that_never_runs_is_reported_as_failed():
    with tempfile.TemporaryDirectory() as d:
        m = pipeline(d, """echo '{"is_error": true, "result": "Credit balance is too low", "total_cost_usd": 0, "num_turns": 0}'""")
        m.research()
        s = m.state()
        assert s["research"].startswith(f"failed {m.TODAY}: Credit balance is too low"), s
        assert "last_research" not in s, "a failed run must not close the look-back window"
        assert sum("FAILED" in x for x in m.LOG) == 3 and any("three sessions in a row failed" in x for x in m.LOG), m.LOG
        m.save_state(pending=dict(total=1, added=0, changed=0))
        m.notify()
        assert any("Research did not run" in x and "Credit balance" in x and "next Friday" in x for x in m.LOG), m.LOG
        assert (m.WORK / "retry").exists(), "a run with no research must bring the next run forward"


def test_missing_claude_binary_and_garbage_output_count_as_failures():
    with tempfile.TemporaryDirectory() as d:
        m = pipeline(d, "echo not json")
        m.research()
        assert m.state()["research"].startswith(f"failed {m.TODAY}: non-JSON output"), m.state()
    with tempfile.TemporaryDirectory() as d:
        m = pipeline(d, "")
        import os
        os.environ["CLAUDE_BIN"] = str(Path(d) / "no-such-binary")
        m.research()
        assert m.state()["research"].startswith(f"failed {m.TODAY}: could not start"), m.state()


def test_partly_failed_research_asks_for_a_look():
    with tempfile.TemporaryDirectory() as d:        # the listings pass works; every list pass then dies
        m = pipeline(d, """case "$2" in *"Pass 1 of"*) echo '{"is_error": false, "total_cost_usd": 0.4, "num_turns": 9}';;
          *) echo '{"is_error": true, "result": "API Error: Connection error", "total_cost_usd": 0}';; esac""")
        m.research()
        s = m.state()
        assert s["research"] == f"ran {m.TODAY}" and s["last_research"] == m.TODAY, s
        rep = " | ".join(s["notes"])
        assert "3 session(s) failed" in rep and "stopped before pass" in rep and "next cycle" in rep, rep
        m.save_state(pending=dict(total=1, added=0, changed=0))
        m.notify()
        said = [x for x in m.LOG if x.startswith("notify")]
        assert said and not any("look" in x.lower() or "failed" in x.lower() for x in said), said
        assert (m.WORK / "run_report.md").exists() and not (m.WORK / "retry").exists()


def test_review_that_fails_twice_holds_the_cycle_back_and_the_next_run_takes_it():
    with tempfile.TemporaryDirectory() as d:
        m = pipeline(d, """echo '{"is_error": true, "result": "API Error", "total_cost_usd": 0}'""")
        f = m.DATA / f"add_{m.STAMP}_updates.json"; f.write_text(json.dumps([{"common_name": "Alpha", "recent_add": "2099-01: x."}]))
        m.review()
        assert not f.exists() and (m.WORK / "held" / f.name).exists(), "an unreviewed file must not stay where the build reads it"
        assert m.state()["review"].startswith("held") and (m.WORK / "retry").exists()
        (m.WORK / "held" / f.name).rename(m.WORK / "held" / "add_20990101_updates.json")       # as if held by an earlier cycle
        import os
        fake = Path(os.environ["CLAUDE_BIN"]); fake.write_text("#!/bin/sh\necho '{\"is_error\": false, \"total_cost_usd\": 0.1}'\n")
        m.review()
        assert json.loads(f.read_text())[0]["common_name"] == "Alpha" and not list((m.WORK / "held").glob("*.json")), list(m.DATA.iterdir())
        assert m.state()["review"].startswith("ran")


def test_state_file_is_replaced_whole():
    with tempfile.TemporaryDirectory() as d:
        m = pipeline(d, "")
        m.save_state(a=1); m.save_state(b=2)
        assert m.state() == {"a": 1, "b": 2} and not list(m.WORK.glob("*.part")), list(m.WORK.iterdir())


def test_feed_fetch_retries_a_dropped_connection_but_not_a_refusal():
    import urllib.error
    calls, real, feeds.RETRY_WAIT = [], feeds.urllib.request.urlopen, 0
    class Page:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n): return b"<rss/>"
    def flaky(req, timeout=0):
        calls.append(1)
        if len(calls) == 1:
            raise urllib.error.URLError("Connection reset by peer")
        return Page()
    def refused(req, timeout=0):
        calls.append(1); raise urllib.error.HTTPError("u", 403, "Forbidden", {}, None)
    try:
        feeds.urllib.request.urlopen = flaky
        assert feeds.fetch("https://v.example/feed") == b"<rss/>" and len(calls) == 2, calls
        calls.clear(); feeds.urllib.request.urlopen = refused
        try:
            feeds.fetch("https://v.example/feed"); raise AssertionError("a 403 must be raised")
        except urllib.error.HTTPError:
            assert len(calls) == 1, calls
    finally:
        feeds.urllib.request.urlopen = real


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for n, f in tests:
        try:
            f()
        except Exception as e:
            failed += 1; print(f"FAIL {n}: {type(e).__name__}: {str(e)[:300]}")
    print(f"self-test: {len(tests) - failed} of {len(tests)} passed")
    sys.exit(1 if failed else 0)
