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
    os.environ["APT_PARALLEL"] = "1"        # one session after another, unless a test asks for more
    os.environ["APT_VENDOR_NAMES"] = "0"    # no downloads from a self-test
    os.environ["APT_LOOK"] = "0"            # the first look has its own test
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


def test_limit_reset_time_is_read_from_the_message():
    import datetime as dt, zoneinfo
    with tempfile.TemporaryDirectory() as d:
        m = pipeline(d, "")
    sg, ny = zoneinfo.ZoneInfo("Asia/Singapore"), zoneinfo.ZoneInfo("America/New_York")
    now = dt.datetime(2026, 12, 25, 4, 41, 14, tzinfo=sg)
    at = lambda text, now=now: m.limit_reset(text, now)
    assert at("You've hit your weekly limit · resets 9am (Asia/Singapore)") == dt.datetime(2026, 12, 25, 9, 0, tzinfo=sg)
    assert at("You've hit your 5-hour limit · resets 3:30pm") == dt.datetime(2026, 12, 25, 15, 30, tzinfo=sg)       # no zone: the clock's own
    assert at("Usage limit reached. Resets 3am") == dt.datetime(2026, 12, 26, 3, 0, tzinfo=sg)                      # already past today
    assert at("weekly limit · resets Dec 27, 9am (Asia/Singapore)") == dt.datetime(2026, 12, 27, 9, 0, tzinfo=sg)
    assert at("usage limit · resets Jan 2 at 12am (UTC)") == dt.datetime(2027, 1, 2, 0, 0, tzinfo=dt.timezone.utc)
    assert at("5-hour limit reached ∙ resets 12pm") == dt.datetime(2026, 12, 25, 12, 0, tzinfo=sg)
    assert at("usage limit, resets 18:00 (UTC)") == dt.datetime(2026, 12, 26, 2, 0, tzinfo=sg)                      # it is 20:41 UTC on the 24th: the next 18:00 UTC
    # the zone in brackets decides the day as well as the hour: 9am in New York, read at 04:41 in Singapore (15:41 there, the 24th)
    assert at("weekly limit · resets 9am (America/New_York)") == dt.datetime(2026, 12, 25, 9, 0, tzinfo=ny)
    assert at("usage limit · resets 4:40am") == dt.datetime(2026, 12, 25, 4, 40, tzinfo=sg), "a reset a minute ago has just passed"
    assert at("Claude AI usage limit reached|1798160400") == dt.datetime(2026, 12, 25, 9, 0, tzinfo=sg)
    naive = m.limit_reset("usage limit · resets 9am", dt.datetime(2026, 12, 25, 4, 41))                             # a naive time is local time
    assert naive.tzinfo is not None and (naive.hour, naive.minute) == (9, 0)
    for text in ("Credit balance is too low", "API Error: Connection error", "You've hit your weekly limit", "resets 9am",
                 "weekly limit · resets 9", "weekly limit · resets 25pm", "weekly limit · resets 9am (Mars/Olympus)",
                 "weekly limit · resets Foo 27, 9am", "weekly limit · resets Feb 30, 9am", "rate limit: resets soon", "", None):
        assert at(text) is None, text


def limit_script(tmp, after="2h", always=False):
    """A stand-in claude that reports the usage limit on its first call (or always) and works after that. The reset
    time is written the way the CLI writes it, `after` from now."""
    import datetime as dt
    t = dt.datetime.now() + dt.timedelta(hours=int(after[:-1]))
    when = f"{t.hour % 12 or 12}:{t.minute:02d}{'pm' if t.hour >= 12 else 'am'}"
    (Path(tmp) / "limit.json").write_text(json.dumps({"is_error": True, "total_cost_usd": 0, "num_turns": 1,
                                                      "result": f"You've hit your weekly limit · resets {when}"}))
    ok = """echo '{"is_error": false, "total_cost_usd": 0.1, "num_turns": 3}'"""
    return f"""d=$(dirname "$0"); echo "$2" | grep -o -m1 'Pass [0-9]* of [0-9]*: [a-z]*' >> "$d/calls"
if [ ! -f "$d/seen" ] || [ -n "{'1' if always else ''}" ]; then touch "$d/seen"; cat "$d/limit.json"; else {ok}; fi"""


def test_usage_limit_that_resets_soon_is_waited_out_and_the_session_runs_again():
    import time
    with tempfile.TemporaryDirectory() as d:
        m = pipeline(d, limit_script(d))
        (m.WORK / "plan.json").write_text(json.dumps({"refresh": [{"common_name": "Row 1"}]}))
        slept = []; m.sleep_until = slept.append
        m.research()
        calls = (Path(d) / "calls").read_text().splitlines()
        assert len(slept) == 1 and 7200 - 90 < slept[0] - time.time() <= 7200 + m.LIMIT_MARGIN + 5, (slept, time.time())
        assert calls[0] == calls[1] == "Pass 1 of 2: listings" != calls[2], calls        # the same session again, not the next one
        assert sum("usage limit: waiting until" in x and "then carrying on" in x for x in m.LOG) == 1, m.LOG
        assert not any("FAILED" in x or "(retry)" in x and "listings" in x for x in m.LOG), m.LOG
        s = m.state()
        assert s["research"] == f"ran {m.TODAY}" and m.SPENT["failed"] == 0 and m.SPENT["errors"] == 0, (s, m.SPENT)
        assert any("usage limit" in x and "waited until" in x for x in s["notes"]), s["notes"]
        assert "usage limit" in (m.WORK / "run_report.md").read_text() and not (m.WORK / "retry").exists()
        m.save_state(pending=dict(total=1, added=0, changed=0)); m.notify()
        assert any(x.startswith("notify") and "usage limit was reached" in x and "waited until" in x for x in m.LOG), m.LOG


def test_usage_limit_is_waited_for_once_a_stage_and_only_when_near_enough():
    import os
    with tempfile.TemporaryDirectory() as d:        # the limit is still there after the wait: counted as failures from then on
        m = pipeline(d, limit_script(d, always=True))
        slept = []; m.sleep_until = slept.append
        m.research()
        assert len(slept) == 1 and sum("FAILED" in x for x in m.LOG) == 3 and any("three sessions in a row failed" in x for x in m.LOG), m.LOG
        assert m.state()["research"].startswith(f"failed {m.TODAY}: You've hit your weekly limit") and (m.WORK / "retry").exists()
    for env, after in (({"APT_LIMIT_WAIT": "0"}, "2h"), ({}, "7h"), ({"APT_RUN_TIMEOUT": "9000"}, "2h")):
        with tempfile.TemporaryDirectory() as d:    # switched off; too far away; the run's own time would be over
            m = pipeline(d, limit_script(d, after=after, always=True))
            os.environ.update(env)
            slept = []; m.sleep_until = slept.append
            try:
                m.research()
            finally:
                for k in env:
                    os.environ.pop(k)
            assert not slept and sum("FAILED" in x for x in m.LOG) == 3 and not any("waiting until" in x for x in m.LOG), (env, after, m.LOG)
            assert m.state()["research"].startswith(f"failed {m.TODAY}"), m.state()


def test_review_waits_out_a_usage_limit_instead_of_holding_the_cycle():
    with tempfile.TemporaryDirectory() as d:
        m = pipeline(d, limit_script(d))
        f = m.DATA / f"add_{m.STAMP}_updates.json"; f.write_text(json.dumps([{"common_name": "Alpha", "recent_add": "2099-01: x."}]))
        slept = []; m.sleep_until = slept.append
        m.review()
        assert len(slept) == 1 and f.exists() and not (m.WORK / "held").exists() and not (m.WORK / "retry").exists(), m.LOG
        assert m.state()["review"].startswith("ran") and not any("trying once more" in x or "FAILED" in x for x in m.LOG), m.LOG
        assert any("review stage" in x for x in m.state()["notes"]), m.state()


def test_review_is_told_which_new_rows_an_earlier_row_really_carries():
    with tempfile.TemporaryDirectory() as d:        # 2026-12-05: new rows were removed because the rebuilt names file listed them
        m = pipeline(d, """printf '%s' "$2" > "$(dirname "$0")/prompt"; echo '{"is_error": false, "total_cost_usd": 0.1}'""")
        new = lambda name: dict(common_name=name, actor_type="State", summary="s", links=["https://v.example/a"])
        (m.DATA / f"add_{m.STAMP}.json").write_text(json.dumps([new("Alpha Bear"), new("Beta Cat")]))
        (m.DATA / f"add_{m.STAMP}_updates.json").write_text(json.dumps([{"common_name": "Gamma Dog", "recent_add": "2099-01: x."}]))
        (m.DATA / "old_rows.json").write_text(json.dumps([new("beta cat"), new("Gamma Dog")]))
        (m.DATA / "add_20200101_updates.json").write_text(json.dumps([{"common_name": "Alpha Bear", "actor_type": "State"}]))    # an update is not a row
        (m.DATA / "row_dates.json").write_text(json.dumps({"Alpha Bear": "2020-01-01"}))
        (m.DATA / "existing_names.txt").write_text("Alpha Bear [X; State] :: A\nBeta Cat [X; State] :: B\nGamma Dog [X; State] :: G\n")
        m.review()
        said = (Path(d) / "prompt").read_text()
        assert "New rows among them: Alpha Bear; Beta Cat." in said and "an earlier row is already called Beta Cat, so" in said, said[-900:]
        (m.DATA / "old_rows.json").unlink(); m.save_state(reviewed={})
        m.review()
        said = (Path(d) / "prompt").read_text()
        assert "no earlier row has any of these common names" in said and "is no reason to remove it" in said, said[-900:]
        assert "never a\n   reason to remove the row" in said, "the prompt itself must say that a row's own line is not a duplicate"
        (m.DATA / f"add_{m.STAMP}.json").unlink(); m.save_state(reviewed={})
        m.review()
        assert "New rows among them" not in (Path(d) / "prompt").read_text()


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


PY_FAKE = """exec python3 -I - "$@" <<'PY'
import json, os, re, sys, time, datetime
prompt = sys.argv[2]
trace = %r
def mark(w):
    with open(trace, "a") as f: f.write(f"{w} {time.time():.3f}\\n")
m = re.search(r"Write only inside `([^`]+)/`", prompt)
d = m.group(1) if m else None
stamp = datetime.date.today().strftime("%%Y%%m%%d")
mark("start"); time.sleep(0.25)
%s
mark("end")
print(json.dumps({"is_error": False, "total_cost_usd": 0.1, "num_turns": 3}))
PY"""


def most_at_once(trace):
    n = top = 0
    for w, _ in sorted((l.split() for l in Path(trace).read_text().splitlines()), key=lambda x: (float(x[1]), x[0] == "start")):
        n += 1 if w == "start" else -1; top = max(top, n)
    return top


def test_research_side_by_side_merges_each_sessions_own_files():
    import os
    with tempfile.TemporaryDirectory() as d:
        body = """
assert d, "a side-by-side session must be told its own folder"
rows = re.findall(r'"common_name": "(Row [0-9]+)"', prompt)
if rows:
    json.dump({r: {"checked": ["q"], "result": "nothing newer"} for r in rows}, open(f"{d}/ledger_{stamp}.json", "w"))
    json.dump([{"common_name": rows[0], "recent_add": "2099-01: x."}], open(f"{d}/add_{stamp}_updates.json", "w"))
    json.dump([{"common_name": "Same Actor", "actor_type": "State", "summary": rows[0]}], open(f"{d}/add_{stamp}.json", "w"))
    open(f"{d}/run_notes.md", "w").write("note from " + rows[0] + "\\n")
"""
        m = pipeline(d, PY_FAKE % (str(Path(d) / "trace"), body))
        os.environ["APT_PARALLEL"] = "4"
        m.research()
        assert most_at_once(Path(d) / "trace") >= 3, "sessions did not run at the same time"
        led = json.loads((m.WORK / f"ledger_{m.STAMP}.json").read_text())
        assert len(led) == 40 and all(m.done(v) for v in led.values()), len(led)
        assert len(json.loads((m.WORK / "checked.json").read_text())) == 40
        upd = json.loads((m.DATA / f"add_{m.STAMP}_updates.json").read_text())
        assert sorted(u["common_name"] for u in upd) == sorted(f"Row {i}" for i in range(0, 40, 5)), upd
        new = json.loads((m.DATA / f"add_{m.STAMP}.json").read_text())
        assert [r["common_name"] for r in new] == ["Same Actor"], "the same new row from two sessions must be kept once"
        assert sum("the first stands" in x for x in m.LOG) == 7, m.LOG
        assert (m.WORK / "run_notes.md").read_text().count("note from") == 8
        assert not list(m.WORK.glob("w[0-9][0-9]")), "session folders must not be left behind"
        assert m.state()["research"] == f"ran {m.TODAY}" and m.SPENT["failed"] == 0 and abs(m.SPENT["held"]) < 1e-9, m.SPENT
        assert any("4 sessions at a time" in x for x in m.LOG)


def test_first_look_settles_quiet_rows_and_sends_the_rest_to_research():
    import os
    with tempfile.TemporaryDirectory() as d:
        body = """
m = re.search(r"`[^`]*?(work/look_[0-9_]+\\.json)`", prompt)
rows = re.findall(r'"common_name": "(Row [0-9]+)"', prompt)
if m:                                      # a first-look session: even rows are quiet, Row 3 is answered badly, Row 5 not at all
    assert "claude-haiku" in " ".join(sys.argv), sys.argv
    ans = {r: {"news": int(r.split()[1]) %% 2 == 1, "checked": ["a", "b"], "url": "https://example.org/" + r.split()[1], "what": "w"} for r in rows}
    ans["Row 4"] = {"news": False, "checked": ["only one"]}
    ans.pop("Row 5", None)
    json.dump(ans, open(os.path.join(%r, m.group(1)), "w"))
elif rows:
    open(%r, "a").write(" ".join(rows) + "|" + str("first_look" in prompt) + "\\n")
    json.dump({r: {"checked": ["q"], "result": "nothing newer"} for r in rows}, open(f"{d}/ledger_{stamp}.json", "w"))
""" % (d, str(Path(d) / "researched"))
        m = pipeline(d, PY_FAKE % (str(Path(d) / "trace"), body))
        m.write(m.WORK / "plan.json", json.dumps(dict(refresh=[dict(common_name=f"Row {i}", names="", latest="2026-01: x") for i in range(12)])))
        m.write(m.WORK / "feeds.json", json.dumps([dict(source="s", rows=["Row 0"])]))
        os.environ.update(APT_PARALLEL="3", APT_LOOK="1", APT_LOOK_CHUNK="6", APT_PASSES="refresh")
        m.research()
        sent = (Path(d) / "researched").read_text()
        got = sorted(sent.replace("|True", "").replace("|False", "").split("\n")[:-1])
        names = sorted(n for line in got for n in [" ".join(p) for p in zip(line.split()[::2], line.split()[1::2])])
        # quiet and well answered: 2, 6, 8, 10. Row 0 is in a feed post, 4 was answered with one search, 5 not answered
        assert names == sorted(f"Row {i}" for i in (0, 1, 3, 4, 5, 7, 9, 11)), names
        assert "|True" in sent, "the page the first look found must reach the research session"
        led = json.loads((m.WORK / f"ledger_{m.STAMP}.json").read_text())
        assert len(led) == 12 and led["Row 2"]["result"] == "nothing newer (first look)" and all(m.done(v) for v in led.values()), led
        assert len(json.loads((m.WORK / "checked.json").read_text())) == 12
        assert any("first look: 12 rows, 1 named in a feed post or undated, 11 looked at in 2 session(s): 4 have nothing newer" in x for x in m.LOG), m.LOG
        os.environ.update(APT_LOOK="0"); os.environ.pop("APT_PASSES", None)


def test_review_side_by_side_changes_the_files_only_when_every_session_ends_well():
    import os
    rows = [{"common_name": n, "recent_add": "2099-01: x."} for n in ("Alpha", "Bad One", "Gamma", "Delta", "Fail Me", "Zeta", "Eta")]
    body = """
assert d and "hold only the entries you are to check" in prompt
if "Fail Me" in prompt and os.environ.get("FAKE_FAIL"):
    print(json.dumps({"is_error": True, "result": "API Error", "total_cost_usd": 0})); sys.exit(0)
for f in os.listdir(d):
    if f.startswith("add_"):
        es = json.load(open(f"{d}/{f}"))
        json.dump([e for e in es if e["common_name"] != "Bad One"], open(f"{d}/{f}", "w"))
json.dump([{"common_name": "x", "verdict": "ok", "why": "y"}], open(f"{d}/review_{stamp}.json", "w"))
"""
    with tempfile.TemporaryDirectory() as d:
        m = pipeline(d, PY_FAKE % (str(Path(d) / "trace"), body))
        os.environ.update(APT_PARALLEL="3", APT_REVIEW_CHUNK="3")
        f = m.DATA / f"add_{m.STAMP}_updates.json"; f.write_text(json.dumps(rows))
        m.review()
        left = [e["common_name"] for e in json.loads(f.read_text())]
        assert left == ["Alpha", "Gamma", "Delta", "Fail Me", "Zeta", "Eta"], left
        assert most_at_once(Path(d) / "trace") >= 2 and m.state()["review"] == f"ran {m.TODAY}: 7 in, 6 out", m.state()
        assert len(json.loads((m.WORK / f"review_{m.STAMP}.json").read_text())) == 3 and not list(m.WORK.glob("r[0-9][0-9]"))
    with tempfile.TemporaryDirectory() as d:        # one session of three fails, twice: nothing is half-applied, the cycle is held
        m = pipeline(d, PY_FAKE % (str(Path(d) / "trace"), body))
        os.environ.update(APT_PARALLEL="3", APT_REVIEW_CHUNK="3", FAKE_FAIL="1")
        try:
            f = m.DATA / f"add_{m.STAMP}_updates.json"; f.write_text(json.dumps(rows))
            m.review()
        finally:
            os.environ.pop("FAKE_FAIL")
        held = m.WORK / "held" / f.name
        assert not f.exists() and json.loads(held.read_text()) == rows, "a half-finished review must leave the entries as the researcher wrote them"
        assert m.state()["review"].startswith("held") and not list(m.WORK.glob("r[0-9][0-9]"))


def test_sessions_that_hit_one_usage_limit_together_share_one_wait():
    import time
    import datetime as dt
    with tempfile.TemporaryDirectory() as d:
        m = pipeline(d, "true")
        slept = []; m.sleep_until = slept.append
        at = (dt.datetime.now().astimezone() + dt.timedelta(hours=2)).strftime("%-I:%M%p").lower()
        msg = f"You've hit your weekly limit · resets {at}"
        began = time.time() - 5
        assert m.limit_wait("refresh 1-5", msg, began) is True and len(slept) == 1
        assert m.limit_wait("refresh 6-10", msg, began) is True and len(slept) == 1, "a session caught by the same limit runs again without a second wait"
        assert m.limit_wait("refresh 11-15", msg, time.time() + 1) is False and len(slept) == 1, "the limit is still there after the wait: a failure"
        assert m.limit_wait("refresh 1-5", "API Error: Connection error", began) is False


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
