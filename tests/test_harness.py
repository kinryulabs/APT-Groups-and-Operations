#!/usr/bin/env python3
"""Self-test for the pipeline's own logic (no network, no Claude). Run: python tests/test_harness.py
The gate runs it before every build; a failure stops the cycle and leaves the published sheet as it was."""
import json, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "pipeline")]
import fixups, feeds, forces                             # noqa: E402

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
