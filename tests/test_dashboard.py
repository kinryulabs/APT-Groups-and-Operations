#!/usr/bin/env python3
"""Self-test for the dashboard's data builder. Run: python tests/test_dashboard.py
Kept apart from test_harness.py on purpose: a dashboard fault must never stop the pipeline's gate."""
import datetime as dt, json, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "dashboard"))
import countries, data                                          # noqa: E402


def app(actors, forces=(), files=None):
    d = Path(tempfile.mkdtemp())
    for sub in ("build", "work/logs", "data"):
        (d / sub).mkdir(parents=True)
    (d / "build/actors.json").write_text(json.dumps(actors)); (d / "build/forces.json").write_text(json.dumps(list(forces)))
    for name, text in (files or {}).items():
        (d / name).write_text(text if isinstance(text, str) else json.dumps(text))
    return d


def row(name, country, **kw):
    return {"common_name": name, "country": country, **kw}


def test_country_labels_and_free_text():
    assert countries.codes_of("Russia / Ukraine") == ["RU", "UA"] and countries.codes_of("Russia / CIS") == ["RU"]
    assert countries.codes_of("Unattributed") == []
    assert countries.mentioned("US and UK ministries; Republic of Korea; bus operators in Peru") == ["GB", "KR", "PE", "US"]


def test_map_counts_origin_targets_and_units():
    p = data.payload(app([row("Alpha", "China", target_regions="Taiwan, Japan"), row("Beta", "Russia / Ukraine", target_regions="Taiwan"),
                          row("Gamma", "Unattributed")], [{"country": "Japan", "unit": "Cyber Defense Command"}]))
    c = p["geo"]["countries"]
    assert c["TW"]["targeted"] == 2 and c["CN"]["actors"] == [0] and c["UA"]["actors"] == [1] and c["JP"]["forces"][0]["unit"] == "Cyber Defense Command"
    assert p["geo"]["off_map"] == {"Unattributed": 1}


def test_links_come_from_overlaps_and_judged_pairs_and_skip_shared_or_generic_names():
    rows = [row("Alpha (Red Fox)", "China", overlaps="Shares tooling with Beta; one backdoor also seen with Twin."), row("Beta", "China", crowdstrike="Twin"),
            row("Gamma", "Iran", crowdstrike="Twin"), row("Backdoor (3ackd0or)", "Russia"), row("Delta", "Iran", overlaps="Not the same as Red Fox.")]
    d = app(rows, files={"data/add_20261214_correlations.json": [{"op": "distinct", "a": "Gamma", "b": "Delta", "why": "x"},
                                                                 {"op": "merge", "from": "Old", "into": "Beta", "why": "y"}]})
    g = data.payload(d)["graph"]
    assert g["edges"] == [[0, 1, "overlap"], [0, 4, "overlap"], [2, 4, "distinct"]], g["edges"]
    assert [j["op"] for j in g["judged"]] == ["distinct", "merge"]


def test_pipeline_reads_state_logs_and_changelog_and_survives_missing_files():
    assert data.payload(app([]))["pipeline"]["stages"][3]["id"] == "research"
    d = app([], files={"work/state.json": {"research": "ran 2026-12-25", "feeds_unhealthy": {"Cisco Talos": "HTTP 403"}},
                       "work/logs/run_20261225.log": "04:10:00 == stage feeds\n04:12:00 == stage research\n04:20:00 research: pass refresh: USD 1.25, 14 turns, tokens k: 9 re-read, 2 new, 1 out\n04:21:00 research: pass fix: FAILED: timeout\n",
                       "CHANGELOG.md": "## 2026-12-25\n943 actors (1 added, 20 updated).\n\n- Merged: A into B\n", "work/retry": "why"})
    p = data.payload(d)["pipeline"]
    assert p["last_log"]["passes"][0] == {"name": "refresh", "usd": 1.25, "turns": "14", "error": False} and p["last_log"]["passes"][1]["error"]
    assert p["stages"][3]["at"] == "04:12:00" and "Cisco Talos" in p["stages"][1]["detail"]
    assert p["history"] == [{"date": "2026-12-25", "total": 943, "added": 1, "updated": 20, "merged": 1}] and p["next"]["retry"]


def test_next_run_is_the_next_odd_week_friday():
    tz = dt.timezone(dt.timedelta(hours=8)); d = app([])
    assert data.next_run(d, dt.datetime(2026, 12, 20, 14, 0, tzinfo=tz))["at"].startswith("2026-12-25T04:00")
    assert data.next_run(d, dt.datetime(2026, 12, 25, 9, 0, tzinfo=tz))["at"].startswith("2027-01-08T04:00")


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for n, f in tests:
        try:
            f()
        except Exception as e:
            failed += 1; print(f"FAIL {n}: {type(e).__name__}: {str(e)[:300]}")
    print(f"dashboard self-test: {len(tests) - failed} of {len(tests)} passed")
    sys.exit(1 if failed else 0)
