#!/usr/bin/env python3
"""Self-test of scripts/quality.py and of the gate's use of it. No network, standard library only."""
import importlib.util, json, os, sys, tempfile, traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import quality as Q


def row(name, **kw):
    a = dict(common_name=name, country="Russia", actor_type="State", sponsor="GRU", confidence="High", first_seen="2007", summary="s",
             tools="X-Agent", crowdstrike="Fancy Bear", microsoft="Forest Blizzard", other_names="Sofacy", mitre_id="G0007",
             links=["https://a.example/1", "https://a.example/2"])
    a.update(kw); return a


def test_a_cell_that_was_filled_and_is_now_empty_is_a_regression():
    r = Q.compare([row("APT28")], [row("APT28", sponsor="", tools="")])
    assert sorted((x["kind"], x["field"]) for x in r) == [("emptied", "sponsor"), ("emptied", "tools")], r


def test_a_vendor_name_moved_to_other_names_is_not_lost():
    assert Q.compare([row("A", microsoft="Old Tempest (2023)")], [row("A", microsoft="", other_names="Sofacy; Old Tempest")]) == []
    assert Q.compare([row("A", microsoft="Old Tempest")], [row("A", microsoft="")])[0]["field"] == "microsoft"


def test_country_change_counts_unless_the_row_was_unattributed():
    assert Q.compare([row("A")], [row("A", country="China")])[0]["kind"] == "country"
    assert Q.compare([row("A", country="Unattributed")], [row("A", country="China")]) == []


def test_lost_links_count_unless_they_are_known_dead():
    new = row("A", links=["https://a.example/1"])
    assert Q.compare([row("A")], [new])[0]["kind"] == "links"
    assert Q.compare([row("A")], [new], dead={"https://a.example/2"}) == []
    assert Q.compare([row("A")], [row("A", links=["https://a.example/1", "https://b.example/9"])]) == [], "a replaced link is not a loss"


def test_confidence_raised_without_a_new_link_is_only_watched():
    r = Q.compare([row("A")], [row("A", confidence="Confirmed")])
    assert [x["kind"] for x in r] == ["watch"], r
    assert Q.compare([row("A")], [row("A", confidence="Confirmed", links=row("A")["links"] + ["https://gov.example/x"])]) == []


def test_golden_facts():
    facts = [dict(row="APT28", country="Russia", names=["Fancy Bear", "Forest Blizzard"], mitre="G0007", confidence="High")]
    assert Q.golden([row("APT28")], facts) == []
    bad = Q.golden([row("APT28", country="China", crowdstrike="", confidence="Low", mitre_id="")], facts)
    assert sorted(x["field"] for x in bad) == ["confidence", "country", "mitre_id", "names"], bad
    assert Q.golden([row("Other")], facts)[0]["what"] == "no row carries this name"
    assert Q.golden([row("Sofacy Group", other_names="APT28")], facts) == [], "a fact finds its row under any of its names"
    assert Q.golden([row("X", other_names="APT28"), row("Y", other_names="APT28")], facts)[0]["what"] == "2 rows carry this name"
    assert Q.golden([row("APT280")], facts)[0]["what"] == "no row carries this name", "names match whole, not as a prefix"


def test_the_shipped_golden_file_holds_on_the_built_sheet():
    built = ROOT / "build/actors.json"
    facts = json.loads((ROOT / "data/golden.json").read_text())
    assert len(facts) >= 30 and all(f.get("row") and f.get("country") for f in facts)
    if built.exists():
        assert Q.golden(json.loads(built.read_text()), facts) == []


def test_metrics_and_line():
    res = Q.check([row("A"), row("B", first_seen="", links=["https://x.example"])], [row("A"), row("B")], [])
    assert res["metrics"]["state_no_first_seen"] == 1 and res["metrics"]["single_link"] == 1 and res["before"]["single_link"] == 0
    assert "2 row regression(s) (1 emptied, 1 links)" in Q.line(res) and "rows on one link 1 (+1)" in Q.line(res), Q.line(res)


def gate_module(tmp):
    tmp = Path(tmp); (tmp / "work").mkdir(); (tmp / "data").mkdir(); (tmp / "build").mkdir()
    for k in [k for k in os.environ if k.startswith("APT_")]:
        os.environ.pop(k, None)
    os.environ["ONEVIEW_NOTIFY_OFF"] = "1"
    spec = importlib.util.spec_from_file_location("apt_run_q", ROOT / "pipeline/run.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    m.WORK, m.DATA, m.BUILD = tmp / "work", tmp / "data", tmp / "build"
    m.LOG = []; m.log = lambda *a: m.LOG.append(" ".join(str(x) for x in a))
    return m


def test_the_gate_takes_back_the_updates_that_made_a_row_worse():
    with tempfile.TemporaryDirectory() as d:
        m = gate_module(d)
        old = [row("APT28"), row("Turla")]
        (m.DATA / "golden.json").write_text(json.dumps([dict(row="APT28", country="Russia")]))
        upd = m.DATA / f"add_{m.STAMP}_updates.json"
        upd.write_text(json.dumps([dict(common_name="APT28", set=dict(sponsor="")), dict(common_name="Turla", recent_add="2026-12: x.")]))
        (m.DATA / f"add_{m.STAMP}.json").write_text(json.dumps([row("New One")]))
        def build():                       # a stand-in for `apt.py build`: applies what is in the update file
            rows = {a["common_name"]: dict(a) for a in old}
            for e in json.loads(upd.read_text()):
                rows[e["common_name"]].update(e.get("set", {}))
            (m.BUILD / "actors.json").write_text(json.dumps(list(rows.values())))
        calls = []
        class R: returncode = 0; stdout = ""; stderr = ""
        m.run = lambda cmd, **kw: (calls.append(cmd[-1]), build(), R())[2]
        build()
        m.quality_check(old)
        left = json.loads(upd.read_text())
        assert [e["common_name"] for e in left] == ["Turla"], left
        assert len(json.loads((m.DATA / f"add_{m.STAMP}.json").read_text())) == 1, "new rows are not touched"
        assert calls == ["build"] and m.snapshot()[0]["sponsor"] == "GRU"
        assert any("1 update(s) to 1 row(s) made the row worse and were taken back" in x for x in m.LOG), m.LOG
        q = m.state()["quality"]
        assert q["taken_back"] == 1 and q["regressions"] == 0 and q["golden"] == 0 and (m.WORK / "quality.json").exists(), q


def test_a_fixed_fact_still_broken_after_that_rejects_the_cycle():
    with tempfile.TemporaryDirectory() as d:
        m = gate_module(d)
        (m.DATA / "golden.json").write_text(json.dumps([dict(row="APT28", country="Russia")]))
        (m.BUILD / "actors.json").write_text(json.dumps([row("APT28", country="China")]))
        why = []
        def reject(r): why.append(r); raise SystemExit(1)
        m.reject = reject
        try:
            m.quality_check([row("APT28", country="China")]); raise AssertionError("not rejected")
        except SystemExit:
            pass
        assert "fixed fact(s) about well-known rows no longer hold" in why[0] and "APT28 country" in why[0], why


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_")]
    ok = 0
    for n, f in tests:
        try:
            f(); ok += 1
        except Exception as e:
            print(f"FAIL {n}: {type(e).__name__}: {e}"); traceback.print_exc()
    print(f"quality self-test: {ok} of {len(tests)} passed")
    sys.exit(0 if ok == len(tests) else 1)
