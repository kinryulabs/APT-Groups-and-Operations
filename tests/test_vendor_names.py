#!/usr/bin/env python3
"""Self-test for the vendor name-list checker. Run: python tests/test_vendor_names.py
Never touches the network: every download goes through a fake fetch function, and the one test of the real
request function replaces urlopen."""
import contextlib, datetime as dt, io, json, sys, tempfile, urllib.error, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import vendor_names as vn                                       # noqa: E402

TODAY = dt.date(2026, 12, 28)
SRC = {s["id"]: s for s in vn.SOURCES}

# ---------------------------------------------------------------- one small fixture per format

MICROSOFT = json.dumps([
    {"Threat actor name": "Forest Blizzard", "Origin/Threat": "Russia", "Other names": "STRONTIUM, APT28, Fancy Bear"},
    {"Threat actor name": "Brass Typhoon", "Origin/Threat": "China", "Other names": "BARIUM, APT41"},
    {"Threat actor name": "Shadow Typhoon", "Origin/Threat": "China", "Other names": "Storm-0062"},
    {"Threat actor name": "Lace Tempest", "Origin/Threat": "Financially motivated", "Other names": "DEV-0950"},
    {"Threat actor name": "Opal Typhoon", "Origin/Threat": "China", "Other names": ""},
    {"Threat actor name": "", "Origin/Threat": "China", "Other names": "nameless"}])

MODAL = "https://www.crowdstrike.com/en-us/adversaries/%s/_jcr_content/root/container/container/adversary.modal/"
CROWDSTRIKE = """<html><head><script>var x = "<li data-modal-path='nope'>Script Bear</li>";</script></head><body>
<div class="adversary-group" data-adversary-group><h4>eCrime <span class="adversary-group-count">(1)</span></h4><ul>
 <li class="adversary-item" data-adversary-item data-target-countries="[&#34;ua&#34;]" data-modal-path="%s">
   <button>Bitwise Spider</button></li></ul></div>
<div class="adversary-group" data-adversary-group><h4>Russian Federation <span>(2)</span></h4><ul>
 <li class="adversary-item" data-modal-path="%s"><button>Fancy Bear</button></li>
 <li class="adversary-item" data-modal-path="https://evil.example/en-us/adversaries/crude-bear/x"><button>Crude Bear</button></li>
</ul></div><h4>Meet the Adversaries</h4></body></html>""" % (MODAL % "bitwise-spider", MODAL % "fancy-bear")
CS_MODAL_FANCY = """<div><h2 id="adversaryNme" class="adversary-name"> Fancy Bear </h2>
<p id="adversaryOrigin">Russian Federation, Eastern Europe</p><div class="adversary-trait"><h3>Community Identifiers</h3>
<p id="adversaryIdentifiers">Sofacy, APT28, Tsar-Team, Forest Blizzard</p></div><p id="adversaryMotivations">State-Sponsored</p></div>"""
CS_MODAL_BITWISE = '<div><p id="adversaryIdentifiers">LockBit</p></div>'

UNIT42 = """<html><body><ul><li><a href="https://unit42.paloaltonetworks.com/tag/fighting-ursa/">Fighting Ursa</a></li>
<li><a href="https://unit42.paloaltonetworks.com/tag/howling-scorpius/">Howling Scorpius</a></li></ul>
<h2><strong>Nation-State Threat Actor Groups </strong></h2>
<h2><a id="a"></a>Ursa – Russia</h2><p>Russian groups are named for the bear.</p>
<h3><a id="b"></a>Fighting Ursa</h3><h4>Also Known As</h4><p>APT28, Fancy Bear, G0007, Sofacy</p>
<h4>Summary</h4><p>Fighting Ursa is a group, not a list, of names.</p>
<h3>Cloaked Ursa</h3><h4>Summary</h4><p>No alias paragraph here.</p>
<h2>Taurus – China</h2><h3>Quiet Taurus</h3><h4>Also Known As</h4><p>Nobody Known, Still Nobody</p>
<h2><strong>Cybercrime Threat Actor Groups</strong></h2><h3>Scorpius – Ransomware</h3>
<h3>Howling Scorpius</h3><h3>Also Known As</h3><p>Akira</p>
<h3>Tags</h3><h3>Table of Contents</h3><p>Not, Names</p></body></html>"""


def sophos_page(profiles):
    payload = "12:[\"$\",\"div\",null,{\"items\":" + json.dumps(profiles) + "}]\n"
    return ("<html><body><table><tr><td><a href=\"/en-us/threat-profiles/x\">X</a></td></tr></table>"
            "<script>self.__next_f.push([1," + json.dumps(payload[:40]) + "])</script>"
            "<script>self.__next_f.push([1," + json.dumps(payload[40:]) + "])</script></body></html>")


def profile(title, state, objectives, aliases):
    slug = title.lower().replace(" ", "-")
    return {"uniqueId": "1$" + slug, "title": title, "description": "x \"quoted\" {brace}", "objectives": objectives,
            "url": "https://www.sophos.com/en-us/threat-profiles/" + slug, "stateSponsored": state, "aliases": aliases}


SECUREWORKS = sophos_page([
    profile("IRON TWILIGHT", ["Russia"], ["Espionage"], ["APT28 (FireEye)", "Fancy Bear (CrowdStrike)", "TG-4127 (SCWX CTU)"]),
    profile("BRONZE ATLAS", ["China"], ["Espionage"], ["APT41 (FireEye)", "Winnti"]),
    profile("BRONZE VINEWOOD", ["China"], ["Espionage"], ["BRONZE EXPRESS", "APT31 (FireEye)"]),
    profile("BRONZE NOWHERE", ["China"], ["Espionage"], ["Unheard Of (Nobody)"]),
    profile("GOLD MYSTIC", [], ["Financial Gain", "Ransomware"], ["LockBit Gang"]),
    profile("BRONZE TWO", ["China"], ["Espionage"], ["Fancy Bear (CrowdStrike)", "Winnti"])])

GTIG = """<table><tr><td><p><strong>Origin or Type</strong></p></td><td><p><strong>Group Name</strong></p></td></tr>
<tr><td>Russia</td><td>RELIC</td></tr></table>
<table><tr><td><p>Origin or Type</p></td><td><p>Previously Used Names</p></td><td><p><strong>New Names</strong></p></td></tr>
<tr><td><p><span>Russia</span></p></td><td><p><span>APT28, FROZENLAKE</span></p></td><td><p>LAKE RELIC</p></td></tr>
<tr><td><p>PRC</p></td><td><p>APT41</p></td><td><p>SPIRE CASTLE</p></td></tr>
<tr><td><p>Cybercriminal</p></td><td><p>FIN99</p></td><td><p>NOVEL COMET</p></td></tr></table>"""

MANDIANT = """<h2>Global threats - Russia </h2><div><p><b>APT 28</b></p><p>Also known as: Tsar Team</p>
<p>Suspected attribution: Russian government</p><p>Overview: APT28 is described here, APT29 is not a heading.</p>
<p><b>APT29</b></p><p>Suspected attribution: Russia</p></div>
<h2>Global threats - China</h2><p>APT41</p><p>Suspected attribution: China</p><p>APT 41</p><p>Suspected attribution: China</p>
<h2>Global threats - Rest of world</h2><p>APT32</p><p>Also known as: OceanLotus Group</p><p>Suspected attribution: Vietnam</p>
<p>APT9</p><p>Suspected attribution: Based on available data, we assess that this is a freelancer group with some nation-state sponsorship.</p>"""

DRAGOS = """<div class="PagePromo-media"><a class="Link" aria-label="ELECTRUM" href="https://www.dragos.com/threat/electrum"><picture></picture></a></div>
<div class="PagePromo-title"><a class="Link" href="https://www.dragos.com/threat/electrum">ELECTRUM</a></div>
<div class="PagePromo-title"><a class="Link" href="https://www.dragos.com/threat/voltzite">VOLTZITE</a></div>
<a href="https://www.dragos.com/threat/overview">Read more</a><a href="https://www.dragos.com/blog/x">BLOGPOST</a>"""

MISP = json.dumps({"name": "Threat Actor", "values": [
    {"value": "APT28", "uuid": "5b4ee3ea-eee3-4c8e-8323-85ae32658754",
     "meta": {"country": "RU", "synonyms": ["Fancy Bear", "Sofacy"], "origin:TA422": "Proofpoint",
              "origin:Forest Blizzard": "Microsoft", "origin:Pawn Storm": "Trend Micro", "origin:Whatever": "Some Blog"}},
    {"value": "No Meta"}, {"value": "Other", "meta": {"synonyms": ["Zzz"], "origin:TA999": "Proofpoint"}}]})

KEV = json.dumps({"title": "CISA Catalog", "count": 3, "vulnerabilities": [
    {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2023-3519", "dateAdded": "2023-07-19", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "not a cve", "dateAdded": "2024-01-01"}]})

FIXTURE = {"microsoft": MICROSOFT, "crowdstrike": CROWDSTRIKE, "gtig": GTIG, "mandiant": MANDIANT, "unit42": UNIT42,
           "secureworks": SECUREWORKS, "dragos": DRAGOS, "misp": MISP, "kev": KEV}

ROWS = [
    {"common_name": "APT28", "country": "Russia", "microsoft": "Forest Blizzard", "crowdstrike": "Fancy Bear",
     "mandiant": "APT28", "gtig": "", "unit42": "", "secureworks": "IRON TWILIGHT", "proofpoint": "",
     "trendmicro": "Pawn Storm", "other_names": "Sofacy, Sednit (ESET), Tsar Team", "mitre_id": "G0007"},
    {"common_name": "APT41", "country": "China", "microsoft": "Brass Typhoon", "mandiant": "APT41 (HOODOO)",
     "gtig": "SPIRE CASTLE (formerly APT41)", "secureworks": "", "other_names": "Winnti, BARIUM"},
    {"common_name": "APT31", "country": "China", "microsoft": "Violet Typhoon", "mandiant": "APT31",
     "secureworks": "BRONZE EXPRESS", "other_names": "Zirconium"},
    {"common_name": "Storm-0062", "country": "China", "microsoft": "Storm-0062, Shadow Typhoon", "other_names": "DarkShadow"},
    {"common_name": "Akira", "country": "Unattributed", "unit42": "", "secureworks": "TG-1234", "other_names": "Akira ransomware"},
    {"common_name": "Cl0p", "country": "Russia", "microsoft": "", "other_names": "Lace Tempest, TA505 (overlap)"},
    {"common_name": "APT29", "country": "Russia", "mandiant": "APT29", "microsoft": "Midnight Blizzard"},
    "not a row",
]


def tmp():
    return Path(tempfile.mkdtemp())


def small(ids=None):
    """The real source specs with the entry floors lowered to fit the fixtures."""
    return [dict(s, min=1) for s in vn.SOURCES if ids is None or s["id"] in ids]


def fake(table, calls=None):
    """fetch(url, timeout, max_bytes) answering from {url: answer}. An answer is text (200), a (status, detail)
    pair, or a list of those used one per request. Unknown URLs are gone (404)."""
    def fetch(url, timeout, max_bytes):
        if calls is not None:
            calls.append(url)
        ans = table.get(url, ("gone", "404"))
        if isinstance(ans, list):
            ans = ans.pop(0) if len(ans) > 1 else ans[0]
        if isinstance(ans, str):
            return "ok", ans.encode("utf-8"), "200"
        return ans[0], None, ans[1]
    return fetch


def web(**over):
    table = {SRC[k]["url"]: v for k, v in FIXTURE.items()}
    table[MODAL % "fancy-bear"] = CS_MODAL_FANCY
    table[MODAL % "bitwise-spider"] = CS_MODAL_BITWISE
    for k, v in over.items():
        table[SRC[k]["url"]] = v
    return table


def call(d, table=None, calls=None, **kw):
    kw.setdefault("sources", small())
    kw.setdefault("allow_restricted", True)
    return vn.run(kw.pop("rows", ROWS), d / "gaps.json", d / "dl", fetch=fake(web() if table is None else table, calls),
                  today=TODAY, sleep=lambda _: None, **kw)


def pick(items, **want):
    return [r for r in items if all(r.get(k) == v for k, v in want.items())]


def names(entries):
    return [e["name"] for e in entries]


# ---------------------------------------------------------------- names

def test_normalisation():
    for a in ("APT28", "APT 28", "apt-28", "Apt_28", "APT28 (Mandiant)", " APT\u00a028 ", "APT28 [FireEye]"):
        assert vn.norm(a) == "apt28", a
    assert vn.norm("TEMP.Hex") == vn.norm("Temp Hex") == "temphex"
    assert vn.norm("Türkiye") == "turkiye" and vn.norm("LAPSUS$") == "lapsus" and vn.norm("(only a remark)") == ""
    assert vn.norm("Tsar-Team") == vn.norm("Tsar Team") and vn.norm("APT4") != vn.norm("APT41")
    assert vn.strip_parens("Billbug (formerly Thrip)") == "Billbug" and vn.strip_parens("A (b (c)) D") == "A D"
    assert vn.usable("apt1") and not vn.usable("t5") and not vn.usable("123456") and not vn.usable("")


def test_split_names_and_cell_has():
    assert vn.split_names("Blackfly, Grayfly") == (["Blackfly", "Grayfly"], [])
    assert vn.split_names("APT41 (HOODOO)") == (["APT41"], ["HOODOO"])
    assert vn.split_names("DARK CASTLE (UNC2814; link to GALLIUM unconfirmed)") == (["DARK CASTLE"], ["UNC2814", "link to GALLIUM unconfirmed"])
    assert vn.split_names("Earth Tengshe (A41APT sub-cluster); Earth Kasha (MirrorFace)")[0] == ["Earth Tengshe", "Earth Kasha"]
    assert vn.split_names("") == ([], []) and vn.split_names(None) == ([], []) and vn.split_names("A (unclosed, b") == (["A"], ["unclosed", "b"])
    cell = "Earth Baku (subclusters Earth Longzhi, Earth Freybug)"
    for name in ("Earth Baku", "earth-longzhi", "EARTH FREYBUG"):
        assert vn.cell_has(cell, vn.norm(name)), name
    assert not vn.cell_has(cell, vn.norm("Earth Free")) and not vn.cell_has(cell, vn.norm("Baku Earth"))
    assert not vn.cell_has("APT41 (HOODOO)", vn.norm("APT4")) and vn.cell_has("APT41 (HOODOO)", "hoodoo")
    assert vn.cell_has("APT 28", "apt28") and vn.cell_has("RedHotel (TAG-22)", vn.norm("TAG 22"))
    assert not vn.cell_has("", "apt28") and not vn.cell_has("APT28", "")


def test_countries():
    assert vn.canon_country("Russian Federation") == vn.canon_country("Russia") == vn.canon_country("RU") == "russia"
    assert vn.canon_country("People's Republic of China (PRC)") == vn.canon_country("PRC") == "china"
    assert vn.canon_country("China, Financially motivated") == "china" and vn.canon_country("eCrime") == ""
    assert vn.canon_country("Israel, Lebanon") == "" and vn.canon_country("") == "" and vn.canon_country("Korea") == ""


def test_index_ignores_remarks_and_short_keys():
    ix = vn.Index(ROWS)
    assert len(ix.rows) == 7
    assert [i for i, _ in ix.find("apt28")] == [0, 0] and {f for _, f in ix.find("apt28")} == {"common_name", "mandiant"}
    assert ix.find("g0007") == [(0, "mitre_id")] and ix.find("sednit") == [(0, "other_names")]
    assert ix.find("eset") == [] and ix.find("hoodoo") == [] and ix.find("ta505") == [(5, "other_names")]


# ---------------------------------------------------------------- parsers

def test_parse_microsoft():
    got = vn.parse_microsoft(MICROSOFT, SRC["microsoft"])
    assert names(got) == ["Forest Blizzard", "Brass Typhoon", "Shadow Typhoon", "Lace Tempest", "Opal Typhoon"]
    assert got[0]["aliases"] == ["STRONTIUM", "APT28", "Fancy Bear"] and got[0]["origin"] == "Russia" and not got[0]["criminal"]
    assert got[3]["criminal"] and got[0]["column"] == "microsoft" and got[0]["url"].startswith("https://learn.microsoft.com/")


def test_parse_crowdstrike():
    aux = {"fancy-bear": CS_MODAL_FANCY, "bitwise-spider": CS_MODAL_BITWISE}
    got = vn.parse_crowdstrike(CROWDSTRIKE, SRC["crowdstrike"], aux)
    assert names(got) == ["Bitwise Spider", "Fancy Bear", "Crude Bear"]          # nothing from inside <script>
    assert got[0]["criminal"] and got[0]["origin"] == "eCrime" and got[0]["aliases"] == ["LockBit"]
    assert got[1]["origin"] == "Russian Federation" and got[1]["aliases"] == ["Sofacy", "APT28", "Tsar-Team", "Forest Blizzard"]
    assert got[1]["url"] == "https://www.crowdstrike.com/en-us/adversaries/fancy-bear/"
    assert got[2]["aliases"] == [] and got[2]["url"] == SRC["crowdstrike"]["url"]   # odd link: listed, never followed
    assert vn.crowdstrike_modal_urls(CROWDSTRIKE) == {"fancy-bear": MODAL % "fancy-bear", "bitwise-spider": MODAL % "bitwise-spider"}
    assert [e["aliases"] for e in vn.parse_crowdstrike(CROWDSTRIKE, SRC["crowdstrike"], None)] == [[], [], []]


def test_parse_unit42():
    got = vn.parse_unit42(UNIT42, SRC["unit42"])
    assert names(got) == ["Fighting Ursa", "Cloaked Ursa", "Quiet Taurus", "Howling Scorpius"]
    assert got[0]["aliases"] == ["APT28", "Fancy Bear", "G0007", "Sofacy"] and got[0]["origin"] == "Russia"
    assert got[0]["url"] == "https://unit42.paloaltonetworks.com/tag/fighting-ursa/" and not got[0]["criminal"]
    assert got[1]["aliases"] == [] and got[1]["url"] == SRC["unit42"]["url"]
    assert got[2]["origin"] == "China" and got[3]["criminal"] and got[3]["origin"] == "Ransomware" and got[3]["aliases"] == ["Akira"]


def test_parse_secureworks():
    got = vn.parse_secureworks(SECUREWORKS, SRC["secureworks"])
    assert names(got) == ["IRON TWILIGHT", "BRONZE ATLAS", "BRONZE VINEWOOD", "BRONZE NOWHERE", "GOLD MYSTIC", "BRONZE TWO"]
    assert got[0]["aliases"] == ["APT28 (FireEye)", "Fancy Bear (CrowdStrike)", "TG-4127 (SCWX CTU)"]
    assert got[0]["origin"] == "Russia" and got[0]["url"] == "https://www.sophos.com/en-us/threat-profiles/iron-twilight"
    assert got[4]["criminal"] and got[4]["origin"] == "" and not got[1]["criminal"]
    assert vn.parse_secureworks("<html>no payload</html>", SRC["secureworks"]) == []


def test_parse_gtig_and_mandiant():
    got = vn.parse_gtig(GTIG, SRC["gtig"])
    assert names(got) == ["LAKE RELIC", "SPIRE CASTLE", "NOVEL COMET"]           # header row and the 2-cell table skipped
    assert got[0]["aliases"] == ["APT28", "FROZENLAKE"] and got[0]["origin"] == "Russia" and got[0]["column"] == "gtig"
    assert vn.canon_country(got[1]["origin"]) == "china" and got[2]["criminal"]
    got = vn.parse_mandiant(MANDIANT, SRC["mandiant"])
    assert names(got) == ["APT28", "APT29", "APT41", "APT32", "APT9"]
    assert got[0]["aliases"] == ["Tsar Team"] and got[0]["origin"] == "Russia" and got[2]["origin"] == "China"
    assert got[3]["origin"] == "Vietnam" and got[3]["aliases"] == ["OceanLotus Group"] and got[4]["origin"] == ""


def test_parse_dragos_and_misp():
    got = vn.parse_dragos(DRAGOS, SRC["dragos"])
    assert names(got) == ["ELECTRUM", "VOLTZITE"] and got[0]["url"] == "https://www.dragos.com/threat/electrum"
    assert got[0]["column"] is None and got[0]["aliases"] == []
    got = vn.parse_misp(MISP, SRC["misp"])
    assert sorted((e["name"], e["column"]) for e in got) == [("Forest Blizzard", "microsoft"), ("Pawn Storm", "trendmicro"),
                                                             ("TA422", "proofpoint"), ("TA999", "proofpoint")]
    ta = pick(got, name="TA422")[0]
    assert ta["aliases"] == ["APT28", "Fancy Bear", "Sofacy"] and ta["vendor"] == "Proofpoint" and ta["origin"] == "RU"
    assert ta["url"].endswith("#5b4ee3ea-eee3-4c8e-8323-85ae32658754") and pick(got, name="TA999")[0]["url"] == SRC["misp"]["page"]


def test_kev_helper():
    d = tmp()
    (d / "kev.json").write_text(KEV, encoding="utf-8")
    got = vn.kev_index(d / "kev.json")
    assert got == {"CVE-2021-44228": {"date_added": "2021-12-10", "ransomware": True},
                   "CVE-2023-3519": {"date_added": "2023-07-19", "ransomware": False}}
    assert vn.kev_index(d / "absent.json") == {}
    (d / "kev.json").write_text("{ not json", encoding="utf-8")
    assert vn.kev_index(d / "kev.json") == {}
    (d / "kev.json").write_text("[1, 2]", encoding="utf-8")
    assert vn.kev_index(d / "kev.json") == {}


# ---------------------------------------------------------------- the three lists

def test_missing_list():
    s = call(tmp())
    m = s["missing"]
    # the row already carries the name outside the column
    lace = pick(m, name="Lace Tempest")[0]
    assert lace["common_name"] == "Cl0p" and lace["kind"] == "empty" and lace["basis"] == "row already carries the name"
    assert lace["matched_on"] == ["other_names"] and lace["strength"] == "strong" and lace["column"] == "microsoft"
    # found through the vendor's own aliases, column empty
    ursa = pick(m, name="Fighting Ursa")[0]
    assert ursa["common_name"] == "APT28" and ursa["kind"] == "empty" and ursa["basis"] == "vendor's stated aliases"
    assert ursa["matched_on"] == ["APT28", "Fancy Bear", "G0007", "Sofacy"] and not ursa["origin_conflict"]
    assert ursa["evidence_url"] == "https://unit42.paloaltonetworks.com/tag/fighting-ursa/"
    lake = pick(m, name="LAKE RELIC")[0]
    assert lake["common_name"] == "APT28" and lake["matched_on"] == ["APT28"] and lake["strength"] == "single"
    atlas = pick(m, name="BRONZE ATLAS")[0]
    assert atlas["common_name"] == "APT41" and atlas["matched_on"] == ["APT41", "Winnti"] and atlas["strength"] == "strong"
    # column holds a different name
    vine = pick(m, name="BRONZE VINEWOOD")[0]
    assert vine["kind"] == "different" and vine["cell"] == "BRONZE EXPRESS" and vine["cell_name_listed"] is False
    scorp = pick(m, name="Howling Scorpius")[0]
    assert scorp["common_name"] == "Akira" and scorp["origin"] == "Ransomware"
    # names the column already has, bracketed remarks included, are not reported
    for present in ("Forest Blizzard", "Brass Typhoon", "Fancy Bear", "IRON TWILIGHT", "SPIRE CASTLE", "APT28", "APT41", "APT29", "Shadow Typhoon"):
        assert not pick(m, name=present), present
    assert all(r["evidence_url"].startswith("https://") and r["source"] in SRC for r in m)
    assert all(r["column"] in vn.COLUMNS for r in m)


def test_unlisted_list():
    s = call(tmp())
    u = s["unlisted"]
    got = {(r["column"] or r["vendor"], r["name"]): r for r in u}
    assert ("microsoft", "Opal Typhoon") in got and got[("microsoft", "Opal Typhoon")]["origin"] == "China"
    assert got[("secureworks", "BRONZE NOWHERE")]["aliases"] == ["Unheard Of (Nobody)"]
    assert got[("secureworks", "GOLD MYSTIC")]["criminal"] is True and got[("secureworks", "BRONZE NOWHERE")]["criminal"] is False
    assert got[("gtig", "NOVEL COMET")]["criminal"] is True and got[("crowdstrike", "Bitwise Spider")]["criminal"] is True
    assert got[("unit42", "Quiet Taurus")]["origin"] == "China" and ("unit42", "Cloaked Ursa") in got
    assert got[("Dragos", "ELECTRUM")]["evidence_url"] == "https://www.dragos.com/threat/electrum" and ("Dragos", "VOLTZITE") in got
    assert got[("mandiant", "APT32")]["origin"] == "Vietnam" and ("crowdstrike", "Crude Bear") in got
    assert ("crowdstrike", "Fancy Bear") not in got and ("unit42", "Fighting Ursa") not in got
    # sorted with the vendor-labelled criminal names after the others, per vendor
    sw = [r["name"] for r in u if r["column"] == "secureworks"]
    assert sw == ["BRONZE NOWHERE", "GOLD MYSTIC"]
    assert all(r["evidence_url"].startswith("https://") for r in u)


def test_stale_list_only_for_complete_sources():
    s = call(tmp())
    st = {(r["column"], r["name"]): r for r in s["stale"]}
    # in the vendor's naming scheme and not on its list
    assert st[("microsoft", "Violet Typhoon")]["common_name"] == "APT31" and st[("microsoft", "Violet Typhoon")]["listed_as_alias_of"] == ""
    assert ("microsoft", "Midnight Blizzard") not in st          # "Blizzard" is not shared by three listed names here
    # the list itself gives the cell's name as another name of a current one
    old = st[("microsoft", "Storm-0062")]
    assert old["listed_as_alias_of"] == "Shadow Typhoon" and old["current_name_in_cell"] is True
    exp = st[("secureworks", "BRONZE EXPRESS")]
    assert exp["listed_as_alias_of"] == "BRONZE VINEWOOD" and exp["current_name_in_cell"] is False and exp["common_name"] == "APT31"
    assert ("secureworks", "TG-1234") not in st                  # not in the scheme, not an alias: nothing to say
    assert {c for c, _ in st} == {"microsoft", "secureworks"}    # mandiant, gtig, unit42, crowdstrike are selections
    assert all(r["evidence_url"].startswith("https://") for r in s["stale"])
    # with the same list marked incomplete nothing is called stale
    s = call(tmp(), sources=[dict(x, complete=False) for x in small()])
    assert s["stale"] == []


def test_ambiguous_is_not_claimed():
    s = call(tmp())
    amb = pick(s["ambiguous"], name="BRONZE TWO")
    assert len(amb) == 1 and amb[0]["candidates"] == {"APT28": ["Fancy Bear"], "APT41": ["Winnti"]}
    assert not pick(s["missing"], name="BRONZE TWO") and not pick(s["unlisted"], name="BRONZE TWO")
    # two aliases against one still wins; one against one does not
    ix = vn.Index(ROWS)
    e = vn.entry(SRC["unit42"], "Split Ursa", "Russia", False, ["Sofacy", "Tsar Team", "Winnti"])
    assert vn.locate(e, ix)[:2] == ("by-alias", 0)
    e = vn.entry(SRC["unit42"], "Split Ursa", "Russia", False, ["Sofacy", "Tsar Team", "Winnti", "BARIUM"])
    assert vn.locate(e, ix)[0] == "ambiguous"
    # aliases too short or numeric never match a row
    rows = ROWS + [{"common_name": "T5", "other_names": "2024"}]
    e = vn.entry(SRC["unit42"], "Odd Ursa", "", False, ["T5", "2024"])
    assert vn.locate(e, vn.Index(rows))[0] == "none"


def test_origin_conflict_is_flagged():
    rows = [{"common_name": "Sofacy", "country": "China", "unit42": "", "other_names": "APT28, Fancy Bear"}]
    s = call(tmp(), rows=rows, sources=small({"unit42"}))
    assert pick(s["missing"], name="Fighting Ursa")[0]["origin_conflict"] is True


def test_community_hints_stay_apart():
    s = call(tmp())
    c = s["community"]
    assert [(r["column"], r["name"], r["common_name"]) for r in c] == [("proofpoint", "TA422", "APT28")]
    assert c[0]["kind"] == "empty" and c[0]["source"] == "misp" and "misp-galaxy" in c[0]["evidence_url"]
    assert not [r for k in ("missing", "unlisted", "stale", "ambiguous") for r in s[k] if r["source"] == "misp"]
    assert "proofpoint" not in s["counts"] and "trendmicro" not in s["counts"]


def test_counts_and_summary():
    d = tmp()
    s = call(d)
    assert s["counts"]["secureworks"] == {"missing": 2, "unlisted": 2, "stale": 1}
    assert s["counts"]["microsoft"] == {"missing": 1, "unlisted": 1, "stale": 2}
    assert sum(c["missing"] for c in s["counts"].values()) == len(s["missing"])
    line = vn.summary_line(s)
    assert line == (f"vendor-names: 9 of 9 lists read; missing {len(s['missing'])}, unlisted {len(s['unlisted'])}, "
                    f"stale {len(s['stale'])}; ambiguous 1, community hints 1"), line
    on_disk = json.loads((d / "gaps.json").read_text(encoding="utf-8"))
    assert on_disk["generated"] == "2026-12-28" and on_disk["actors"] == len(ROWS) and on_disk["missing"] == s["missing"]
    assert on_disk["sources"]["kev"]["entries"] == 2 and on_disk["sources"]["crowdstrike"]["modals"]["fetched"] == 2


# ---------------------------------------------------------------- downloads

def test_missing_and_corrupt_downloads():
    d = tmp()
    s = vn.run(ROWS, d / "gaps.json", d / "dl", offline=True, sources=small())      # nothing downloaded yet
    assert all(v["entries"] == 0 and v["status"] == "offline" for v in s["sources"].values())
    assert s["sources"]["unit42"]["note"] == "no download" and s["missing"] == s["unlisted"] == s["stale"] == []
    assert vn.summary_line(s).startswith("vendor-names: 0 of 9 lists read") and (d / "gaps.json").exists()
    call(d)                                                                          # a good copy of everything
    (d / "dl" / "microsoft.json").write_text("{ this is not json", encoding="utf-8")
    (d / "dl" / "secureworks.html").write_bytes(b"\xff\xfe\x00garbage<<<")
    (d / "dl" / "unit42.html").unlink()
    (d / "dl" / "crowdstrike_modals.json").write_text("[broken", encoding="utf-8")
    (d / "dl" / "kev.json").write_text("null", encoding="utf-8")
    s = vn.run(ROWS, d / "gaps.json", d / "dl", offline=True, sources=small())
    src = s["sources"]
    assert src["microsoft"]["entries"] == 0 and "does not parse" in src["microsoft"]["note"]
    assert src["secureworks"]["entries"] == 0 and "fewer than" in src["secureworks"]["note"]
    assert src["unit42"]["note"] == "no download" and src["kev"]["entries"] == 0
    assert src["crowdstrike"]["entries"] == 3 and src["gtig"]["entries"] == 3     # the others still read
    assert not [r for r in s["stale"] if r["column"] in ("microsoft", "secureworks")]   # an unread list calls nothing stale
    assert pick(s["missing"], name="LAKE RELIC")


def test_failed_download_keeps_previous_copy():
    d = tmp()
    call(d)
    good = (d / "dl" / "unit42.html").read_bytes()
    calls = []
    table = web(unit42="<html><body>Checking your browser before accessing</body></html>",      # 200 but not the list
                microsoft=("error", "timeout"), secureworks=("too-big", "over 8388608 bytes"), gtig=("gone", "404"),
                dragos=("error", "503"))
    s = call(d, table, calls)
    src = s["sources"]
    assert src["unit42"]["status"] == "unparsable" and src["unit42"]["used_previous_copy"] and src["unit42"]["entries"] == 4
    assert (d / "dl" / "unit42.html").read_bytes() == good
    assert src["microsoft"]["status"] == "error" and src["microsoft"]["entries"] == 5 and src["microsoft"]["used_previous_copy"]
    assert src["secureworks"]["status"] == "too-big" and src["gtig"]["status"] == "gone" and src["gtig"]["entries"] == 3
    assert src["mandiant"]["status"] == "ok" and not src["mandiant"]["used_previous_copy"]
    assert calls.count(SRC["microsoft"]["url"]) == 2 and calls.count(SRC["dragos"]["url"]) == 2   # one retry for errors
    assert calls.count(SRC["gtig"]["url"]) == 1 and calls.count(SRC["secureworks"]["url"]) == 1
    assert pick(s["missing"], name="Fighting Ursa") and "not downloaded: " in vn.summary_line(s)
    assert "unit42 unparsable" in vn.summary_line(s) and not list((d / "dl").glob(".*tmp"))
    # an error that clears on the second try is a normal download
    calls = []
    s = call(d, web(dragos=[("error", "conn"), DRAGOS]), calls)
    assert s["sources"]["dragos"]["status"] == "ok" and calls.count(SRC["dragos"]["url"]) == 2


def test_refused_fetch_is_reported_and_never_retried():
    d = tmp()
    calls = []
    table = web(crowdstrike=("refused", "403"), secureworks=("refused", "429"), unit42=("refused", "401"))
    s = call(d, table, calls)
    for k, code in (("crowdstrike", "403"), ("secureworks", "429"), ("unit42", "401")):
        v = s["sources"][k]
        assert v["status"] == "refused" and v["detail"] == code and v["entries"] == 0 and not v["used_previous_copy"]
        assert calls.count(SRC[k]["url"]) == 1, k                                    # asked once, then left alone
        assert not (d / "dl" / SRC[k]["file"]).exists()
    assert not [u for u in calls if "adversary.modal" in u]                          # no way round through the fragments
    assert s["sources"]["microsoft"]["status"] == "ok" and s["sources"]["microsoft"]["entries"] == 5
    line = vn.summary_line(s)
    assert "crowdstrike refused (403)" in line and "secureworks refused (429)" in line and "unit42 refused (401)" in line
    assert len(set(calls)) == len(calls)                                             # nothing was asked twice at all

    # the real request function: one request, one identity, nothing else sent, no second attempt
    seen = []

    def urlopen(req, timeout=None):
        seen.append(req)
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(b""))
    real, urllib.request.urlopen = urllib.request.urlopen, urlopen
    try:
        got = vn.get("https://blocked.example/list", vn.http_get, 5, 1000, sleep=lambda _: None)
    finally:
        urllib.request.urlopen = real
    assert got == ("refused", None, "403") and len(seen) == 1
    assert dict(seen[0].header_items()) == {"User-agent": vn.USER_AGENT, "Accept": "*/*"}
    assert vn.USER_AGENT == "apt-sheet/1.0 (+https://kinryu.sh/apt/)" and "Mozilla" not in vn.USER_AGENT
    assert [vn.classify(c) for c in (200, 401, 403, 429, 451, 404, 410, 500, 503, 408)] == \
        ["ok", "refused", "refused", "refused", "refused", "gone", "gone", "error", "error", "error"]
    assert vn.http_get("http://plain.example/x")[0] == "error" and vn.http_get("file:///etc/hostname")[0] == "error"


def test_sites_whose_terms_forbid_robots_are_not_fetched_by_default():
    d = tmp()
    calls = []
    s = call(d, calls=calls, allow_restricted=False)
    for k in ("crowdstrike", "secureworks", "dragos"):
        v = s["sources"][k]
        assert v["status"] == "not-permitted" and v["entries"] == 0 and v["terms"] == "no-robots", k
        assert SRC[k]["url"] not in calls and not (d / "dl" / SRC[k]["file"]).exists()
    assert not [u for u in calls if "crowdstrike" in u or "sophos" in u or "dragos" in u]
    assert s["sources"]["unit42"]["status"] == "ok" and s["sources"]["microsoft"]["terms"] == "open"
    assert "crowdstrike not-permitted (site terms forbid robots)" in vn.summary_line(s)
    assert {x["id"] for x in vn.SOURCES if x["terms"] == "no-robots"} == {"crowdstrike", "secureworks", "dragos"}
    assert all(x.get("terms") in ("open", "robots", "reuse", "no-robots") for x in vn.SOURCES)
    # a copy fetched earlier with the owner's leave is still read
    call(d)
    s = call(d, allow_restricted=False)
    assert s["sources"]["secureworks"]["status"] == "not-permitted" and s["sources"]["secureworks"]["entries"] == 6
    buf = io.StringIO()
    (d / "a.json").write_text(json.dumps(ROWS), encoding="utf-8")
    seen, real_run = {}, vn.run
    vn.run = lambda rows, out, directory, **kw: seen.update(kw) or real_run(rows, out, directory, offline=True)
    try:
        with contextlib.redirect_stdout(buf):
            vn.main(["--actors", str(d / "a.json"), "--out", str(d / "o.json"), "--dir", str(d / "dl")])
            assert seen["allow_restricted"] is False
            vn.main(["--actors", str(d / "a.json"), "--out", str(d / "o.json"), "--dir", str(d / "dl"), "--allow-restricted"])
            assert seen["allow_restricted"] is True
    finally:
        vn.run = real_run


def test_size_cap_in_the_request_function():
    class Resp:
        status = 200

        def __init__(self, body):
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def geturl(self):
            return "https://big.example/list"

        def read(self, n):
            return self.body[:n]
    real = urllib.request.urlopen
    try:
        urllib.request.urlopen = lambda req, timeout=None: Resp(b"x" * 5000)
        assert vn.http_get("https://big.example/list", 5, 1000) == ("too-big", None, "over 1000 bytes")
        assert vn.http_get("https://big.example/list", 5, 5000) == ("ok", b"x" * 5000, "200")
    finally:
        urllib.request.urlopen = real


def test_crowdstrike_fragments():
    d = tmp()
    calls = []
    s = call(d, calls=calls)
    assert s["sources"]["crowdstrike"]["modals"] == {"wanted": 2, "fetched": 2, "kept": 0, "note": None}
    assert not [u for u in calls if "evil.example" in u]                             # only the expected URL shape is followed
    assert pick(s["unlisted"], name="Bitwise Spider")[0]["aliases"] == ["LockBit"]
    # next call: the first fragment is refused, so the second is not asked for and both earlier copies are kept
    calls = []
    table = web()
    table[MODAL % "bitwise-spider"] = ("refused", "429")
    s = call(d, table, calls)
    m = s["sources"]["crowdstrike"]["modals"]
    assert m["fetched"] == 0 and m["kept"] == 2 and "refused (429) at bitwise-spider" in m["note"]
    assert calls.count(MODAL % "bitwise-spider") == 1 and calls.count(MODAL % "fancy-bear") == 0
    assert pick(s["unlisted"], name="Bitwise Spider")[0]["aliases"] == ["LockBit"]
    # a fragment that is not the expected fragment is not stored
    table = web()
    table[MODAL % "fancy-bear"] = "<html>please enable javascript</html>"
    s = call(d, table)
    assert s["sources"]["crowdstrike"]["modals"]["fetched"] == 1 and s["sources"]["crowdstrike"]["modals"]["kept"] == 1
    assert "Tsar-Team" in json.loads((d / "dl" / "crowdstrike_modals.json").read_text(encoding="utf-8"))["fancy-bear"]


def test_one_broken_source_does_not_stop_the_others():
    def boom(text, src, aux=None):
        raise RuntimeError("parser fault")
    srcs = [dict(s, parse=boom) if s["id"] == "unit42" else s for s in small()]
    d = tmp()
    s = call(d, sources=srcs)
    assert s["sources"]["unit42"]["status"] == "unparsable" and s["sources"]["unit42"]["entries"] == 0
    assert s["sources"]["secureworks"]["entries"] == 6 and pick(s["missing"], name="BRONZE ATLAS")

    def bad_fetch(url, timeout, max_bytes):
        if "sophos" in url:
            raise OSError("socket fell over")
        return fake(web())(url, timeout, max_bytes)
    s = vn.run(ROWS, d / "gaps.json", d / "dl2", fetch=bad_fetch, today=TODAY, sleep=lambda _: None, sources=small(),
               allow_restricted=True)
    assert s["sources"]["secureworks"]["status"] == "error" and "internal" in s["sources"]["secureworks"]["detail"]
    assert s["sources"]["unit42"]["entries"] == 4 and s["sources"]["kev"]["entries"] == 2


def test_real_floors_reject_a_thin_page():
    # with the real entry floors a three-name page is not accepted as CrowdStrike's list
    d = tmp()
    s = vn.run(ROWS, d / "gaps.json", d / "dl", fetch=fake(web()), today=TODAY, sleep=lambda _: None, allow_restricted=True)
    assert s["sources"]["crowdstrike"]["status"] == "unparsable" and s["sources"]["crowdstrike"]["detail"] == "3 entries"
    assert not (d / "dl" / "crowdstrike.html").exists() and s["unlisted"] == [] and s["missing"] == []


def test_main():
    d = tmp()
    (d / "actors.json").write_text(json.dumps(ROWS), encoding="utf-8")
    seen = {}
    real_run = vn.run

    def run(rows, out, directory, **kw):
        seen.update(kw, out=str(out), dir=str(directory))
        return real_run(rows, out, directory, sources=small(), fetch=fake(web()), sleep=lambda _: None, today=TODAY,
                        offline=kw.get("offline", False), allow_restricted=True)
    vn.run = run
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = vn.main(["--actors", str(d / "actors.json"), "--out", str(d / "o.json"), "--dir", str(d / "dl"), "--verbose"])
        out = buf.getvalue()
        assert code == 0 and out.splitlines()[-1].startswith("vendor-names: 9 of 9 lists read; missing ")
        assert "secureworks" in out and seen["out"] == str(d / "o.json") and seen["dir"] == str(d / "dl") and seen["offline"] is False
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = vn.main(["--actors", str(d / "actors.json"), "--out", str(d / "o.json"), "--dir", str(d / "dl"), "--offline"])
        assert code == 0 and seen["offline"] is True and len(buf.getvalue().splitlines()) == 1

        def broken(*a, **kw):
            raise RuntimeError("disk full")
        vn.run = broken
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            assert vn.main(["--actors", str(d / "actors.json")]) == 0
        assert "stopped without a report" in buf.getvalue()
        (d / "notlist.json").write_text("{}", encoding="utf-8")
        for bad in (["--actors", str(d / "absent.json")], ["--out", "x"], ["--actors", str(d / "notlist.json")],
                    ["--actors", str(d / "actors.json"), "--timeout", "0"]):
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    vn.main(bad)
                raise AssertionError("no exit")
            except SystemExit as e:
                assert e.code == 2
    finally:
        vn.run = real_run


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for n, f in tests:
        try:
            f()
        except Exception as e:
            failed += 1; print(f"FAIL {n}: {type(e).__name__}: {str(e)[:300]}")
    print(f"vendor_names self-test: {len(tests) - failed} of {len(tests)} passed")
    sys.exit(1 if failed else 0)
