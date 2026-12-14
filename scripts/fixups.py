import json
import re
"""Cross-file clean-up applied after the per-region JSON files are loaded.

Folds duplicate rows produced by overlapping research scopes, fixes rows that fell between
scopes, normalises a few country labels and appends late-2026 items reported for rows owned
by a different researcher. Called from build.py with the list of actor dicts.
"""
MAX_LINKS = 8


def _find(actors, name, file=None):
    for a in actors:
        if a["common_name"].lower() == name.lower() and (file is None or a["_file"] == file):
            return a
    return None


def _add_ref(t, ref):
    have = [x.strip() for x in t["orig_ref"].split(",") if x.strip() and x.strip().lower() != "new"]
    for r in [x.strip() for x in ref.split(",")]:
        if r and r.lower() != "new" and r not in have:
            have.append(r)
    t["orig_ref"] = ", ".join(have) if have else "new"


def _add_alias(t, name):
    blob = " ".join(str(v) for k, v in t.items() if k not in ("summary", "recent", "links")).lower()
    if name.lower() not in blob:
        t["other_names"] = (t["other_names"] + ", " if t["other_names"] else "") + name


def _add_links(t, links):
    for l in links:
        if l not in t["links"] and len(t["links"]) < MAX_LINKS:
            t["links"].append(l)


UPDATE_MAX_LINKS = 12
_KEEP_HOST = re.compile(r"attack\.mitre\.org|\.gov$|\.gov\.|\.mil$|\.go\.[a-z]{2}$|\.gouv\.|europa\.eu|ncsc\.|cert\.")


def _host(l):
    return re.sub(r"^www\.", "", l.split("/")[2].lower()) if l.count("/") >= 2 else l


def _add_links_evict(t, links, log):
    """A fortnightly update's link must not be lost because the row already has MAX_LINKS: such rows may grow to
    UPDATE_MAX_LINKS. Only past that does a new link take the place of an older one, by preference one whose site
    the row cites twice; MITRE, government sites and links added in this call are never the one removed."""
    new = []
    for l in links:
        if l in t["links"]:
            continue
        if len(t["links"]) >= UPDATE_MAX_LINKS:
            hosts = [_host(x) for x in t["links"]]
            cand = [i for i, x in enumerate(t["links"]) if x not in new and not _KEEP_HOST.search(_host(x))]
            if not cand:
                log.append(f"UPDATE link not added (row full): {t['common_name']}: {l}"); continue
            dup = [i for i in cand if hosts.count(hosts[i]) > 1]
            i = (dup or cand)[-1]
            log.append(f"link cap: {t['common_name']}: {t['links'][i]} gave way to {l}")
            del t["links"][i]
        t["links"].append(l); new.append(l)


LONG_KEYS = ("summary", "recent", "tools", "operations", "target_sectors", "target_regions", "ttps", "overlaps", "notes")


def set_problem(a, k, v):
    """Why an update's `set` of field k to v is refused, or '' if it is fine. Shared with `apt.py validate`."""
    if k not in a or k in ("common_name", "links", "orig_ref", "country", "updated", "_file") or not isinstance(v, str):
        return "not a settable field"
    if k in LONG_KEYS and a[k] and len(v.strip()) < 0.7 * len(a[k]):
        return "would cut the existing cell by more than 30%; give the whole corrected cell, earlier dated items included"
    if k not in LONG_KEYS and k not in ("sponsor", "other_names") and len(v) > 80:
        return "value too long for this column"
    return ""


def _append(t, key, text, sep=" "):
    if text and text not in t[key]:
        t[key] = (t[key].rstrip() + sep + text).strip() if t[key] else text


FOLDED = {}      # name of a row that was merged away -> the row it was merged into


def fold(actors, src, dst, log, alias=True, take=()):
    """Merge row src=(name, file) into dst=(name, file) and drop src."""
    s, d = _find(actors, *src), _find(actors, *dst)
    if not s or not d or s is d:
        log.append(f"fold skipped: {src} -> {dst} ({'no src' if not s else 'no dst' if not d else 'same'})")
        return
    _add_ref(d, s["orig_ref"])
    if alias and s["common_name"].lower() != d["common_name"].lower():
        _add_alias(d, s["common_name"])
    _add_links(d, s["links"])
    for k in take:
        if s[k] and not d[k]:
            d[k] = s[k]
    actors.remove(s)
    if s["common_name"].lower() != d["common_name"].lower():
        FOLDED[s["common_name"].lower()] = d
    log.append(f"folded {s['_file']}:{s['common_name']} -> {d['_file']}:{d['common_name']}")


NEW_ROWS = [
    dict(country="China", common_name="TA428", actor_type="State-aligned", confidence="Medium", status="Dormant",
         first_seen="2013", last_seen="2022", proofpoint="TA428", secureworks="BRONZE DUDLEY", other_names="Colourful Panda, Temp.Hex (partial)",
         operations="Operation LagTime IT (2019); attacks on Eastern European military-industrial enterprises (2022)",
         tools="Cotx RAT, Poison Ivy, TManger, nccTrojan, Albaniiutas, PortDoor, RoyalRoad RTF weaponizer",
         target_sectors="Government IT, military-industrial, research", target_regions="Russia, Mongolia, East Asia, Eastern Europe",
         ttps="Spear phishing with RoyalRoad-weaponised RTF documents; DLL side-loading.", overlaps="Tonto Team; shares the RoyalRoad builder with several China-nexus groups. The original sheet wrongly listed TA428 as an alias of APT18.",
         summary="Proofpoint-tracked China-nexus espionage cluster focused on Russia, Mongolia and East Asian government IT. Thin entry added from analyst knowledge; no source link retrieved in this revision.",
         orig_ref="new"),
    dict(country="China", common_name="TA413", actor_type="State-aligned", confidence="Medium", status="Dormant",
         first_seen="2019", last_seen="2022", proofpoint="TA413", other_names="LuckyCat (overlap)",
         operations="FriarFox browser-extension campaign (2021); Sophos Firewall CVE-2022-1040 and Follina exploitation (2022)",
         tools="Sepulcher, FriarFox, ExileRAT, LOWZERO, Scanbox, RoyalRoad RTF weaponizer",
         target_sectors="Tibetan diaspora and organisations, European diplomatic and legislative bodies, NGOs", target_regions="Tibetan community worldwide, Europe, India",
         ttps="Spear phishing impersonating Tibetan organisations; malicious browser extensions; rapid adoption of public exploits.",
         overlaps="Lucky Cat (the original sheet listed TA413 as an alias on that row); Evasive Panda tooling overlaps reported by Recorded Future.",
         summary="China-nexus cluster dedicated largely to surveillance of the Tibetan community. Thin entry added from analyst knowledge; no source link retrieved in this revision.",
         orig_ref="new"),
    dict(country="China", common_name="Sandman", actor_type="Unknown", confidence="Low", status="Dormant", first_seen="2023", last_seen="2023",
         microsoft="Storm-0866 (linked)", other_names="Red Dev 40 (PwC, linked)", tools="LuaDream (LuaJIT modular backdoor), KEYPLUG (shared)",
         target_sectors="Telecommunications", target_regions="Middle East, Western Europe, South Asia",
         ttps="Stealthy lateral movement with pass-the-hash; DLL hijacking to load a LuaJIT-based backdoor; minimal footprint.",
         overlaps="SentinelOne, Microsoft and PwC later reported infrastructure and KEYPLUG overlaps with China-based Storm-0866 / Red Dev 40.",
         summary="Telecom-focused espionage cluster first described by SentinelOne in September 2023. Originally unattributed; later joint research linked it to China-based actors, so it is filed under China at low confidence. Added from analyst knowledge; no source link retrieved in this revision.",
         orig_ref="new"),
    dict(country="China", common_name="CloudSorcerer", actor_type="Unknown", confidence="Low", status="Dormant", first_seen="2024", last_seen="2024",
         kaspersky="CloudSorcerer", operations="EastWind campaign against Russian government and IT organisations (2024)",
         tools="CloudSorcerer backdoor, GrewApacha, PlugY", target_sectors="Government, IT", target_regions="Russia",
         ttps="Uses public cloud services and code/blog platforms as command-and-control and dead-drop resolvers.",
         overlaps="Kaspersky's EastWind research found tooling associated with APT31 and APT27 in the same intrusions; resembles the 2023 CloudWizard framework in concept only.",
         summary="Cluster reported by Kaspersky in 2024 targeting Russian government entities with cloud-based C2. Kaspersky did not attribute CloudSorcerer itself; the China filing rests on the APT31/APT27 tooling seen alongside it. Added from analyst knowledge; no source link retrieved in this revision.",
         orig_ref="new"),
    dict(country="Unattributed", common_name="Paper Werewolf", actor_type="Unknown", confidence="Low", status="Active", first_seen="2022", last_seen="2025",
         kaspersky="GOFFEE", other_names="Paper Werewolf (BI.ZONE)", tools="PowerModul, PowerTaskel, Owowa, PowerRAT, Mythic agents",
         target_sectors="Government, energy, media, telecom, construction", target_regions="Russia",
         ttps="Spear phishing with malicious documents and archives; exploited WinRAR path-traversal flaws in 2025; occasional destructive actions.",
         summary="Espionage cluster targeting Russian organisations since 2022, tracked by BI.ZONE as Paper Werewolf and Kaspersky as GOFFEE. No vendor attributes it to a country.",
         recent="2025: BI.ZONE reported the group exploiting WinRAR vulnerabilities, including a zero-day, against Russian organisations (from analyst knowledge; no source link retrieved in this revision).",
         orig_ref="new"),
    dict(country="Unattributed", common_name="Hellhounds", actor_type="Unknown", confidence="Low", status="Dormant", first_seen="2021", last_seen="2024",
         operations="Operation Lahat (2023)", tools="Decoy Dog (Pupy RAT derivative)", target_sectors="Government, IT, space, energy, telecom", target_regions="Russia",
         ttps="Compromises Linux and Windows hosts, masquerading implants as legitimate services; DNS-based C2 via Decoy Dog.",
         summary="Cluster described by Positive Technologies targeting Russian organisations with the Decoy Dog backdoor. No attribution. Added from analyst knowledge; no source link retrieved in this revision.",
         orig_ref="new"),
    dict(country="Unattributed", common_name="Rare Werewolf", actor_type="Unknown", confidence="Low", status="Active", first_seen="2019", last_seen="2025",
         kaspersky="Librarian Ghouls", other_names="Rezet, Rare Wolf", tools="AnyDesk, Blat, 4t Tray Minimizer, XMRig, legitimate third-party utilities",
         target_sectors="Industrial enterprises, engineering schools", target_regions="Russia, Belarus, Kazakhstan",
         ttps="Phishing with password-protected archives; relies on legitimate software and scripts rather than custom malware; steals credentials and deploys a miner.",
         summary="Cluster targeting Russia and the CIS, tracked by BI.ZONE as Rare Werewolf and Kaspersky as Librarian Ghouls. No attribution. Added from analyst knowledge; no source link retrieved in this revision.",
         orig_ref="new"),
    dict(country="Unattributed", common_name="Bloody Wolf", actor_type="Unknown", confidence="Low", status="Active", first_seen="2023", last_seen="2025",
         other_names="Stan Ghouls (Kaspersky)", tools="STRRAT, NetSupport RAT", target_sectors="Government, finance, manufacturing", target_regions="Kazakhstan, Kyrgyzstan, Uzbekistan, Russia",
         ttps="Phishing that impersonates ministries with PDF lures leading to Java loaders and commodity RATs.",
         summary="Cluster targeting Central Asia and Russia, first described by BI.ZONE. Origin unknown. Added from analyst knowledge; no source link retrieved in this revision.",
         orig_ref="new"),
    dict(country="Unattributed", common_name="Sapphire Werewolf", actor_type="Unknown", confidence="Low", status="Active", first_seen="2024", last_seen="2025",
         tools="Amethyst stealer (SapphireStealer derivative)", target_sectors="Government, education, IT, energy, defence industry", target_regions="Russia",
         ttps="Phishing with lures disguised as official documents delivering an open-source-derived stealer.",
         summary="BI.ZONE-tracked cluster running credential-theft campaigns against Russian organisations. No attribution. Added from analyst knowledge; no source link retrieved in this revision.",
         orig_ref="new"),
    dict(country="Unattributed", common_name="DeathStalker", actor_type="Private-sector offensive actor", confidence="Low", status="Dormant", first_seen="2012", last_seen="2022",
         kaspersky="DeathStalker", other_names="Deceptikons", tools="Powersing, Janicab, Evilnum (shared), PowerPepper, VileRAT",
         target_sectors="Law firms, financial technology, wealth management, crypto exchanges", target_regions="Europe, Middle East, Asia, Latin America",
         ttps="Spear phishing with LNK files; dead-drop resolvers on public web services.",
         overlaps="Evilnum (shared code and victimology). The original sheet attached the Deceptikons alias to Wild Neutron (Others:8) and Evilnum (Others:76); it is a separate actor.",
         summary="Hack-for-hire mercenary group described by Kaspersky; no country attribution. Added from analyst knowledge; no source link retrieved in this revision.",
         orig_ref="new"),
]

RECENT_ADD = [  # (name, text, links) late-2026 items reported by a different researcher than the row's owner
    ("Vapor Panda", "2026-10-29: CrowdStrike reported Vapor Panda using an AI agent framework (ARTEX) to scale a global campaign against 200+ organisations, deploying the BLOODALCHEMY backdoor.",
     ["https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/"]),
]


# Google GTIG two-word names, from Table 2 of the 2026-07-25 blog (fetched 2026-11-27).
GTIG_URL = "https://cloud.google.com/blog/topics/threat-intelligence/updated-cyber-threat-actor-naming-system"
GTIG = {
    "Cl0p (FIN11 / Lace Tempest)": "RAZOR COMET (FIN11)", "FIN6 (SKELETON SPIDER)": "SQUID COMET",
    "FIN7": "WILD COMET", "FIN8": "PUNCH COMET", "APT33": "BLEAK ION", "OilRig (APT34)": "SOLAR ION",
    "Charming Kitten (APT35)": "RICH ION", "Chafer (APT39)": "CINDER ION", "APT42": "CALANQUE ION",
    "MuddyWater": "MUDDY ION", "APT37 (ScarCruft)": "PLAIN NEPTUNE", "Andariel": "GRASS NEPTUNE",
    "UNC1069 (CryptoCore)": "MIDNIGHT NEPTUNE", "Lazarus Group": "HERMIT NEPTUNE (TEMP.Hermit)",
    "APT15": "RIVER CASTLE", "APT20": "RIDGE CASTLE", "APT27": "SHORE CASTLE",
    "Naikon": "NAIKON CASTLE (Naikon Team); ISTHMUS CASTLE (APT30)", "APT31": "TIDE CASTLE",
    "APT40": "ISLAND CASTLE", "APT41": "SPIRE CASTLE", "APT5": "BASALT CASTLE", "Tonto Team": "LONE CASTLE",
    "Tick": "TICK CASTLE", "GALLIUM": "DARK CASTLE (UNC2814; link to GALLIUM unconfirmed)",
    "Mustang Panda": "BASIN CASTLE (TEMP.Hex)", "BlackTech": "CAVERN CASTLE (TEMP.Overboard)",
    "APT28": "LAKE RELIC", "APT29": "ICE RELIC", "Sandworm": "SANDWORM RELIC", "COLDRIVER": "COLD RELIC",
    "Vermin": "VERMIN RELIC", "Turla": "TURLA RELIC",
}


def apply_gtig(actors, log):
    for a in actors:
        a.setdefault("gtig", "")
    for name, g in GTIG.items():
        hits = [a for a in actors if a["common_name"] == name]
        if len(hits) != 1:
            log.append(f"GTIG PROBLEM {name}: {len(hits)} rows")
            continue
        hits[0]["gtig"] = g
        if GTIG_URL not in hits[0]["links"] and len(hits[0]["links"]) < 8:
            hits[0]["links"].append(GTIG_URL)
    log.append(f"GTIG names applied: {sum(1 for a in actors if a['gtig'])}")


# Microsoft names for rows that already existed (matched on Microsoft's own alias column, 2026-11 page).
MS_FILL = {
    "Volatile Cedar": "Amethyst Rain", "Chafer (APT39)": "Burgundy Sandstorm", "UAT-4356 (ArcaneDoor)": "Crystal Typhoon",
    "Stealth Falcon": "Daffodil Gust", "UNC5792": "Frontier Blizzard", "StrongPity": "Magenta Dust",
    "Storm-1516": "Neva Flood", "Storm-1679": "Oka Flood", "Liminal Panda": "Pepper Typhoon",
    "Arid Viper": "Pinstripe Lightning",
    "Storm-0062": "Shadow Typhoon", "ToddyCat": "Storm-0247", "InvisiMole": "Storm-0593", "RomCom": "Storm-0671",
    "GTG-1002": "Storm-2634",
}
MS_ALIAS = {"ShinyHunters / Scattered LAPSUS$ Hunters": ["Storm-2581", "Storm-3127", "Storm-3202"]}

RECENT_ADD += [
    ("Ethereal Panda", "2026-10-08: CISA advisory AA26-281A describes Chinese government-linked actors supported by Integrity Technology Group, using techniques consistent with Flax Typhoon / Ethereal Panda / RedJuliett: automated reconnaissance, credential-harvesting pages, password spraying and SoftEther VPN for persistence.",
     ["https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-281a"]),
    ("Flax Typhoon", "2026-10-08: CISA advisory AA26-281A describes Chinese government-linked actors supported by Integrity Technology Group, using techniques consistent with Flax Typhoon / Ethereal Panda / RedJuliett: automated reconnaissance, credential-harvesting pages, password spraying and SoftEther VPN for persistence.",
     ["https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-281a"]),
]


def apply_ms(actors, log):
    n = 0
    for name, ms in MS_FILL.items():
        a = _find(actors, name)
        if not a:
            log.append(f"MS PROBLEM no row {name}"); continue
        if not a["microsoft"]:
            a["microsoft"] = ms
        elif ms.lower() not in a["microsoft"].lower():
            a["microsoft"] += f" ({ms})" if ms.startswith("Storm-") else f", {ms}"
        n += 1
    for name, al in MS_ALIAS.items():
        a = _find(actors, name)
        for x in al:
            if a: _add_alias(a, x)
    log.append(f"Microsoft names filled: {n}")


REDACT_KEYS = ("summary", "recent", "ttps", "overlaps", "operations", "tools", "sponsor", "other_names", "target_sectors", "target_regions")
MAX_MERGES = 3           # per cycle file: a merge removes a row, so one bad session must not be able to remove many
MERGED = {}              # row merged away this build -> the row it went into (the gate lets exactly these disappear)


def apply_correlations(actors, log, data_dir):
    """Analyst correlation written by the pipeline: data/add_<stamp>_correlations.json (schema: data/SPEC.md,
    "Analyst operations"). `merge` folds one row into another and carries its content over; `relate` records a sourced
    link between two rows on both of them; `distinct` changes nothing (it only stops the pair being asked again)."""
    import json
    vendor = ("microsoft", "crowdstrike", "mandiant", "gtig", "unit42", "secureworks", "proofpoint", "kaspersky", "eset", "symantec",
              "trendmicro", "recordedfuture", "talos")
    for p in sorted(data_dir.glob("add_20*_correlations.json")):
        merges = 0
        for op in json.loads(p.read_text() or "[]"):
            kind = op.get("op")
            if kind == "merge":
                s, d = _find(actors, str(op.get("from", ""))), _find(actors, str(op.get("into", "")))
                if not s or not d or s is d or merges >= MAX_MERGES:
                    log.append(f"merge skipped: {op.get('from')} -> {op.get('into')}"); continue
                for k in vendor:                               # the surviving row keeps its own names; the other row's become aliases
                    if s[k] and not d[k]: d[k] = s[k]
                    elif s[k]: _add_alias(d, s[k])
                for x in s["other_names"].split(","):
                    if x.strip(): _add_alias(d, x.strip())
                for k in ("first_seen",):
                    if s[k] and (not d[k] or s[k] < d[k]): d[k] = s[k]
                if s["last_seen"] > d["last_seen"]: d["last_seen"] = s["last_seen"]
                if s["status"] == "Active": d["status"] = "Active"
                for k in ("tools", "operations", "target_sectors", "target_regions"):
                    have = d[k].lower()
                    extra = [x.strip() for x in re.split(r"[;,]\s*(?![^()]*\))", s[k]) if x.strip() and x.strip().lower() not in have]
                    if extra: d[k] = (d[k].rstrip(" ;,") + ", " if d[k] else "") + ", ".join(extra)
                _append(d, "recent", s["recent"]); _append(d, "overlaps", s["overlaps"])
                _add_links_evict(d, [l for l in (op.get("links") or []) if isinstance(l, str) and l.startswith("http")], log)
                name = s["common_name"]
                fold(actors, (name, None), (d["common_name"], None), log)
                _append(d, "notes", f"Merged with the row '{name}' on {p.stem[4:12]}: {' '.join(str(op.get('why', '')).split())}")      # after the fold, which adds the name as an alias
                MERGED[name] = d["common_name"]; merges += 1
            elif kind == "relate":
                x, y = _find(actors, str(op.get("a", ""))) or FOLDED.get(str(op.get("a", "")).lower()), _find(actors, str(op.get("b", ""))) or FOLDED.get(str(op.get("b", "")).lower())
                text = " ".join(str(op.get("text", "")).split())
                if not x or not y or x is y or not text:
                    log.append(f"relate skipped: {op.get('a')} / {op.get('b')}"); continue
                for t in (x, y):
                    _append(t, "overlaps", text)
                    _add_links_evict(t, [l for l in (op.get("links") or []) if isinstance(l, str) and l.startswith("http")], log)
    if MERGED:
        log.append(f"correlation: merged {len(MERGED)} row(s): " + "; ".join(f"{k} -> {v}" for k, v in MERGED.items()))


def apply_updates(actors, log, data_dir):
    """Round-2 researcher updates: data/add_*_updates.json."""
    import json
    ok = bad = 0
    _cyc = lambda q: bool(re.fullmatch(r"add_20\d{6}(_compress|_style)?_updates", q.stem))     # written by the fortnightly pipeline
    # those last, in date order; within one cycle the researched updates first, then the cells condensed, then reworded
    # (a rewording holds the whole cell as it stood after that cycle's updates, so it must land on top of them)
    _ord = lambda q: (_cyc(q), q.stem[:12] if _cyc(q) else q.name, ("_compress" in q.stem) + 2 * ("_style" in q.stem), q.name)
    for p in sorted(data_dir.glob("add_*_updates.json"), key=_ord):
        cycle = _cyc(p)
        for u in json.loads(p.read_text()):
            a = _find(actors, str(u.get("common_name", "")).strip()) or FOLDED.get(str(u.get("common_name", "")).strip().lower())
            if not a:
                bad += 1; log.append(f"UPDATE no row: {p.stem}: {u.get('common_name')}"); continue
            def _set(keys):
                for k, v in (u.get("set") or {}).items():
                    if not keys(k):
                        continue
                    if cycle:                              # pipeline files: `set` replaces the cell (see data/SPEC.md)
                        why = set_problem(a, k, v) if not re.search(r"_(style|compress)_", p.name) else "" if k in ("summary", "recent", "ttps", "overlaps") and isinstance(v, str) else "not a prose cell"      # rewordings and condensed cells were checked against their own base
                        if why:
                            log.append(f"UPDATE set ignored: {a['common_name']} / {k}: {why}")
                        else:
                            a[k] = " ".join(v.split())
                    elif k in a and k not in ("common_name", "links", "orig_ref", "country") and isinstance(v, str):
                        # the reviewed round-2 files keep the rule they were written under: fill blanks, else alias
                        if k in ("status", "last_seen", "first_seen", "confidence") or not a[k]:
                            a[k] = v.strip()
                        elif v.strip().lower() not in a[k].lower():
                            _add_alias(a, v.strip())
            for k, cuts in ((u.get("redact") or {}).items() if cycle and isinstance(u.get("redact"), dict) else ()):
                for cut in (cuts if isinstance(cuts, list) else [cuts]):          # a statement withdrawn: exact text, or nothing happens
                    cut = " ".join(str(cut).split())
                    if k in REDACT_KEYS and cut and cut in " ".join(str(a.get(k, "")).split()):
                        a[k] = re.sub(r"\s+([,;.])", r"\1", " ".join(" ".join(a[k].split()).replace(cut, " ").split())).strip(" ;,")
                        log.append(f"redacted from {a['common_name']} / {k}: {cut[:80]}")
            _set(lambda k: cycle and k == "recent")        # a corrected cell first, so recent_add lands after it
            txt = " ".join(str(u.get("recent_add", "")).split())
            if txt:
                _append(a, "recent", txt)
                if re.match(r"2026", txt):
                    a["last_seen"] = "2026"
                    if a["status"] in ("Dormant", "Historic", ""):
                        a["status"] = "Active"
            _set(lambda k: not (cycle and k == "recent"))
            for x in str(u.get("add_aliases", "")).split(","):
                if x.strip(): _add_alias(a, x.strip())
            (lambda t, ls: _add_links_evict(t, ls, log) if cycle else _add_links(t, ls))(
                a, [l for l in (u.get("links") or []) if isinstance(l, str) and l.startswith("http")])
            ok += 1
    log.append(f"researcher updates applied: {ok}, unmatched: {bad}")


def auto_fold(actors, log):
    """Exact-name duplicates where at least one copy came from a later round (add_* file): keep the richer row."""
    by = {}
    for a in actors:
        by.setdefault(a["common_name"].strip().lower(), []).append(a)
    for name, rows in by.items():
        if len(rows) < 2 or not any(r["_file"].startswith("add_") for r in rows):
            continue
        rows.sort(key=lambda r: (r["_file"].startswith("add_"), -len(r["links"]), -len(r["summary"])))
        keep = rows[0]
        for r in rows[1:]:
            fold(actors, (r["common_name"], r["_file"]), (keep["common_name"], keep["_file"]), log)


def apply_symmetric_confidence(actors, log):
    """One scale for every attributing government: a formal government attribution (indictment, sanction,
    advisory, official report or wanted notice) is 'Confirmed' whoever issues it; the row says who."""
    n = 0
    for name in ("APT-C-01 (Poison Vine / GreenSpot)", "APT-C-62", "APT-C-65", "APT-C-67"):
        a = _find(actors, name)
        if a and a["confidence"] != "Confirmed":
            a["confidence"] = "Confirmed"
            _append(a, "summary", "Confidence is 'Confirmed' in this sheet's sense: a government (here China, through its CVERC report and "
                                  "public-security wanted notices) has formally named the unit. Taiwan rejects the attribution.")
            n += 1
    a = _find(actors, "Operation Triangulation")
    if a and a["country"] == "Unattributed":
        a["country"], a["confidence"] = "United States", "Medium"
        _append(a, "summary", "Filed under United States because Russia's FSB formally attributed the campaign to the NSA in June 2023. "
                              "Kaspersky, which found it, has not attributed it, and the FSB published no technical evidence, so confidence is Medium.")
        n += 1
    a = _find(actors, "Contagious Interview")
    if a:
        a["confidence"] = "Confirmed"
        tag = "WPK Munitions Industry Department, 313 General Bureau (assessed by Japan's NPA and the FBI, joint attribution 2026-09-18)"
        if "313 General Bureau" not in a["sponsor"]:
            a["sponsor"] = (a["sponsor"] + "; " if a["sponsor"] else "") + tag
        a["recent"] = a["recent"].replace("2026-09-19", "2026-09-18")
        n += 1
    a = _find(actors, "Predatory Sparrow (Gonjeshke Darande)")
    if a:
        # An Iranian official (Passive Defense Organization head) publicly blamed the US and Israel for the 2021
        # fuel attack, but in remarks, not a formal document, and about the attack rather than the persona.
        a["confidence"] = "High"
    log.append(f"symmetric confidence rule applied to {n} rows")


_PAREN = re.compile(r"\s*\((?:[^()]*?)(?:this session|this pass|this research|own knowledge|from memory|not re-?verified|search results?|search summar|search snippet|could not be (?:re-)?fetched|not fetched)[^()]*\)", re.I)
_DROP = re.compile(r"^(?:no|nothing|not)\b.*\b(?:found|verified|re-?verified|retrieved|located|reporting)\b.*\b(?:session|pass|research|here)\b\.?$|kept for cross-reference only", re.I)
_PHRASE = re.compile(r",? ?(?:in|during) this (?:session|pass|research pass|research)|,? this (?:session|pass)\b", re.I)


def scrub_process_notes(actors, log):
    """Cells are for analysts: strip notes about how a row was researched ('not re-verified this session')."""
    n = 0
    for a in actors:
        for k in ("summary", "recent", "overlaps", "ttps", "operations", "sponsor"):
            t = a[k]
            if not t or not re.search(r"session|this pass|this research|own knowledge|from memory|re-?verified|search (result|summar|snippet)|fetched|cross-reference only", t, re.I):
                continue
            t2 = _PAREN.sub("", t)
            sents = [x for x in re.split(r"(?<=[.;])\s+", t2) if not _DROP.search(x.strip())]
            t2 = _PHRASE.sub("", " ".join(sents))
            t2 = re.sub(r"\s+([.,;])", r"\1", re.sub(r"\s{2,}", " ", t2)).strip(" ;")
            if t2 != t:
                a[k] = t2; n += 1
    log.append(f"research-process wording scrubbed from {n} cells")


def apply_audit(actors, log, data_dir, whole_only=False):
    """Fact-check corrections: data/audit_*.json, each {common_name, field, old_text, new_text, reason, certainty,
    source_url}. old_text is an exact substring of the field ("" = replace the whole field). Only 'certain' and
    'likely' corrections are applied; 'unsure' ones are left for a human and listed in build/audit_unsure.json."""
    import json
    ok = miss = 0; unsure = []; applied = []
    dp = data_dir / "decisions_audit.json"       # lead-review decisions on the fact-checkers' 'unsure' items
    dec = json.loads(dp.read_text()) if dp.exists() else {}
    dec_apply = dec.get("apply", []); dec_reject = [r[:4] for r in dec.get("reject", [])]
    for p in sorted(data_dir.glob("audit_*.json")):
        for c in json.loads(p.read_text()):
            a = _find(actors, str(c.get("common_name", "")).strip())
            if not a and str(c.get("common_name", "")).strip().lower() in FOLDED:
                continue                          # the row was merged away; its corrections no longer apply
            f = c.get("field", "")
            if not a or f not in a or f in ("common_name", "_file", "updated"):
                miss += 1; log.append(f"AUDIT no target: {p.stem}: {c.get('common_name')} / {f}"); continue
            if c.get("certainty") not in ("certain", "likely"):
                k = [c.get("common_name"), c.get("field"), c.get("old_text", "")[:50], c.get("new_text", "")[:30]]
                if k in dec_reject:
                    continue                      # reviewed and turned down (reason is in data/decisions_audit.json)
                if k not in dec_apply:
                    unsure.append(c); continue
            old, new = c.get("old_text", ""), c.get("new_text", "")
            if whole_only:
                if not old and f in ("confidence", "status", "last_seen", "first_seen", "country", "actor_type", "mitre_id"):
                    a[f] = new
                continue
            if f == "links":
                if old and old in a["links"]:
                    a["links"].remove(old)
                if new and new.startswith("http") and new not in a["links"] and len(a["links"]) < MAX_LINKS:
                    a["links"].append(new)
                ok += 1; applied.append(c); continue
            cur = a[f]
            if old and old not in cur:
                if new and new in cur:
                    continue                      # already applied in the source data
                miss += 1; log.append(f"AUDIT text not found: {a['common_name']} / {f}: {old[:60]!r}"); continue
            val = cur.replace(old, new, 1) if old else new
            val = re.sub(r"\s{2,}", " ", val)
            val = re.sub(r"\s+([.,;])", r"\1", val)
            val = re.sub(r"(,\s*){2,}", ", ", val).strip(" ,;")
            a[f] = val; ok += 1; applied.append(c)
            src = c.get("source_url", "")
            if isinstance(src, str) and src.startswith("http"):
                _add_links(a, [src])
    if whole_only:
        return
    out = data_dir.parent / "build"; out.mkdir(exist_ok=True)
    (out / "audit_unsure.json").write_text(json.dumps(unsure, ensure_ascii=False, indent=1))
    (out / "audit_applied.json").write_text(json.dumps(applied, ensure_ascii=False, indent=1))
    log.append(f"audit corrections applied: {ok}, not applicable: {miss}, left for review (unsure): {len(unsure)}")


# From `apt.py mscheck` (Microsoft's own mapping file, github.com/microsoft/mstic): where Microsoft files a name
# differently from this sheet, say so on the row instead of silently disagreeing.
MS_NOTES = {
    "Naikon": "Microsoft lists APT30 under Raspberry Typhoon, its Lotus Blossom entry, not under Naikon.",
    "APT6": "Microsoft lists APT6 under Circle Typhoon, together with APT27 / Emissary Panda.",
    "Pitty Tiger": "Microsoft lists APT24 under Canary Typhoon, its BlackTech / Palmerworm entry.",
    "APT19": "Microsoft lists APT19 under Checkered Typhoon, its Deep Panda entry.",
    "APT27": "Microsoft lists APT27 / Emissary Panda under two of its actors, Linen Typhoon and Circle Typhoon.",
    "LuminousMoth": "Microsoft lists LuminousMoth under Twill Typhoon, its Mustang Panda entry.",
    "FamousSparrow": "Microsoft lists FamousSparrow and GhostEmperor as other names of Salt Typhoon.",
    "Kimsuky": "Microsoft lists APT43 under Opal Sleet (its Konni entry) and Kimsuky under Emerald Sleet.",
    "PassCV": "Microsoft lists TG-3279 under Leopard Typhoon (ex LEAD, Winnti Group).",
    "APT41": "Microsoft splits this set in two: Brass Typhoon (ex BARIUM, APT41) and Leopard Typhoon (ex LEAD, Winnti Group, TG-2633).",
}
MS_SET = {"UNC215": "Linen Typhoon", "Project Raven": "Daffodil Gust"}
MS_URL = "https://github.com/microsoft/mstic/blob/master/PublicFeeds/ThreatActorNaming/MicrosoftMapping.json"


def apply_ms_notes(actors, log):
    n = 0
    for name, note in MS_NOTES.items():
        a = _find(actors, name)
        if a and note not in a["overlaps"]:
            _append(a, "overlaps", note); n += 1
    for name, ms in MS_SET.items():
        a = _find(actors, name)
        if a and not a["microsoft"]:
            a["microsoft"] = ms; n += 1
    log.append(f"Microsoft mapping notes applied: {n}")


_VENDOR_COLS = ("microsoft", "crowdstrike", "unit42", "secureworks", "proofpoint", "kaspersky", "eset", "symantec",
                "trendmicro", "recordedfuture", "talos")
_GOV = re.compile(r"indict|sanction|OFAC|Treasury|Entity List|Rewards for Justice|wanted notice|bounty|advisory|AA\d\d-\d{3}|"
                  r"Department of Justice|\bDoJ\b|\bFBI\b|CISA|NCSC|\bNSA\b|CERT-UA|\bSBU\b|CVERC|CNCERT|\bMSS\b|\bFSB\b|"
                  r"prosecutor|court|convict|charged|designat|government attribut|formally (attribut|named|blamed)|police|"
                  r"ministry|National Police|Review Board|CSRB|government|\bNIS\b|\bNPA\b|\bEU\b|Council of the EU|\bUK\b", re.I)
_NEUTRAL = ("attack.mitre.org", "malpedia.caad.fkie.fraunhofer.de", "wikipedia.org", "apt.etda.or.th", "learn.microsoft.com",
            "github.com", "docs.google.com")


def _evidence(a):
    """How many independent sources name this actor: filled vendor columns and distinct source sites."""
    cols = sum(1 for k in _VENDOR_COLS if a.get(k)) + (1 if (a.get("mandiant") or a.get("gtig")) else 0)
    doms = set()
    for l in a["links"]:
        h = re.sub(r"^https?://(www\.)?", "", l).split("/")[0].lower()
        if not any(h.endswith(n) for n in _NEUTRAL):
            doms.add(".".join(h.split(".")[-2:]))
    return max(cols, len(doms))


def normalise(actors, log):
    """Mechanical consistency rules, applied before the fact-check corrections so those can override them."""
    conf = stat = links = alias = stale = 0
    for a in actors:
        gov = bool(_GOV.search(a["sponsor"] + " " + a["summary"] + " " + a["recent"] + " " + a["operations"]))
        ev = _evidence(a)
        # confidence: one source and no government action is Low, whatever the vendor's own wording
        if a["confidence"] == "Medium" and ev <= 1 and not gov:      # High on thin evidence is listed by `apt.py lint`, not changed
            a["confidence"] = "Low"; conf += 1
        # 'Confirmed' needs a government action somewhere in the row (matters most for commercial vendors)
        elif a["confidence"] == "Confirmed" and not gov:
            a["confidence"] = "High" if ev >= 2 else "Medium"; conf += 1
        # status follows last_seen
        y = a["last_seen"][:4]
        if y.isdigit() and a["status"] != "Merged":
            y = int(y); old = a["status"]
            if a["status"] == "Active" and y < 2024:
                a["status"] = "Dormant" if y >= 2021 else "Historic"
            elif a["status"] == "Dormant" and y <= 2020:
                a["status"] = "Historic"
            stat += a["status"] != old
        # a bare index page supports nothing
        keep = []
        for l in a["links"]:
            if re.fullmatch(r"https?://attack\.mitre\.org/groups/?", l):
                links += 1
                if re.fullmatch(r"G\d{4}", a["mitre_id"]):
                    l = f"https://attack.mitre.org/groups/{a['mitre_id']}/"
                else:
                    continue
            if l not in keep:
                keep.append(l)
        a["links"] = keep
        # alias list hygiene: duplicates, names already in a vendor column, unclosed brackets
        if a["other_names"]:
            have = {re.sub(r"[^a-z0-9]", "", str(a.get(k, "")).lower()) for k in _VENDOR_COLS + ("mandiant", "gtig", "common_name")}
            out, seen = [], set()
            for item in re.split(r",\s*(?![^()]*\))", a["other_names"]):
                item = item.strip()
                if item.count("(") > item.count(")"):
                    item += ")"
                key = re.sub(r"[^a-z0-9]", "", re.sub(r"\(.*?\)", "", item).lower())
                if not item or key in seen or (key and key in have):
                    continue
                seen.add(key); out.append(item)
            new = ", ".join(out)
            alias += new != a["other_names"]; a["other_names"] = new
        # 'nothing found' boilerplate that the same cell then disproves
        for k in ("recent", "summary"):
            t = a[k]
            if t and re.search(r"202[56]-\d\d", a["recent"]) :
                t2 = re.sub(r"(?:^|(?<=[.;]\s))[^.;]*\b[Nn]o (?:2024|2025|2026|later|newer|more recent|further)[^.;]*(?:reporting|activity|campaign)[^.;]*(?:found|identified|located|seen)[^.;]*[.;]\s*", "", t)
                if t2 != t:
                    a[k] = t2.strip(); stale += 1
            if a["links"]:
                t3 = re.sub(r"[^.;]*no (?:source )?links? (?:is|are|was|were)? ?(?:given|retrieved|available)[^.;]*[.;]\s*", "", a[k], flags=re.I)
                if t3 != a[k]:
                    a[k] = t3.strip(); stale += 1
    log.append(f"normalise: confidence {conf}, status {stat}, index links {links}, alias lists {alias}, stale notes {stale}")



# ---- analyst pass: what a reader needs in each cell, and nothing about how the sheet was made ----
_CURATION = re.compile(r"\boriginal (?:sheet|rows?|entry|tab|APT)|\bin the original\b|from the original\b|\bmerged here\b|entry merges|\bis merged\b|are merged\b|Moved from the|moved here\b|outside this range|[Kk]ept as (?:its own|a thin) row|kept in this file", re.I)
_ABBR = re.compile(r"(?:\b(?:U\.S|U\.K|e\.g|i\.e|Co|Inc|Ltd|Corp|No|St|vs|approx|Dr|Mr|Ms|Rep|Sen|Gen|Lt|Col|etc|incl|aka|a\.k\.a|Jr|Sr)|\b[A-Z])\.$")

def _sentences(t):
    out, buf = [], ""
    for piece in re.split(r"(?<=[.!?])\s+(?=[A-Z0-9'\"(])", t):
        buf = f"{buf} {piece}".strip() if buf else piece
        if _ABBR.search(buf) or buf.count("(") > buf.count(")"):
            continue
        out.append(buf); buf = ""
    if buf:
        out.append(buf)
    return out

ANALYST_REPL = [  # (row, field, old, new): research-process wording that reached a cell, each read and decided by hand
    ("APT41", "overlaps", " The original sheet also has a second APT41 row (China:85) outside this range.", ""),
    ("APT22", "overlaps", "The original sheet also has a separate Wet Panda row (China:77) outside this range.", ""),
    ("APT4", "overlaps", "The original sheet has another row for this actor ('?' / Maverick Panda / Sykipot, China:82) outside this range.", ""),
    ("APT10", "recent", " Nothing newer found for 2026 (search budget ran out before a second pass).", ""),
    ("APT5", "recent", "(G1023, page modified 2026-07-31)", "(G1023)"),
    ("Taidoor", "overlaps", "(Taikite is the same family; that row is owned by another researcher)", "(Taikite is the same family)"),
    ("Salt Typhoon", "recent", " MITRE page modified 2026-09-23.", ""),
    ("Salt Typhoon", "recent", "Press reports of 2026 compromises in Norway were seen but not verified.", "Press reported 2026 compromises in Norway; no primary source was seen."),
    ("Salt Typhoon", "overlaps", " (a separate Earth Estries entry may come from the new-actors researcher)", ""),
    ("Salt Typhoon", "overlaps", "UNC4841 (wrongly merged in the original row)", "UNC4841 (a separate actor)"),
    ("BlackTech", "recent", " (this detail is from the researcher's knowledge, not re-fetched)", ""),
    ("APT28", "recent", " 2026-10: The Hacker News reported APT28 intrusions affecting two NATO member states (article could not be retrieved; details unverified).", ""),
    ("theMx0nday", "summary", "No later reporting found; kept in this file because of its pro-Russia alignment.", "No later reporting found."),
    ("APT32 (OceanLotus)", "overlaps", "is a separate actor owned by another tab and has been removed from this row.", "is a separate actor."),
    ("Unit 8200", "overlaps", "is on the Iran researcher's list.", "has its own row."),
    ("Wild Neutron", "overlaps", "(see the Evilnum/DeathStalker rows owned by another researcher)", "(see the Evilnum and DeathStalker rows)"),
    ("Mysterious Werewolf", "recent", "Nothing newer found in BI.", ""),
    ("Obstinate Mogwai", "recent", "No later reporting found in the sources reached.", "No later reporting found."),
    ("UAT-10147", "summary", "Details here come from search summaries and a Cloud Security Alliance research note; the Talos posts themselves could not be fetched.", "Details here come from secondary summaries and a Cloud Security Alliance research note, not from the Talos posts themselves."),
    ("UNC5792", "summary", " Search budget ran out before a primary link could be retrieved; details are from prior knowledge.", " No primary Google link is attached to this row."),
    ("Pitty Tiger", "recent", "Unverified: Google Threat Intelligence published research in late 2025", "Late 2025: Google Threat Intelligence published research"),
    ("GALLIUM", "recent", "the original sheet maps UNC2814 to GALLIUM but could not confirm that Google makes the same link", "the community sheet mapped UNC2814 to GALLIUM, but Google is not known to make that link"),
]
ANALYST_SPONSOR = {  # Confirmed rows whose sponsor cell was blank or contradicted the confidence; wording taken from the row's own summary
    "APT5": "PRC (unit not identified); NSA named the group in its 2022 Citrix ADC guidance",
    "Taidoor": "PRC government actors, per CISA, FBI and DoD (2020); unit not identified",
    "BlackTech": "PRC-linked, per NSA, FBI, CISA and Japan's NPA and NISC (2023); unit not identified",
    "Void Blizzard": "Russian state (very likely, per Dutch AIVD/MIVD); service not made public",
    "UNC1069 (CryptoCore)": "Reconnaissance General Bureau (RGB), on the US government's treatment of it as BlueNoroff; Mandiant tracks it separately",
    "COSEINC": "Private company; US Commerce Department Entity List (2021)",
}

ANALYST_SUMMARY = {  # rows where the sentence mover left a dangling reference; (text to cut from the summary or None, full summary or None, notes)
    "APT17": (" Axiom is kept as a separate, overlapping entry.", None, "The original sheet split this actor across the Hidden Lynx and Axiom rows; Axiom is kept as a separate, overlapping entry."),
    "APT18": (None, "China-nexus group known as Wekby, best known for the 2014 Community Health Systems breach. No reporting shows APT18 itself active after 2016.", "The original row mixed in TA428 reporting (links from 2019-2022); that activity belongs to a separate actor."),
    "APT10": (" Both removed.", None, "The original row wrongly carried DEV-0401 (that is Cinnamon Tempest / BRONZE STARLIGHT) and TALONITE (Dragos name for TA410); both removed. The Cylance 'Snake Wine' row is merged here because its Ham Backdoor is ChChes."),
    "Salt Typhoon": (" It is split out here as the primary entry.", None, "The original row filed it as an alias of FamousSparrow together with UNC4841; it is split out here as the primary entry."),
    "Danti": (" Merged and moved to China on that basis, with low confidence.", None, "Listed twice in the original (Unknown and Others). Merged and moved to China on the NetTraveler and DragonOK connection, with low confidence."),
    "Chimera": (" Those aliases were removed.", None, "The original row conflated it with Gelsemium (ESET); those aliases were removed. Moved from the Unknown tab."),
    "APT28": (" Those are unrelated criminal brands and were dropped, and PROMPTFLUX (listed as a tool) is not publicly attributed to APT28.", None, "The original sheet also listed 'Armada Collective' and 'Dark Power' as aliases; those are unrelated criminal brands and were dropped. PROMPTFLUX, listed there as a tool, is not publicly attributed to APT28."),
    "Winter Vivern": (None, "Espionage group whose targeting serves Belarusian and Russian government interests. No sponsor has been publicly established.", "Merges the duplicate row from the Unknown tab. Kept under Russia as in the original, with low confidence."),
    "Lazarus Group": (" They are separated here.", None, "The original sheet folded financially motivated sub-groups and several unrelated aliases into this row; they are separated here."),
    "Operation Honeybee (unnamed actor)": (None, "McAfee's 2018 Operation Honeybee campaign against humanitarian aid groups, of suspected North Korean origin. A campaign, not a named actor.", "The original row had '?' as its name."),
    "Ruby Sleet": (" Details are sparse and partly from memory of Microsoft reporting.", None, None),
    "APT-C-44": (None, "Qihoo 360 designation for a group it places in North Africa. The single source is no longer retrievable and no other vendor tracks it, so no specific country is assigned.", "North Africa was the original sheet's only detail."),
    "Appin (Hangover Group)": (" V2 gives the lineage its own row.", None, "The original sheet listed 'Hangover' only as a Patchwork operation; V2 gives the lineage its own row."),
    "Cosmic Leopard (GravityRAT)": (" It is a malware family, and the row is carried over under the actor name.", None, "The original sheet listed 'GravityRAT', a malware family, as an actor; the row is carried over under the actor name."),
    "FIN7": (" They overlap but are not the same group.", None, "The original sheet folded Carbanak/Anunak into this row; they overlap but are not the same group. The 'Bank of Valletta' target in the original row belongs to EmpireMonkey."),
    "Royal / BlackSuit / Chaos": (" Those are now separate entries or listed as relatives.", None, "The original row mixed in the whole Conti family as aliases; those are now separate entries or listed as relatives."),
    "Bl00dy": (None, "Small extortion crew that relies entirely on other gangs' leaked ransomware builders. No public attribution to a country exists.", "The original sheet put it on the Russia tab; it is listed as Unattributed."),
    "DoppelPaymer (DOPPEL SPIDER)": (None, "Big-game-hunting ransomware group that split from Evil Corp. Germany and Ukraine raided core members in 2023 and Germany named Russian nationals including Igor Turashev as wanted.", "The two original rows (DoppelPaymer and DOPPEL SPIDER) are merged here."),
    "SALTY SPIDER": (None, "CrowdStrike's name for the Russia-based operators of the Sality botnet, a criminal botnet dating from 2003. Details beyond CrowdStrike's profile are thin.", "The original row's text described it as a sophisticated APT active since 2018 targeting government; that does not match public reporting and has been replaced."),
    "BRAIN SPIDER": (None, "CrowdStrike eCrime adversary name. The listed aliases look like underground-forum handles. No public reporting could be verified, so origin, tooling and dates are left blank.", "Carried over from the original Russia tab with no links."),
    "DEXTOROUS SPIDER": (None, "Legacy CrowdStrike eCrime name (CrowdStrike's own spelling may be DEXTEROUS SPIDER) associated with retail-sector targeting. No public detail beyond a conference slide.", "Spelled 'Dextorous' in the original."),
    "TA516": (None, "Proofpoint actor number, associated in the original community sheet with Remcos RAT distribution; no further public detail could be verified.", "Carried over from the original sheet with no links."),
    "Impersonating Panda": (None, "Legacy CrowdStrike name, said to target the financial sector. No further public detail.", "No source link in the original sheet."),
    "Lizard Squad": (None, "DDoS-for-attention crew behind the Christmas 2014 PSN/Xbox Live outages; CrowdStrike calls it Gekko Jackal. Members were arrested in several countries (US, UK, Finland, Netherlands), so there is no single country; disbanded.", "The original row was titled 'Gekko Jackal'."),
    "LightBasin (UNC1945)": (None, "Highly skilled Unix/telecom intrusion cluster. CrowdStrike treats it as targeted telecom intrusion consistent with signals-intelligence collection and asserts no country nexus (it noted Pinyin strings in one tool), while Mandiant found no clear motive for UNC1945. Actor type is therefore Unknown rather than eCrime.", "The original sheet labelled it 'Criminal'."),
    "Flowershop": (None, "Old espionage framework linked by code to Stuxnet. Any attribution is speculative and the grouping of these names is itself uncertain.", "The original sheet lumps Kaspersky's Flowershop with 'Cheshire Cat' and says it 'might' be Israeli."),
    "Duqu Group": (None, "Actor behind the Duqu espionage platform, a close relative of Stuxnet. Press reporting (Wall Street Journal, 2015) linked Duqu 2.0 to Israel. No vendor or government has confirmed it.", "The unit-level attribution in the original sheet is kept only as 'suspected'."),
    "Project TajMahal": (None, "Sophisticated spying framework disclosed by Kaspersky in April 2019 with a single confirmed victim. Kaspersky found no links to known actors.", "Nothing public supports the original sheet's placement in the NATO tab, so it is recorded as Unattributed. The original row had no actor name ('?')."),
    "UNC1069 (CryptoCore)": (None, "DPRK crypto-theft cluster tracked by Mandiant since 2018 and publicly known earlier as CryptoCore or Dangerous Password. Mandiant has not merged it into APT38, although Microsoft and the DoJ treat it as the same actor as BlueNoroff.", "Kept as its own row because Mandiant tracks it separately."),
}

def analyst_pass(actors, log):
    by = {a["common_name"]: a for a in actors}
    miss = []
    for name, field, old, new in ANALYST_REPL:
        a = by.get(name)
        if a and old in (a.get(field) or ""):
            a[field] = re.sub(r"\s{2,}", " ", a[field].replace(old, new)).strip()
        else:
            miss.append(f"{name}/{field}")
    for name, sp in ANALYST_SPONSOR.items():
        if name in by: by[name]["sponsor"] = sp
        else: miss.append(f"{name}/sponsor")
    moved = filled = 0
    for a in actors:
        a.setdefault("notes", "")
        # 1. the summary says what the actor is; how the old sheet filed it goes to the curation notes
        if a["summary"] and _CURATION.search(a["summary"]):
            keep, out = [], []
            for sn in _sentences(a["summary"]):
                if not _CURATION.search(sn):
                    keep.append(sn); continue
                for cl in re.split(r";\s+", sn):        # a clause about the actor can share a sentence with one about the sheet
                    cl = cl.strip().rstrip(".")
                    if cl:
                        (out if _CURATION.search(cl) else keep).append(cl[0].upper() + cl[1:] + ".")
            rest = " ".join(keep).strip()
            if out and len(rest) >= 60:
                a["summary"] = rest
                a["notes"] = (a["notes"] + " " + " ".join(out)).strip()
                moved += 1
        # 2. an 'unsourced' sponsor must say so, and a blank one must not read as 'nobody looked'
        a["sponsor"] = re.sub(r"per (?:the )?original sheet", "unsourced; carried over from the community sheet", a["sponsor"] or "")
        if not a["sponsor"] and a["country"] != "Unattributed" and a["actor_type"] in (
                "State", "State-aligned", "State-sponsored contractor", "Hacktivist persona (state-linked)"):
            a["sponsor"] = "Not publicly identified"; filled += 1
    for name, (cut, full, notes) in ANALYST_SUMMARY.items():
        a = by.get(name)
        if not a or (cut and cut not in a["summary"]):
            miss.append(f"{name}/summary"); continue
        a["summary"] = full if full else a["summary"].replace(cut, "")
        if notes is not None:
            a["notes"] = notes
    log.append(f"analyst pass: curation sentences moved out of {moved} summaries, blank sponsors labelled {filled}, hand fixes {len(ANALYST_REPL) + len(ANALYST_SPONSOR) - len(miss)}"
               + (f", NOT APPLIED: {miss}" if miss else ""))

_ROWREF = re.compile(r"\b(?:China|Russia|Unknown|Others?|Iran|NATO|Middle East|North Korea|Israel)\s?:\s?\d+\b")
_CUR2 = re.compile(_CURATION.pattern + r"|[Oo]riginal sheet|per original|the original\b|Original rows|Misfiled", re.I)
_ITEM = re.compile(r"(?<![\d-])(?=(?:Late |Early |Mid-)?20\d\d(?:-\d\d){0,2}(?: \([^)]{0,60}\))?:)")

def _note(a, text):
    text = text.strip()
    if text and text not in a["notes"]:
        a["notes"] = (a["notes"] + " " + text).strip()

def apply_analyst_fixes(actors, log, data_dir):
    """Reviewed edits from the analyst read-through (data/analyst_fixes.json), then a sweep that moves what is left of
    the old sheet's filing history out of the list-like cells and into the curation notes."""
    by = {a["common_name"]: a for a in actors}
    ops = json.loads((data_dir / "analyst_fixes.json").read_text())
    miss = []
    for op in ops:
        kind, name = op[0], op[1]
        a = by.get(name)
        if not a:
            miss.append(f"{name}: no row"); continue
        ok = True
        if kind == "post":
            continue
        if kind == "set":
            a[op[2]] = op[3]
        elif kind == "alias":
            if op[2].lower() not in (a["other_names"] or "").lower():
                a["other_names"] = ", ".join(x for x in (a["other_names"], op[2]) if x)
        elif kind == "add":
            if op[3] not in a[op[2]]:
                a[op[2]] = (a[op[2]].rstrip() + " " + op[3]).strip()
        elif kind == "note_text":
            _note(a, op[2])
        elif kind == "rep":
            ok = op[3] in a[op[2]]
            a[op[2]] = re.sub(r"\s{2,}", " ", a[op[2]].replace(op[3], op[4])).strip()
        elif kind in ("drop", "note", "sent"):
            ss = _sentences(a[op[2]]); hit = [x for x in ss if op[3] in x]
            ok = len(hit) == 1
            if ok:
                if kind == "note": _note(a, hit[0])
                a[op[2]] = " ".join((op[4] if kind == "sent" else "") if x is hit[0] else x for x in ss)
                a[op[2]] = re.sub(r"\s{2,}", " ", a[op[2]]).strip()
        elif kind == "item":
            parts = _ITEM.split(a["recent"]); keep = [x for x in parts if not re.match(op[2], x.strip())]
            ok = len(keep) == len(parts) - 1
            a["recent"] = re.sub(r"\s{2,}", " ", " ".join(x.strip() for x in keep)).strip()
        if not ok:
            miss.append(f"{kind} {name}/{op[2]}")
    swept = 0
    changes = []
    for a in actors:
        before = a["notes"]
        for k in ("overlaps", "other_names", "operations", "tools", "ttps", "sponsor"):
            t = a[k] or ""
            if not (_CUR2.search(t) or _ROWREF.search(t)):
                continue
            def paren(m):
                if _CUR2.search(m.group(2)) or _ROWREF.search(m.group(2)):
                    _note(a, f"{m.group(1).strip(' ,;:')}: {m.group(2).strip()}.")
                    return m.group(1).rstrip()
                return m.group(0)
            t = re.sub(r"([^,;.()]*?)\s*\(([^()]*)\)", paren, t)
            if k in ("overlaps", "ttps"):
                keep = []
                for sn in _sentences(t):
                    if _CUR2.search(sn) or _ROWREF.search(sn): _note(a, sn)
                    else: keep.append(sn)
                t = " ".join(keep)
            t = re.sub(r"\s+([,;.])", r"\1", re.sub(r"\s{2,}", " ", t)).strip(" ;,")
            if t != a[k]:
                changes.append({"row": a["common_name"], "field": k, "before": a[k], "after": t})
            a[k] = t
        swept += a["notes"] != before
    for op in ops:                              # cells the sweep cut too deep, rewritten by hand
        if op[0] == "post" and op[1] in by:
            if op[2] == "ttps" and op[1] == "Careto":
                by[op[1]]["notes"] = by[op[1]]["notes"].replace(next((c["before"] for c in changes if c["row"] == "Careto" and c["field"] == "ttps"), "\0"), "").strip()
            by[op[1]][op[2]] = op[3]
    (data_dir.parent / "build" / "sweep_changes.json").write_text(json.dumps(changes, ensure_ascii=False, indent=1))
    log.append(f"analyst fixes: {len(ops) - len(miss)} of {len(ops)} reviewed edits applied, old-sheet history swept from {swept} more rows"
               + (f"; NOT APPLIED: {miss}" if miss else ""))

def apply(actors, keys):
    log = []
    # --- duplicates across research scopes ---
    fold(actors, ("APT41", "china_b"), ("APT41", "china_a"), log)
    fold(actors, ("Keyhole Panda", None), ("APT5", None), log)
    fold(actors, ("Nomad Panda", None), ("RedFoxtrot", None), log)
    fold(actors, ("Locksmith Panda", None), ("UNC3569", None), log)
    fold(actors, ("UNC6384", None), ("Mustang Panda", None), log)      # MITRE lists UNC6384 as an associated name
    fold(actors, ("APT Iran", None), ("CyberAv3ngers", None), log)     # CISA AA26-097A gives it as an alias   # CrowdStrike lists UNC3569 as the same actor
    fold(actors, ("Storm-1152", "add_mitre_ms"), ("Storm-1152", "add_apac"), log)
    fold(actors, ("Pirate Panda", None), ("Tropic Trooper", None), log)
    fold(actors, ("Sykipot actors (APT4)", None), ("APT4", None), log, alias=False)
    fold(actors, ("Storm Cloud", None), ("Evasive Panda", None), log)
    fold(actors, ("Hellsing", None), ("Goblin Panda", None), log)
    fold(actors, ("Wet Panda", "china_b"), ("APT22", None), log)
    fold(actors, ("Radio Panda", None), ("BlackTech", None), log)
    fold(actors, ("UNC4841", "china_b"), ("UNC4841", "china_new"), log)
    fold(actors, ("APT-C-37", "china_b"), ("APT-C-37", "mena"), log)
    fold(actors, ("APT-C-27", "china_b"), ("APT-C-27", "mena"), log)
    fold(actors, ("Gallmaker", "mena"), ("Gallmaker", "unattributed"), log)
    fold(actors, ("ItaDuke", None), ("DarkUniverse", None), log)
    fold(actors, ("WICKED SPIDER", "ecrime"), ("APT41", "china_a"), log, alias=False)
    fold(actors, ("APT-C-01", "china_b"), ("APT-C-01 (Poison Vine / GreenSpot)", "korea_sea"), log, alias=False)

    # --- Flax Typhoon fell between two scopes (each pointed at the other) ---
    a = _find(actors, "Ethereal Panda")
    if a:
        a.update(common_name="Flax Typhoon", status="Active", first_seen=a["first_seen"] or "2021", last_seen="2026",
                 sponsor="Integrity Technology Group (Beijing; Yongxin Zhicheng), a PRC government contractor", confidence="Confirmed",
                 recordedfuture=a["recordedfuture"] or "RedJuliett", operations="Raptor Train botnet (disrupted 2024-09); Taiwan-focused intrusion campaigns (2023)",
                 tools="Godzilla web shell, China Chopper, SoftEther VPN, Raptor Train (Mirai-derived IoT botnet), living-off-the-land binaries",
                 target_sectors="Government, education, critical manufacturing, IT, telecommunications", target_regions="Taiwan, United States, Southeast Asia, Europe, Africa",
                 ttps="Exploits public-facing servers and edge devices, then relies on built-in tools and legitimate VPN software for long-term access; operated a large botnet of compromised SOHO and IoT devices.",
                 overlaps="Ethereal Panda (CrowdStrike) and RedJuliett (Recorded Future) are assessed as the same or substantially overlapping activity.",
                 summary="China-based actor that Microsoft named in August 2023 for hands-on-keyboard intrusions into Taiwanese organisations. US authorities tie it to Integrity Technology Group, a Beijing contractor, which ran the Raptor Train botnet. The original sheet carried only a bare 'ETHEREAL PANDA' row.",
                 recent="2024-09: FBI court-authorised operation disrupted the Raptor Train botnet (260,000+ devices) and a Five Eyes advisory named Integrity Technology Group. 2025-01: US Treasury sanctioned Integrity Technology Group. "
                        "2026-03-16: the EU Council sanctioned Integrity Technology Group (with i-Soon / Anxun) for cyber-attacks against the EU and member states. "
                        "2026-10-08: the US Justice Department and FBI announced the seizure of vulnerability-scanning and spear-phishing domains operated for the group.")
        _add_links(a, ["https://www.justice.gov/opa/pr/justice-department-and-fbi-seize-vulnerability-scanning-and-spear-phishing-tools-operated",
                       "https://www.consilium.europa.eu/en/press/press-releases/2026/03/16/cyber-attacks-against-the-eu-and-its-member-states-council-sanctions-three-entities-and-two-individuals/"])
        log.append("Ethereal Panda row rebuilt as Flax Typhoon")

    # --- refs and labels ---
    a = _find(actors, "BackdoorDiplomacy")
    if a:
        _add_ref(a, "Middle East:23")
    relabel = {"Guacamaya": "Unattributed", "CyberVolk": "Unattributed", "Iridium (Australian Parliament hack)": "Unattributed"}
    notes = {"Guacamaya": " Filed as Unattributed: a regional Latin American collective with no single national base.",
             "CyberVolk": " Filed as Unattributed: pro-Russia in alignment, with operators assessed by some vendors to be India-based.",
             "Iridium (Australian Parliament hack)": " Filed as Unattributed: the original Iran attribution was a single disputed vendor claim; later press reporting pointed to China but no government has formally attributed it."}
    for n, c in relabel.items():
        a = _find(actors, n)
        if a:
            a["country"] = c
            _append(a, "summary", notes[n].strip())
    a = _find(actors, "Wisteria Tsunami")
    if a and not a["status"]:
        a["status"] = "Dormant"
    for name, text, links in RECENT_ADD:
        a = _find(actors, name)
        if a:
            _append(a, "recent", text)
            _add_links(a, links)
            if "2026" in text:
                a["status"], a["last_seen"] = "Active", "2026"
            log.append(f"recent appended: {name}")

    # --- thin rows for well-known actors that no scope picked up ---
    for r in NEW_ROWS:
        if _find(actors, r["common_name"]):
            continue
        row = {k: "" for k in keys}
        row.update(r); row["links"] = []; row["_file"] = "fixups"
        actors.append(row)
        log.append(f"added thin row: {r['common_name']}")
    a = _find(actors, "PLATINUM")
    if a:
        a["confidence"] = "Medium"
        a["summary"] = ("Stealthy espionage group active since 2009 against governments, defence and telecoms in South and Southeast Asia. "
                        "Microsoft, which discovered the group and has tracked it longest, attributes it to Singapore: its threat actor "
                        "list gives PLATINUM / Fallow Squall the origin 'Singapore' (Squall is Microsoft's family name for Singapore-based actors). "
                        "Microsoft has not published the evidence, and MITRE and Kaspersky name no country, so confidence is Medium. "
                        "Two duplicate original rows are merged.")
        log.append("PLATINUM: Microsoft attribution to Singapore stated, confidence Medium")
    auto_fold(actors, log)
    a = _find(actors, "TA558")
    if a and a["mitre_id"] == "G1018":
        a["mitre_id"] = ""        # G1018 is TA2541
    a = _find(actors, "TA2541")
    if a and not a["mitre_id"]:
        a["mitre_id"] = "G1018"
    apply_ms(actors, log)
    apply_updates(actors, log, __import__("pathlib").Path(__file__).resolve().parent.parent / "data")
    apply_correlations(actors, log, __import__("pathlib").Path(__file__).resolve().parent.parent / "data")
    apply_symmetric_confidence(actors, log)
    apply_ms_notes(actors, log)
    apply_gtig(actors, log)
    scrub_process_notes(actors, log)
    _dd = __import__("pathlib").Path(__file__).resolve().parent.parent / "data"
    apply_audit(actors, log, _dd)             # reviewed corrections first (their old_text matches the unnormalised data)
    normalise(actors, log)                    # then the mechanical rules
    apply_audit(actors, [], _dd, whole_only=True)   # a reviewed whole-field value (confidence, status...) beats a mechanical one
    analyst_pass(actors, log)
    apply_analyst_fixes(actors, log, _dd)
    return log
