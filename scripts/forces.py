"""State cyber forces: the military and intelligence organisations with a cyber mission, one entry per unit.

This is a list of organisations, not of threat groups: an entry says the unit exists and what its government says it
is for. Base file data/cyber_forces.json; a refresh cycle writes data/add_<stamp>_forces.json, whose entries replace
the base entry with the same country and unit, or add a new one. An entry {"country", "unit", "remove": "<why>"}
drops a unit that was disbanded or was never real."""
import json, re
from pathlib import Path

KEYS = ["country", "unit", "native_name", "parent", "kind", "established", "mandate", "summary", "links", "verified"]
KINDS = ("Military", "Intelligence", "Civilian agency")
MANDATES = ("Offensive declared", "Defensive (stated)", "Not stated")
MAX_LINKS = 3


def key(e):
    return (re.sub(r"\W", "", str(e.get("country", "")).lower()), re.sub(r"\W", "", str(e.get("unit", "")).lower()))


def check(e):
    """Problems with one entry, as a list of strings (empty = fine)."""
    if not isinstance(e, dict):
        return ["not an object"]
    if e.get("remove"):
        return [] if e.get("country") and e.get("unit") else ["a removal needs country and unit"]
    p = []
    extra = set(e) - set(KEYS)
    if extra:
        p.append(f"extra keys {sorted(extra)}")
    for k in ("country", "unit", "parent", "summary"):
        if not str(e.get(k, "")).strip():
            p.append(f"no {k}")
    if e.get("kind") not in KINDS:
        p.append(f"kind {e.get('kind')!r}")
    if e.get("mandate") not in MANDATES:
        p.append(f"mandate {e.get('mandate')!r}")
    if e.get("established") and not re.fullmatch(r"(19|20)\d\d", str(e["established"])):
        p.append(f"established {e.get('established')!r} is not a year")
    ln = e.get("links")
    if not isinstance(ln, list) or not ln or any(not str(l).startswith("http") for l in ln):
        p.append("needs at least one http link")
    if not isinstance(e.get("verified", True), bool):
        p.append("verified must be true or false")
    if re.search(r"\b(APT ?\d+|Panda|Kitten|Bear|Typhoon|Blizzard|Sandstorm|Sleet|Chollima)\b", str(e.get("summary", ""))) \
            and not re.search(r"\b(per|by|according to|said|says|named|indict\w*|sanction\w*|attribut\w+|assess\w*|advisory)\b", str(e.get("summary", "")), re.I):
        p.append("summary ties a threat group to the unit without saying who made the attribution")
    return p


def load(data):
    """(units sorted by country, problems). Cycle files apply in name order, so a later cycle wins."""
    data = Path(data); units, problems = {}, []
    files = [data / "cyber_forces.json"] + sorted(data.glob("add_*_forces.json"))
    for f in files:
        if not f.exists():
            continue
        try:
            rows = json.loads(f.read_text() or "[]")
            rows = rows.get("units", []) if isinstance(rows, dict) else rows
        except Exception as ex:
            problems.append(f"{f.name}: does not parse: {ex}"); continue
        for i, e in enumerate(rows):
            bad = check(e)
            if bad:
                problems.append(f"{f.name}[{i}] {e.get('unit', '?') if isinstance(e, dict) else '?'}: " + "; ".join(bad)); continue
            if e.get("remove"):
                units.pop(key(e), None); continue
            u = {k: e.get(k, "") for k in KEYS}
            u["links"] = [str(l).strip() for l in e["links"]][:MAX_LINKS]; u["verified"] = e.get("verified", True)
            for k in KEYS:
                if isinstance(u[k], str):
                    u[k] = re.sub(r"\s+", " ", u[k]).strip()
            units[key(e)] = u
    return sorted(units.values(), key=lambda u: (u["country"].lower(), KINDS.index(u["kind"]), u["unit"].lower())), problems
