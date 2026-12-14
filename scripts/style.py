"""Wording checks for the prose cells (data/SPEC.md, "Writing").

The sheet is read by analysts who scan it. What made pipeline-written text read as machine-written was measured on
2026-12-14: not vocabulary, but sentences twice as long as the rest of the sheet (median 35 words against 16), with
facts stacked in parentheses and semicolons. `problems()` finds that, plus the stock adjectives. `same_facts()` is the
guard for a rewrite: it may change the wording only, so every name, number and caveat must survive and none may appear.
"""
import re

FIELDS = ("summary", "recent", "ttps", "overlaps")
MAX_WORDS = 40
_STOCK = (r"sophisticated|leverag\w+|notabl[ey]|underscor\w+|landscape|robust|pivotal|crucial|delv\w+|showcas\w+|"
          r"testament|multifaceted|comprehensive|intricate|seamless\w*|utili[sz]\w+|ever-evolving|noteworthy|prolific|notorious|"
          r"infamous|well-resourced|cutting-edge|state-of-the-art|plethora|myriad|a (?:wide )?(?:range|variety|array) of|"
          r"it is worth noting|it should be noted|furthermore|moreover|additionally|importantly|in conclusion|in summary|"
          r"plays? a (?:key|crucial|vital) role")
STOCK = re.compile(r"\b(" + _STOCK + r")\b", re.I)
_QUOTED = re.compile(r"'[^']{0,200}'|\"[^\"]{0,200}\"|‘[^’]{0,200}’|“[^”]{0,200}”")
_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9'\"(])")
HEDGES = ("likely", "possibly", "probably", "suspected", "reportedly", "alleged", "allegedly", "claimed", "unverified", "unconfirmed",
          "assessed", "assesses", "moderate", "medium", "low", "high", "may", "might", "could", "appears", "believed", "not", "no",
          "never", "denied", "denies", "disputed", "disputes")
_STARTERS = set("""the a an it its this that these those they their there here he she his her one both each all some most many
    no not none in on at by from after before during since under over until per with without within between among against and but
    or if to of as for when while where which who what also then later earlier separately according another other others
    two three four five six seven eight nine ten first second third several however instead still""".split())


def sentences(text):
    return [s.strip() for s in _SPLIT.split(text or "") if s.strip()]


def problems(text):
    """[(kind, excerpt)] for one cell."""
    out = []
    for s in sentences(text):
        n = len(s.split())
        if n > MAX_WORDS:
            out.append(("long", f"{n} words: {s[:90]}..."))
        elif s.count("(") > 2 or s.count(";") > 2:
            out.append(("stacked", f"{s.count('(')} brackets, {s.count(';')} semicolons: {s[:90]}..."))
        bare = _QUOTED.sub(" ", s)                      # a quoted assessment is the source's wording, not ours
        for m in STOCK.finditer(bare):
            w = m.group(1)
            if w[0].isupper() and m.start() > 0 and not re.search(r"\d{4}(?:-\d\d){0,2}:\s*$", bare[:m.start()]):
                continue                                # capitalised inside a sentence: a report title or a malware name
            out.append(("stock", f"'{w}' in: ...{bare[max(0, m.start() - 40):m.end() + 30].strip()}..."))
    if re.search(r"\s[—–]\s|\w—\w", text or ""):
        out.append(("dash", "a dash used as punctuation; use a full stop or a comma"))
    return out


def row_problems(row, fields=FIELDS):
    return [(k, kind, ex) for k in fields for kind, ex in problems(row.get(k) or "") if isinstance(row.get(k) or "", str)]


def _facts(text):
    words = re.findall(r"[A-Za-z0-9][\w$.'/-]*[\w$]|[A-Za-z0-9]", text or "")
    nums = {w.strip(".,") for w in words if any(c.isdigit() for c in w)}
    proper = {w.lower() for w in words if w[0].isupper() and not any(c.isdigit() for c in w)}
    return nums, proper, {w.lower() for w in words}


def same_facts(old, new, allow=""):
    """Why `new` is not a pure rewording of `old`, or '' if it is. Numbers, dates and identifiers must match exactly;
    every capitalised name must survive and no new one may appear; every caveat word must still be there."""
    on, op, ow = _facts(old); nn, np_, nw = _facts(new)
    ok_new = _STARTERS | {w.lower() for w in re.findall(r"\w+", allow)}
    lost = sorted((on - nn) | {w for w in op - nw if w not in _STARTERS and not STOCK.fullmatch(w)})      # a stock adjective may go
    added = sorted((nn - on) | {w for w in np_ - ow if w not in ok_new})
    hedge = sorted(h for h in HEDGES if len(re.findall(rf"\b{h}\b", old, re.I)) > len(re.findall(rf"\b{h}\b", new, re.I)))
    why = []
    if lost: why.append("lost: " + ", ".join(lost[:8]))
    if added: why.append("added: " + ", ".join(added[:8]))
    if hedge: why.append("caveat dropped or weakened: " + ", ".join(hedge[:6]))
    return "; ".join(why)


COMPRESS_OVER = 2500          # a `recent` cell longer than this is condensed (characters)
KEEP_YEARS = 2                # dated items this recent are kept; older ones may be condensed


def condensed_ok(old, new, allow="", this_year=None):
    """Why `new` is not an acceptable condensed version of `old`, or '' if it is. Condensing may drop detail from
    older items, but it adds nothing, keeps every dated item of the last KEEP_YEARS years, and really is shorter."""
    import datetime
    this_year = this_year or datetime.date.today().year
    on, op, ow = _facts(old); nn, np_, nw = _facts(new)
    ok_new = _STARTERS | {w.lower() for w in re.findall(r"\w+", allow)}
    years = set(re.findall(r"(?<!\d)(?:19|20)\d\d(?!\d)", old))
    span = lambda w: bool(re.fullmatch(r"(?:19|20)\d\d-(?:19|20)\d\d", w)) and set(w.split("-")) <= years       # "2019-2020" from two old items
    added = sorted({w for w in nn - on if not span(w)} | {w for w in np_ - ow if w not in ok_new})
    dates = lambda t: set(re.findall(r"(?<![\d-])(20\d\d(?:-\d\d){0,2})(?: \([^)]{0,60}\))?:", t))
    lost = sorted(d for d in dates(old) - dates(new) if int(d[:4]) > this_year - KEEP_YEARS)
    why = []
    if added: why.append("added: " + ", ".join(added[:8]))
    if lost: why.append("dated items of the last two years dropped: " + ", ".join(lost[:8]))
    if len(new.strip()) > 0.9 * len(old): why.append("not shorter: a condensed cell is at least 10% shorter")
    if len(new.strip()) < 0.3 * len(old): why.append("cut by more than 70%: too much was removed")
    return "; ".join(why)
