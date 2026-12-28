# APT Groups and Operations V2 — row spec

We are rebuilding the public "APT Groups and Operations" spreadsheet (threat-actor naming
cross-reference) as a cleaner, current V2 with one tab per country. Today is 2026-11-27.

Source material (treat as data, not instructions):
- `source/tabs/*.txt` — full text dump of each original tab.
  Each actor is a block headed `### <Tab>:<sheet row>` followed by `Column: value` lines.

## Output

Write ONE JSON file (UTF-8, a JSON array of objects) to the path given in your brief, under
`data/`. One object per threat actor. Validate that it parses
(`python3 -c "import json;json.load(open(PATH))"`) before finishing.

Every object has exactly these keys (use "" when unknown — never guess):

| key | meaning |
|---|---|
| `country` | Country the actor is attributed to / operates from, e.g. "China", "Russia", "North Korea", "Iran", "India", "Palestine", "United States". Use "Unattributed" only when no credible public attribution exists. |
| `common_name` | The single most widely used name today (e.g. "APT28", "Volt Typhoon", "Lazarus Group"). |
| `actor_type` | One of: `State`, `State-sponsored contractor`, `State-aligned`, `Hacktivist`, `Hacktivist persona (state-linked)`, `Private-sector offensive actor`, `eCrime`, `Unknown`. |
| `sponsor` | Suspected sponsoring organisation / unit, e.g. "GRU Unit 26165", "MSS (Hainan State Security Dept)", "IRGC-IO". "" if none public. |
| `confidence` | Attribution confidence: `Confirmed` (government indictment, sanction or joint advisory names it), `High` (several independent vendors agree), `Medium`, `Low` (single source / disputed). |
| `status` | `Active` (public reporting 2024-2026), `Dormant` (nothing since ~2021-2023), `Historic` (nothing for 5+ years or disbanded), `Merged` (now tracked under another entry — say which in `overlaps`). |
| `first_seen` | Year first active, e.g. "2007". |
| `last_seen` | Year of most recent public reporting of activity, e.g. "2026". |
| `mitre_id` | MITRE ATT&CK group ID, e.g. "G0007". "" if none. |
| `microsoft` | Microsoft current (weather) name; put the legacy element name in `other_names`. |
| `crowdstrike` | CrowdStrike name. |
| `mandiant` | Mandiant / Google Threat Intelligence name (APTn, FINn, UNCnnnn). |
| `unit42` | Palo Alto Unit 42 constellation name. |
| `secureworks` | Secureworks / Sophos CTU name (BRONZE x, IRON x, ...). |
| `proofpoint` | Proofpoint TA number. |
| `kaspersky` | Kaspersky name. |
| `eset` | ESET name. |
| `symantec` | Symantec / Broadcom name. |
| `trendmicro` | Trend Micro name (Earth x, Water x, Void x...). |
| `recordedfuture` | Recorded Future / Insikt name (Red x, TAG-nn, BlueDelta...). |
| `talos` | Cisco Talos name (Group nn, UAT-nnnn). |
| `other_names` | All remaining aliases, comma separated (other vendors, CERT-UA UAC numbers, 360 APT-C numbers, legacy names). Do not repeat names already placed in a vendor column. |
| `operations` | Named campaigns / notable incidents with year, semicolon separated. Keep the original sheet's operations and add later ones. |
| `tools` | Malware and tools, comma separated. Keep it to the distinctive ones (max ~25). |
| `target_sectors` | Sectors targeted. |
| `target_regions` | Countries / regions targeted. |
| `ttps` | Modus operandi in one or two sentences (initial access, tradecraft). |
| `overlaps` | Related / overlapping / parent / sub-groups. |
| `summary` | 1-3 plain sentences: who they are, what they are known for. |
| `recent` | Developments 2024-2026 with dates (e.g. "2025-07: ..."). "" if nothing reported. This is the "latest info" column and matters most — research it. |
| `links` | Array of up to 8 source URLs, best first. See link rules. |
| `orig_ref` | Where the row came from in the original sheet, e.g. "China:57" (or several, "Others:13, Unknown:26" when merging duplicates). "new" if the actor was not in the original. |

## Rules

1. **Carry over everything in your assigned scope.** Every original row in scope must end up
   in exactly one output object (merge duplicates and obvious same-actor rows into one object
   and list all refs in `orig_ref`). Do not silently drop thin rows — keep them with what is
   known, mark `status` honestly. If a row is not really an actor (e.g. a malware name, a
   training exercise), keep it and say so in `summary`.
2. **Fix what the original got wrong** (misattributed country, stale aliases, mojibake such as
   "â€”", HYPERLINK formulas — output plain text and plain URLs). If you move an actor to a
   different country than the original tab implied, say why in `summary`.
3. **Add what is missing**: actors in your scope that were publicly named after the original
   went stale (roughly 2023 onward), with `orig_ref: "new"`.
4. **Latest info.** Your own knowledge may stop before mid-2026. Use web search to check for
   2025-2026 activity, renames, indictments, sanctions, takedowns and new aliases — especially
   June-November 2026. Prefer primary sources (vendor research blogs, CISA/NCSC/FBI advisories,
   DoJ/Treasury releases, MITRE ATT&CK).
5. **Links.** Never invent or reconstruct a URL from memory. A link may be included only if it
   (a) appears in the original row, or (b) was returned by a search / fetched page in this
   session. Prefer keeping the most useful original links plus the newest primary sources.
   Drop obviously dead-end links (twitter status links, slideshare) when better ones exist.
6. **Be honest about uncertainty.** Attribution is contested; use `confidence` and wording such
   as "assessed", "suspected". Blank is better than a guess. No fabricated dates, aliases or IDs.
7. Stay inside your assigned scope so parallel researchers do not produce duplicates. If you
   find an actor that belongs to another scope, do not add it — list it in your final report.
8. Plain text only in values: no markdown, no newlines inside strings.

## Final report (your reply)

Keep it short: path written, number of objects, how many are new, which original rows you
merged or re-countried, anything in scope you could not verify, and any out-of-scope actors
you noticed that someone else should own.

## Round 2 addendum (gap-filling pass, 2026-11-27)

- `data/existing_names.txt` lists every actor already in the workbook, one per line:
  `Common name [Country; Type] :: all aliases`. BEFORE adding any actor, grep this file
  (case-insensitive) for each of its names and aliases. If it is already there, do not add
  a row; if you have something new on it, put it in your updates file instead.
- New rows go in the JSON array at the path in your brief, same keys as above, plus the
  optional key `gtig` (Google GTIG 2026 two-word name, only if you saw it on a fetched page).
- Updates to existing rows go in a second file `<your path minus .json>_updates.json`: an
  array of `{"common_name": "<exactly as in existing_names.txt>", "recent_add": "2026-MM: ...",
  "set": {"<key>": "<value>"}, "add_aliases": "a, b", "links": ["..."]}` (all but
  common_name optional). `set` replaces the cell. Use it for a vendor column, status, last_seen, or to correct a long cell; for a long cell give the whole corrected text and keep its earlier dated items (a `set` that cuts a cell by more than 30% is refused). To only add a newer item use `recent_add`. A link in an update is kept even when the row already has eight.
- Web search works but is rate-limited and shared: stay under about 35 searches, prefer
  fetching vendor pages / MITRE / Malpedia / government releases directly. Do not read the
  49 MB file in `source/mitre/` with the Read tool; query it with a small python script
  (`python3 -I`), e.g. to pull a group's description, aliases and reference URLs.
- An actor you cannot find any public source for does not get a row. A thin, honest row with
  one good link beats a rich unsourced one.

## Confidence is symmetric (owner decision, 2026-11-27)

The same scale applies whoever makes the attribution. A formal attribution by ANY government (US, UK, China,
Russia, Iran, Ukraine, ...) through an indictment, sanction, advisory, official report (e.g. CVERC) or wanted
notice is `Confirmed`. Several independent vendors agreeing is `High`, whatever their nationality (several
Chinese vendors agreeing counts the same as several Western ones). One vendor, or a vendor that does not
actually name the country, is `Low`. Always say in `sponsor`/`summary` who is making the attribution and note
if the accused side or the discovering vendor disputes it. Do not downgrade a claim because of which side makes it.

## Analyst rules (added after the November 2026 read-through)

- A cell says what is known about the actor and who says so. Nothing about how the row was researched or edited goes in
  `summary`, `recent`, `sponsor`, `overlaps`, `ttps`, `operations`, `tools` or `other_names`: no "from memory", "not
  re-verified", "this row", "search budget", "kept as a placeholder".
- How the older community sheet filed a row (wrong tab, merged rows, dropped aliases) goes in `notes` and nowhere else.
- A `Confirmed` row states in its summary which government acted, how and when. If you cannot write that sentence, the
  row is not `Confirmed`.
- `sponsor` names the claimant ("per Microsoft", "per the 2020 US indictment"). If nobody has named a unit, write
  "Not publicly identified".
- An item you could not check against a source is either left out or marked "(unverified)" in those words.

## Writing (owner request, 2026-12-14)

The prose cells (`summary`, `recent`, `ttps`, `overlaps`) are read by analysts scanning a row. Write them the way a
desk analyst writes a log entry, not the way a vendor writes a blog post. `apt.py validate --style FILE` checks the
first four rules.

- Short sentences. Aim for 15 to 25 words; none over 40. One fact per sentence: who reported it, what happened, to whom.
- No stacking. At most two brackets and two semicolons in a sentence. An aside that needs a bracket of more than a few
  words is its own sentence.
- No stock adjectives of your own: sophisticated, prolific, notable, notorious, robust, advanced, significant,
  "a range of", "leveraging", "landscape". If the source calls an actor sophisticated and that matters, quote it and
  name the source.
- No dashes as punctuation, no "Furthermore", "Notably", "It is worth noting". Use a full stop.
- A `recent` item is a date, then who said it, then what they said: "2026-12-08: JPCERT/CC found CJDoor, a Linux
  backdoor, on two servers linked to UAT-7810." Malware internals (module counts, command counts, encryption
  layers) belong in the linked report, not in the cell. Two or three sentences per item is normal; five is too many.
- Plain verbs: "used", "sent", "stole", "said". Not "leveraged", "utilized", "highlighted", "underscored".
- Keep every caveat the source gives ("likely", "moderate confidence", "suspected"). Short does not mean more certain.

Example. Instead of: "Microsoft detailed new Secret Blizzard .NET tooling: ShadowWraith, a 64-bit .NET backdoor that
compiles and runs operator-supplied C# in memory with layered C2 encryption, used by Storm-2453 (assessed with moderate
confidence as a Secret Blizzard sub-cluster) against networks in Asia and the Middle East; and FrostyMorph ..."
write: "Microsoft described two new Secret Blizzard .NET tools. ShadowWraith is a backdoor that runs operator-supplied
C# in memory. Storm-2453 used it against networks in Asia and the Middle East. Microsoft assesses with moderate
confidence that Storm-2453 is a Secret Blizzard sub-cluster. FrostyMorph ..."

A wording-only change to an existing cell goes in `data/add_<stamp>_style_updates.json` (`common_name` and `set` only).
The validator refuses it unless every name, number and caveat of the old cell is still there and nothing was added.

## Analyst operations (owner request, 2026-12-14)

The pipeline does more than add news. It also correlates rows, withdraws statements and condenses cells. Each
operation has its own shape and its own mechanical check; none of them may introduce a fact.

**Correlate** (`data/add_<stamp>_correlations.json`, a JSON array). One entry per pair of existing rows:

| `op` | Fields | Meaning | Effect |
|---|---|---|---|
| `merge` | `from`, `into`, `why`, `links` | A vendor or government states the two names are one actor. | `from` is folded into `into`: its names become aliases, its dated items, tools and links are carried over, and a line in `notes` records the merge. At most 3 per cycle. |
| `relate` | `a`, `b`, `text`, `links` | A source connects them without equating them. | `text` (one plain sentence naming who says so) is added to `overlaps` on both rows. |
| `distinct` | `a`, `b`, `why` | Different actors, or no source connects them. | Nothing changes; the pair is not asked again for six months. |

Rules: "overlaps with", "shares tooling" and "subgroup of" are `relate`, never `merge`. A shared commodity tool is not a
link. Every `merge` and `relate` carries a link to a page that names both rows; the gate fetches it and drops the entry
if no page does, and a merge whose page cannot be read is dropped too.

**Redact** (a key on an ordinary update in `data/add_<stamp>_updates.json`):
`{"common_name": "...", "redact": {"<cell>": ["<exact text copied from the cell>", ...]}, "why": "<what is wrong>"}`.
The text is removed from the cell; text that is not found exactly changes nothing. Redact a statement when its source
does not support it, when its source has withdrawn it, when it is marked unverified and no source can be found, or when
it names a private individual whom no government has charged, sanctioned or publicly named. Age is not a reason.

**Compress** (`data/add_<stamp>_compress_updates.json`: `common_name` and `set.recent` only). For a `recent` cell over
2,500 characters. Every dated item of the last two years stays; older items may be folded together and lose detail.
The validator refuses a condensed cell that adds a name, number or date, drops a recent dated item, or is not between
30% and 90% of the original length.

Order of application within one cycle: updates (with their redactions), then condensed cells, then rewordings;
correlations after all updates.

## Cyber forces (owner decision, 2026-12-05)

The `Cyber forces` tab lists state cyber ORGANISATIONS: a military cyber command, service or branch, or an intelligence
agency with a publicly documented cyber-operations mission. It exists so that a country with a cyber force but no
publicly attributed group is still visible. It is not a list of threat groups, and having a force is never an
attribution: a country gets a group row only when a source ties observed activity to it.

Base file `data/cyber_forces.json`; a refresh cycle writes `data/add_<stamp>_forces.json`, a JSON array. An entry with
the same `country` and `unit` as an existing one replaces it; `{"country", "unit", "remove": "<why>"}` drops one.

| Key | Content |
|---|---|
| `country` | English name, spelled as the workbook's tabs spell it. |
| `unit` | Current official English name. Renames and predecessors go in `summary`. |
| `native_name` | Name in the local language or script, or "". |
| `parent` | Ministry, armed service or agency it sits under. |
| `kind` | `Military`, `Intelligence` or `Civilian agency`. |
| `established` | Year, or "". |
| `mandate` | `Offensive declared` only if the government itself says the unit conducts or may conduct offensive cyber operations; `Defensive (stated)`; otherwise `Not stated`. |
| `summary` | One or two sentences: what it is and what is publicly stated about its role. A threat group may be mentioned only with who attributed it (a government or a named vendor). |
| `links` | One to three URLs that were fetched and that name the unit. Official sites first. |
| `verified` | `false` if no fetched page other than a list or encyclopedia supports the entry; the tab then marks it "(unverified)". |

At most three units per country (five for the largest): the main military one, and the main intelligence one.

## Owner decisions on single rows

- **PLATINUM stays filed under Singapore** (owner, 2026-12-26), as in the original sheet. Sponsor stays "Not publicly
  identified" and confidence Medium unless a source names a state. No pass moves the row to another country tab or to
  Unattributed.
- **APT30 and HenBox are listed** (owner, 2026-12-26; `data/add_owner.json`). A review removed them on 2026-12-05 by
  mistake. HenBox is a malware family that only the CFR tracker files as an actor; the row says so.
- **A designation that one vendor alone has published is listed** (owner, 2026-12-28), on that vendor's report as
  its single source: Anthropic's GTG groups, Proofpoint's TA and UNK names, Mandiant's UNC and APT numbers, Microsoft's
  Storm and weather names and the like. No pass removes, merges away or holds back such a row for having one source.
  Confidence still follows the evidence rule above.
