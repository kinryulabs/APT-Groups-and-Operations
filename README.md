# APT Groups and Operations V2

A reference for nation-state APT groups and their campaigns. It maps the names different vendors use for the same
group, and records each group's country, sponsor, operations, tools and sources.

It is a rebuild of Florian Roth's [APT Groups and Operations](https://apt.threattracking.com) sheet, maintained by
Kinryu Labs and updated every two weeks.

**[Open the sheet](https://docs.google.com/spreadsheets/d/1zdtEE5aSoYZaEHVqmhwVpBo_MUDh-wZ15QC_brWqcr4/)** ·
[Excel](APT_Groups_and_Operations_V2.xlsx) · [JSON](export/actors.json) · [Changelog](CHANGELOG.md)

The sheet's page, with a map, a graph of the links between groups and a search by any name, is at
**[kinryu.sh/apt](https://kinryu.sh/apt/)**.

## How to use it

The Index tab has one line for every name and alias, A to Z. Press Ctrl+F, type any name, and click it to open
the group's row. The Index also says which vendor uses the name.

- One tab per country. A group sits under the country it is attributed to, not the one it attacks.
- `Unattributed`: no country established.
- `Cyber forces`: each country's military and intelligence cyber organisations, with sources. A cyber force is not
  an attribution: a country gets its own tab only when a source ties a group to it.
- `Offensive vendors`: [xorl's inventory](https://xorl.wordpress.com/offensive-security-private-companies-inventory/) of zero-day and spyware companies: name, country, status.
- `Private sector`: full rows for the spyware vendors, hack-for-hire firms and exploit brokers with public reporting.
- `Hacktivists` and `eCrime`: there for name lookups. The focus is state actors.

## Columns

Every actor tab has the same columns, in four blocks. The header colour changes with the block.

| Block | Columns |
|---|---|
| Who | Common name, type, sponsor or unit, attribution confidence, status, first seen, last seen |
| What | Summary, latest news, target sectors, target regions, tools, modus operandi, operations, overlaps |
| Names | One column per vendor (Microsoft, CrowdStrike, Mandiant, Google GTIG, Unit 42, Secureworks, Proofpoint, Kaspersky, ESET, Symantec, Trend Micro, Recorded Future, Talos), other names, MITRE ATT&CK group |
| Reference | Curation notes, source links, date the row last changed, row in the original sheet |

Rows have a fixed height. Click a cell to read all of it.

## Confidence

It says how many sources back the attribution, not whether it is true.

- **Confirmed**: a government named them. Any government; the row says which. Accused, not proven.
- **High**: several vendors agree.
- **Medium**: partly backed up.
- **Low**: one source, or disputed.
- **Not attributed**: no country established.

Status: `Active` means reported on since 2024, `Dormant` 2021-2023, `Historic` older or disbanded.

## Before you rely on it

Attribution is messy. Vendors disagree, groups share tools, and some rows are just a name from a vendor's catalogue.
Two names in one row means the clusters overlap, not that they are identical. Anything marked `(unverified)` is a
lead, not a fact. Check the linked sources.

## For scripts

```
https://raw.githubusercontent.com/kinryulabs/APT-Groups-and-Operations/main/export/actors.json
```

To rebuild the workbook:

```
python3 -m venv .venv && .venv/bin/pip install openpyxl
.venv/bin/python scripts/apt.py build
```

## How it is updated

An unattended pipeline runs every two weeks. In each run it:

- reads what vendors and governments published since the last run and adds dated, sourced items to the rows they concern;
- re-checks a rotating set of existing rows for anything newer;
- correlates rows: where a source states two names are the same actor the rows are merged, and where a source links
  two actors the link is recorded on both rows;
- withdraws statements that no source supports, and condenses "Latest" cells that have grown too long to scan;
- has a second, independent session re-read the source of every change before anything is published.

The rules it works to are in [data/SPEC.md](data/SPEC.md).

## Corrections

Open an issue on this repository, or email contact@kinryu.sh, with the row, what is wrong, and a link. Any language.

## Credits

V2 by Kinryu Labs. The original was built by Florian Roth (@cyb3rops) and the contributors listed in the sheet's
README tab. License: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), same as the original.
