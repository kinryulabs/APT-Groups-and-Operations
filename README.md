# APT Groups and Operations V2

Security vendors use different names for the same threat actors. This sheet maps the names to each other, says who is
believed to be behind each group and notes what it did recently.

V2 of Florian Roth's [APT Groups and Operations](https://apt.threattracking.com) sheet, rebuilt and kept current by
Kinryu Labs.

| | |
|---|---|
| Sheet | https://docs.google.com/spreadsheets/d/1zdtEE5aSoYZaEHVqmhwVpBo_MUDh-wZ15QC_brWqcr4/ |
| Excel | [`APT_Groups_and_Operations_V2.xlsx`](APT_Groups_and_Operations_V2.xlsx) |
| JSON | [`export/actors.json`](export/actors.json) |
| Content | 942 actors, 37 countries |
| Updates | Every two weeks, see [`CHANGELOG.md`](CHANGELOG.md) |

## Search

Open the Index tab and press Ctrl+F. Every name and alias is on one line; click the group name to jump to its row.

## Hints

- Each country has its own tab, biggest first
- A group is listed under the country it is attributed to, not the one it attacks
- `Unattributed` is used for groups with no attribution
- `Offensive vendors` lists zero-day and spyware companies (source: [xorl](https://xorl.wordpress.com/offensive-security-private-companies-inventory/))
- `Hacktivists` and `eCrime` are kept for name lookups; the focus is state-sponsored actors
- `Curation notes` says how V2 changed a row of the original sheet

## Confidence

How well the attribution is corroborated, not how likely it is to be true.

| Grade | Meaning |
|---|---|
| Confirmed | Named by a government (indictment, sanctions, advisory, official report). Any government counts and the row says which. Accused, not proven |
| High | Several vendors, independently |
| Medium | Partly corroborated |
| Low | Single source, or disputed |
| Not attributed | No country established |

## Disclaimer

Attribution is a very complex issue. This list maps together the findings of different vendors and is not a reliable
source on its own. Vendors disagree, and groups change their toolsets or share them with other groups. Information
published here may be wrong or quickly outdated. Check the linked sources.

## Known issues

- Two names in one row mean the clusters overlap, not that they are identical
- Umbrella terms (Lazarus, Winnti) have their own rows next to their sub-groups
- Some rows are thin: a vendor name and little else
- Items marked `(unverified)` could not be checked against a source
- Some links are dead, mostly old FireEye and Kaspersky URLs from the original
- Coverage is deepest for China, Russia, Iran and North Korea

## Machine access

```
# everything, one JSON array
https://raw.githubusercontent.com/kinryulabs/APT-Groups-and-Operations/main/export/actors.json

# one tab as CSV (replace Index with a tab name)
https://docs.google.com/spreadsheets/d/1zdtEE5aSoYZaEHVqmhwVpBo_MUDh-wZ15QC_brWqcr4/gviz/tq?tqx=out:csv&sheet=Index
```

## Build

```
python3 -m venv .venv && .venv/bin/pip install openpyxl
.venv/bin/python scripts/apt.py build
```

| Path | Content |
|---|---|
| `data/` | The rows, the reviewed corrections and the row format (`SPEC.md`) |
| `scripts/` | `build.py` writes the workbook, `fixups.py` holds merges and rules, `apt.py` is the tool (`find`, `show`, `lint`, `validate`) |
| `pipeline/`, `deploy/` | The fortnightly job (systemd timer) |
| `source/` | The original sheet and Microsoft's naming table |

## Corrections

Email contact@kinryu.sh with the row name, what is wrong and a link that supports the fix. Reports in languages other
than English are welcome.

## License

CC BY 4.0, same as the original. https://creativecommons.org/licenses/by/4.0/

## Contributors

V2: Kinryu Labs

Original sheet: Florian Roth (@cyb3rops), Pasquale Stirparo (@pstirparo), David Bizeul (@davidbizeul), Brian Bell,
Ziv Chang (@Gasgas4Ggyy), Joel Esler (@joelesler), Kristopher Bleich (@kc0iqx_bleich), Maite Moreno (@mmorenog),
Monnappa K A (@monnappa22), J. Capmany (@theweeZ), Paul Hutchinson (@AllAboutAPT), Boris Ivanov (@BlackCaesar1973),
Andre Gironda (@andregironda), Devon Ackerman (@aboutdfir), Carlos Fragoso (@cfragoso), Eyal Sela (@eyalsela),
Florian Egloff (@egflo), Ohad Zaidenberg (@ohad_mz), Gary Warner (@GarWarner), Efi Pecani (@Excited_Efi), and everyone
who left comments on cells.
