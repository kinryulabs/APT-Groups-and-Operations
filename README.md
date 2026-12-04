# APT Groups and Operations V2

A reference for nation-state APT groups and their campaigns. It maps the names different vendors use for the same
group, and records each group's country, sponsor, operations, tools and sources.

It is a rebuild of Florian Roth's [APT Groups and Operations](https://apt.threattracking.com) sheet, maintained by
Kinryu Labs and updated every two weeks.

**[Open the sheet](https://docs.google.com/spreadsheets/d/1zdtEE5aSoYZaEHVqmhwVpBo_MUDh-wZ15QC_brWqcr4/)** ·
[Excel](APT_Groups_and_Operations_V2.xlsx) · [JSON](export/actors.json) · [Changelog](CHANGELOG.md)

## How to use it

Go to the Index tab, press Ctrl+F, type any name. Click the result to open the row.

- One tab per country. Groups sit under the country they work for, not the one they attack.
- `Unattributed`: nobody knows whose they are.
- `Offensive vendors`: zero-day and spyware companies, from [xorl's list](https://xorl.wordpress.com/offensive-security-private-companies-inventory/).
- `Private sector`: spyware vendors, hack-for-hire firms and exploit brokers, with their home country.
- `Hacktivists` and `eCrime`: there for name lookups. The focus is state actors.

## Confidence

It says how many sources back the attribution, not whether it is true.

- **Confirmed**: a government named them. Any government; the row says which. Accused, not proven.
- **High**: several vendors agree.
- **Medium**: partly backed up.
- **Low**: one source, or disputed.

## Before you rely on it

Attribution is messy. Vendors disagree, groups share tools, and some rows are just a name from a vendor's catalogue.
Two names in one row means the clusters overlap, not that they are identical. Anything marked `(unverified)` is a
lead, not a fact. Check the linked sources.

## For scripts

```
https://raw.githubusercontent.com/kinryulabs/APT-Groups-and-Operations/main/export/actors.json
```

To rebuild the workbook: `pip install openpyxl`, then `python scripts/apt.py build`.

## Corrections

Email contact@kinryu.sh with the row, what is wrong, and a link. Any language.

## Credits

V2 by Kinryu Labs. The original was built by Florian Roth (@cyb3rops) and the contributors listed in the sheet's
README tab. License: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), same as the original.
