# Native-language research brief (shared part)

You are improving a threat-actor cross-reference workbook focused on STATE-SPONSORED activity, using sources
in a language other than English. The owner's observation: the best reporting on an APT usually comes from
its adversaries, in their own language. Today is 2026-11-27.

Read /home/potato/projects/apt_excel/data/SPEC.md first, including the "Round 2 addendum" and the final section
"Confidence is symmetric", and follow the schema, link and honesty rules exactly.

- Search in the native language (your web search tool accepts it) and read native pages. Fetch vendor,
  CERT and government sites directly. Write output in English; keep native-script group names in `other_names`.
- Check every name against /home/potato/projects/apt_excel/data/existing_names.txt and
  `/home/potato/projects/apt_excel/.venv/bin/python /home/potato/projects/apt_excel/scripts/apt.py find "<name>"`.
  Existing row lacking the native vendor's name or a 2025-2026 development -> an update. No row -> a new row.
- Priorities: (1) the native vendors' and agencies' own naming schemes, mapped to existing rows (aliases);
  (2) state-nexus actors they track that have no row; (3) dated 2025-2026 developments with links;
  (4) official government attributions (statements, indictments, sanctions, wanted notices, court cases).
- Focus: state units, contractors, state-aligned espionage, state-run hacktivist fronts, spyware vendors,
  unknown-sponsor espionage. No eCrime, no independent hacktivists (mention in the final report only).
- Do not fill in a country no source states. Name the claimant in sponsor/summary; note disputes.
- Search engines other than your own tool mostly return captchas from this machine; do not try to get
  around a captcha. Budget about 35 web searches.
- Output: new rows -> data/add_<tag>.json ; updates -> data/add_<tag>_updates.json (tag given below), both under
  /home/potato/projects/apt_excel/. Then run
  `/home/potato/projects/apt_excel/.venv/bin/python /home/potato/projects/apt_excel/scripts/apt.py validate <both files>`
  and fix what it reports ("possible duplicate" = check; if it is the same actor, make it an update).
- Final report: counts, the naming-scheme mappings you compiled, sites you could not reach, anything doubtful.
