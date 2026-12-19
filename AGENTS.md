# Agent rules

If you are contributing with AI, read these rules first:

- Read the target case files, `iocs.json`, and rules before editing.
- Keep text short and factual. No filler, marketing tone, emojis, or em/en dashes.
- Preserve technical details: hashes, paths, RVAs, indicators, caveats, and validation status.
- Organize by type, then family, then case: `malware/webrat/doublecheat/`, `cheat/vape4.1/`. A case groups one sample set with `notes.md` and `iocs.json`.
- Put `rules/` in the closest directory that covers the cases: family level for shared rules, case level otherwise.
- Never add samples, raw dumps, pcaps, tokens, credentials, build usernames, or personal data.
- Only keep indicators that are observed, corroborated, or clearly marked as unverified.
- Validate `iocs.json` and compile changed YARA rules before committing.
- Do not run samples or open PRs automatically.
- Keep changes minimal; update notes, IOCs, and rules together.
