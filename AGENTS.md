# Agent rules

If you are contributing with AI, read these rules first:

- Read the target family files, `iocs.json`, and rules before editing.
- Keep text short and factual. No filler, marketing tone, emojis, or em/en dashes.
- Preserve technical details: hashes, paths, RVAs, indicators, caveats, and validation status.
- Organize by malware family: `<family>/` with notes, `iocs.json`, and `rules/`.
- Never add samples, raw dumps, pcaps, tokens, credentials, build usernames, or personal data.
- Only keep indicators that are observed, corroborated, or clearly marked as unverified.
- Validate `iocs.json` and compile changed YARA rules before committing.
- Do not run samples or open PRs automatically.
- Keep changes minimal; update notes, IOCs, and rules together.
