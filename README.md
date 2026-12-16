# Malware Reverse-Engineering Notes (Private)

Private collection of defensive malware analyses, sanitized IOCs, detection rules (YARA/Suricata), cleanup guidance, and disclosure/PR drafts.

No malware samples, raw memory dumps, live credentials, or personal attribution identifiers are stored here.

## Cases

| Case | Date | Summary | Files |
|---|---|---|---|
| [DoubleCheat / WebRAT (Opus)](cases/doublecheat-webrat/README.md) | 2026-12-16 | AutoIt binder drops a fake cheat UI and a UPX-packed WebRAT/Opus stealer-RAT; runtime replay confirmed C2/bootstrap, TLS certificate `webrat.to`, Defender exclusion tampering, and SYSTEM scheduled-task persistence. | [Report](cases/doublecheat-webrat/REPORT.md), [IOCs](cases/doublecheat-webrat/iocs.json), [YARA](cases/doublecheat-webrat/rules/opus_implant.yar), [Suricata leads](cases/doublecheat-webrat/rules/suricata_opus.rules), [PR body](cases/doublecheat-webrat/PR_BODY.md) |
| [SpooferMax / RobRun — WebRAT (Opus)](cases/spoofermax-webrat/README.md) | 2026-12-16 | RobRun-branded AutoIt binder drops an HWID-spoofer companion and an encrypted stage-1 `SystemSettings.exe` loader that statically decrypts/unpacks (AES-256-CBC + LZNT1 + UPX) to a WebRAT/Opus implant; generic YARA sibling rules cover both bundles. | [Report](cases/spoofermax-webrat/REPORT.md), [IOCs](cases/spoofermax-webrat/iocs.json), [YARA](cases/spoofermax-webrat/rules/opus_implant.yar), [PR body](cases/spoofermax-webrat/PR_BODY.md) |

## Repository layout

```text
cases/
  <case-slug>/
    README.md          # case summary, quick detection, safety notes
    REPORT.md          # sanitized public-style analysis writeup
    iocs.json          # redacted machine-readable IOCs/evidence summary
    PR_BODY.md         # reusable PR/issue description
    rules/
      *.yar            # validated YARA rules
      *.rules          # Suricata-style hunting leads
PR_GUIDE.md            # how to upstream rules / open PRs safely
```

## Adding another case

1. Create `cases/<case-slug>/`.
2. Keep samples/dumps/pcaps in a private evidence store outside Git; commit only hashes, sanitized IOCs, rules, and writeups.
3. Redact private keys/tokens, usernames, hostnames, personal attribution identifiers, and unrelated operator data.
4. Validate YARA rules (`python3 -c 'import yara; yara.compile(filepath="...")'` or `yara`) and mark unverified indicators clearly.
5. Update the case table in this README.

See [`PR_GUIDE.md`](PR_GUIDE.md) for upstreaming rules.
