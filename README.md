# threat-notes

Reverse-engineering notes on malware and game cheats, with IOCs and detection
rules.

| Case | Type | Family | Analysis | Notes |
|---|---|---|---|---|
| DoubleCheat | malware | WebRAT (Opus) | VM replay | [doublecheat](malware/webrat/doublecheat/) |
| SpooferMax / RobRun | malware | WebRAT (Opus) | static | [spoofermax](malware/webrat/spoofermax/) |

Rules:

- [opus_implant.yar](malware/webrat/rules/opus_implant.yar): WebRAT/Opus YARA
- [suricata_opus.rules](malware/webrat/rules/suricata_opus.rules): Suricata leads

## Layout

`<type>/<family>/<case>/`, or `<type>/<case>/` when a case stands alone:

```text
malware/
  webrat/
    doublecheat/
      notes.md
      iocs.json
    spoofermax/
      notes.md
      iocs.json
    rules/
      opus_implant.yar
      suricata_opus.rules
cheat/
  vape4.1/
```

Each case folder holds `notes.md` and `iocs.json`. A `rules/` directory sits in
the closest folder that covers its cases: family level for shared rules, case
level otherwise.
