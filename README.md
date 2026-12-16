# Malware analysis notes

Private notes, hashes, and detection rules for analyzed malware. No samples or raw dumps are stored here.

## Families

### [webrat](webrat/)

WebRAT / Web_RAT (Opus) stealer-RAT bundles.

- [DoubleCheat](webrat/doublecheat.md): AutoIt dropper with a fake cheat GUI and a UPX-packed WebRAT/Opus implant. VM replay confirmed C2, persistence, and Defender tampering.
- [SpooferMax / RobRun](webrat/spoofermax.md): RobRun AutoIt binder with an HWID spoofer companion and an encrypted stage-1 loader that decrypts to a WebRAT/Opus implant. Static analysis only.
- [Indicators](webrat/iocs.json)
- [YARA rules](webrat/rules/opus_implant.yar)
- [Suricata leads](webrat/rules/suricata_opus.rules)

## Layout

Each malware family gets its own directory:

```text
webrat/
  doublecheat.md
  spoofermax.md
  iocs.json
  rules/
```

Add another family as a sibling directory with its notes, IOCs, and rules.

Validate hunting rules locally before deploying.
