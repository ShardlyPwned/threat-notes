# Malware analysis

## Families

### [webrat](webrat/)

WebRAT / Web_RAT (Opus) stealer-RAT.

- [DoubleCheat](webrat/doublecheat.md): AutoIt dropper, fake cheat GUI, UPX-packed WebRAT/Opus implant. VM replay confirmed C2, persistence, and Defender tampering.
- [SpooferMax / RobRun](webrat/spoofermax.md): RobRun AutoIt binder, HWID spoofer companion, encrypted stage-1 loader decrypting to a WebRAT/Opus implant. Static analysis only.
- [Indicators](webrat/iocs.json)
- [YARA rules](webrat/rules/opus_implant.yar)
- [Suricata leads](webrat/rules/suricata_opus.rules)

## Layout

Each malware family has its own directory:

```text
webrat/
  doublecheat.md
  spoofermax.md
  iocs.json
  rules/
```
