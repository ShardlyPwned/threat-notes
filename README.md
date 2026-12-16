# Malware analysis notes

Private notes, indicators, and detection rules for samples analyzed locally. No malware samples or raw dumps are stored here.

## Cases

- [DoubleCheat / WebRAT (Opus)](cases/doublecheat-webrat.md): AutoIt dropper with a fake cheat GUI and a UPX-packed WebRAT/Opus implant. VM replay confirmed C2, persistence, and Defender tampering.
- [SpooferMax / RobRun / WebRAT (Opus)](cases/spoofermax-webrat.md): RobRun AutoIt binder with an HWID spoofer companion and an encrypted stage-1 loader that decrypts to a WebRAT/Opus implant. Static analysis only.

## Files

- `iocs.json`: hashes and indicators for both cases
- `rules/opus_implant.yar`: YARA rules for both bundles and family indicators
- `rules/suricata_opus.rules`: network hunting rules from the DoubleCheat VM replay

Validate hunting rules locally before deploying.
