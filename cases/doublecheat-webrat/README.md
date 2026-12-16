# DoubleCheat / WebRAT (Opus) — Defensive Analysis & Detection Rules

This repository contains defensive analysis and detection material for the malware package commonly distributed as **DoubleCheat / DoubleLoaderV2** and identified in the **WebRAT / Web_RAT ("Opus")** family.

> **No malware samples are included in this repository.** Do not download or run samples from untrusted sources. This repository contains only a sanitized report, redacted IOCs, hashes, and detection rules.

## TL;DR

`Double.exe` is an AutoIt-compiled dropper that hides a fake PySide6 "cheat" GUI (`DoubleLoader.exe`) alongside the real payload, `SystemSettings.exe` — a UPX-packed Rust steal-and-control implant. Dynamic replay in an isolated VM confirmed that the implant:

- resolves `fsbrf.org` and `cazar.cc` via DoH and connects over QUIC/HTTP3 then TLS 1.3;
- sends a bootstrap `POST /sal/` request and receives a config record;
- copies itself to `%LOCALAPPDATA%\Microsoft\SecurityHealthService.exe`;
- creates a SYSTEM scheduled task named `SecurityHealthService` (boot trigger + 3-minute repetition for 30 days);
- runs PowerShell as SYSTEM to add Windows Defender exclusions for Windows, Program Files, Program Files (x86), and systemprofile AppData folders;
- supports credential/browser/crypto-wallet theft, token/session abuse, screen/camera/input capture, remote commands, and self-update.

The TLS leaf certificate served for `fsbrf.org` has **Subject `CN=webrat.to`** and SANs **`fsbrf.org`, `webrat.to`, `wrapi.org`**, corroborating the WebRAT/Web_RAT family identification.

## Files

| Path | Description |
|---|---|
| `REPORT.md` | Sanitized public report: classification, behavior, runtime protocol, persistence, detection, mitigation |
| `iocs.json` | Redacted machine-readable IOC bundle |
| `rules/opus_implant.yar` | YARA rules for the installer/dropper, packed/unpacked implant, runtime memory, and WebRAT infrastructure strings |
| `rules/suricata_opus.rules` | Suricata-style hunting leads (network detection; validate before deployment) |
| `PR_BODY.md` | Reusable issue/PR description for security projects |

## Quick Detection

### YARA

```bash
yara -r rules/opus_implant.yar /path/to/suspicious/files
```

Rules include:
- `DoubleLoader_Outer_AutoIt_Binder_v1`
- `PyInstaller_PySide6_DoubleLoader_v1`
- `Opus_Implant_SystemSettings_UPX_Packed_v1`
- `Opus_Implant_SystemSettings_Unpacked_v1`
- `Opus_Implant_Runtime_Memory_v1`
- `WebRAT_Panel_Infrastructure_Strings_v1`

### High-value host indicators

- Scheduled task `\SecurityHealthService` (SYSTEM) running `%LOCALAPPDATA%\Microsoft\SecurityHealthService.exe` (SHA-256 `c52b525e…`).
- Identical copies named `%LOCALAPPDATA%\Temp\dasHost.exe` or `%LOCALAPPDATA%\VirtualStore\SecurityHealthSystray.exe`.
- Files in `%TEMP%` named `DoubleLoader.exe` / `SystemSettings.exe`.
- Defender exclusions added for Windows, Program Files, Program Files (x86), or systemprofile AppData Local/Roaming.
- SYSTEM PowerShell executing `Add-MpPreference -ExclusionPath`.

### High-value network indicators

- TLS/QUIC SNI: `fsbrf.org`, `cazar.cc`
- IP: `141.133.204.75` (use with SNI/context)
- HTTP (if decrypted/reterminated): `POST /sal/` with Host `fsbrf.org` and `Content-Type: application/json`
- DoH JSON requests with `User-Agent: salat/2.0` / `Accept: application/dns-json` to `1.1.1.1`, `8.8.8.8`, `8.8.4.4`, `dns.google`
- Certificate CN/SAN: `webrat.to`, `wrapi.org`

## Notes on Unverified Context

Community-supplied WebRAT mirrors/onion/Telegram entries are included in the IOC/rules as **unverified context**. Only `webrat.to` and `wrapi.org` are independently corroborated here by the recovered TLS certificate. Do not block shared DoH/CDN infrastructure (`1.1.1.1`, `8.8.8.8`, `8.8.4.4`, `dns.google`) globally without context.

## Safety & Disclosure

- This is defensive material, not an endorsement of any person or group.
- No personal attribution identifiers are included.
- If you believe you are infected: disconnect the machine, treat credentials and crypto wallets as compromised, rotate secrets from a clean device, remove the persistence items described in `REPORT.md`, and rebuild/reimage as appropriate.
- Validate hunting rules in your own environment before enforcing blocks or automated actions.
