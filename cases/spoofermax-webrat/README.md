# SpooferMax / RobRun — WebRAT (Opus) Bundle

Static analysis of a RobRun-branded AutoIt `AU3!EA06` bundle that delivers a companion HWID spoofer and an encrypted stage-1 loader whose inner payload is a **WebRAT / Web_RAT ("Opus")** stealer-RAT implant.

> **No malware samples are included in this repository.** This case contains only a sanitized report, redacted hashes/indicators, and detection rules. `SpooferMax.exe` and its extracted payloads were never executed on the analysis host or in a VM.

## TL;DR

- **Outer file:** `SpooferMax.exe` (16,653,312 B, SHA-256 `983704918fbd2d2ea451f37a117a452fd3215ef872679dcb19dd68b3377d5843`) — x86 PE32 AutoIt v3 `AU3!EA06` binder, `requireAdministrator`, `ROBRUN_ICON`, drops two PEs into a build-user `Desktop\source_code` directory and launches both hidden/elevated.
- **Embedded payload 1:** `SystemSettings.exe` (2,654,112 B, SHA-256 `166dabbc59e586252c000a83ff42ebb4766f8f99a4d4f9eba51065f2cff073df`) — x64 stage-1 loader stub that decrypts `.data`/`.rdata`, then AES-256-CBC + LZNT1 decrypts an inner UPX-packed x64 PE (2,406,400 B, SHA-256 `8e2235ebcdfabd82e1ff70ca78a81204b830cac0aeba91c3563905a717336814`).
- **Final implant:** static UPX unpack yields a 6,496,256-byte **WebRAT / Web_RAT ("Opus")** implant (SHA-256 `7b19141f3546b4f25916e5b52dce7b36e739ce68e0756afbe7248c3b514c6baa`) containing `opus-runscript`, `opus-installscript`, `OpusUpdate`, `OpusSvc`, `salat/2.0`, `X-HWID`, `X-Offset`, Discord/browser/wallet theft paths, and other Opus stealer-RAT markers. It is a different build from the DoubleCheat implant but the same family/archetype.
- **Embedded payload 2 (companion):** `SpooferMax.exe` itself is embedded (saved for analysis as `SpooferMax_payload.exe`, 13,012,906 B, SHA-256 `63026f50ea380f4b093448730a2b85fcbc1409c75bb2b48a76ed7b82c596e232`) — a PyInstaller/Python 3.15 Tkinter **"RobRun Spoofer"** HWID-spoofing GUI. It contains no WebRAT/Opus markers and is not matched by the implant YARA rules.

## Files

| Path | Description |
|---|---|
| `REPORT.md` | Sanitized SpooferMax/RobRun analysis: binder, archive, stage-1 loader, AES/LZNT1/UPX chain, final WebRAT/Opus implant, companion spoofer, detection, limitations |
| `iocs.json` | Redacted SpooferMax-specific hashes, reverse-engineered chain metadata, YARA validation, open questions |
| `rules/opus_implant.yar` | Combined YARA rule set (shared with the DoubleCheat case); includes three generic rules validated on both bundles |
| `PR_BODY.md` | Reusable PR/issue description for the generic cross-bundle detections |

Related case: [`cases/doublecheat-webrat/`](../doublecheat-webrat/README.md) contains the DoubleCheat runtime replay, network indicators, and persistence findings.

## Quick Detection

### YARA

```bash
yara -r rules/opus_implant.yar /path/to/suspicious/files
```

Key rules:

- `WebRAT_AutoIt_AU3EA06_Binder_Generic_v1` — matches both `Double.exe` and `SpooferMax.exe`.
- `WebRAT_Opus_UPX_Packed_Generic_v1` — matches both UPX-packed WebRAT/Opus stages.
- `WebRAT_Opus_Implant_Generic_v1` — matches both unpacked WebRAT/Opus implants.
- `Opus_Implant_SystemSettings_UPX_Packed_v1`, `Opus_Implant_SystemSettings_Unpacked_v1` — family-specific rules (also matched by the SpooferMax inner stages).

The encrypted stage-1 `SystemSettings.exe` stub and the RobRun spoofer companion are negative controls for the implant rules; the binder rule matches the outer AutoIt file.

### Host / file hunting

- AutoIt `AU3!EA06` binders with `ROBRUN_ICON` that create `Desktop\source_code` and drop `SystemSettings.exe` + `SpooferMax.exe`.
- Stage-1 `SystemSettings.exe` (~2.65 MB, x64, high-entropy `.data`, masquerading as Logitech `ctfmon.exe` / `System Tray Host`, manifest `Client.EWYBRMRC.Host`).
- Inner UPX stage `8e2235eb…` and unpacked WebRAT implant `7b19141f…`.
- Companion `SpooferMax.exe` (PyInstaller/Tkinter "RobRun Spoofer") with HWID-spoofing strings (`DISK SERIAL`, `MAC ADDRESS`, `SMBIOS UUID`, `BIOS SERIAL`, `VOLUME ID`, `RAM SERIAL`).

### Network caveat

No dynamic replay was performed for `SpooferMax.exe`. The runtime network indicators observed for the DoubleCheat bundle (`fsbrf.org`, `cazar.cc`, `POST /sal/`, TLS certificate CN `webrat.to`) are WebRAT family context but were not dynamically confirmed for this build.

## Safety

If you believe this bundle was executed on a Windows host: disconnect the host, treat credentials and crypto wallets as compromised, preserve logs/artifacts for investigation, remove the dropped `SystemSettings.exe`/`SpooferMax.exe` files and any related persistence, and rebuild/reimage as appropriate. See the DoubleCheat case for the WebRAT/Opus persistence and Defender-exclusion remediation checklist.
