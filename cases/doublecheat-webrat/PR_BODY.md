# PR / Issue Body Template — WebRAT / DoubleCheat Detection Rules

## Summary

Adds/updates defensive detections for **WebRAT / Web_RAT ("Opus")** malware distributed as a fake game-cheat loader (`Double.exe` → `DoubleLoader.exe` decoy + `SystemSettings.exe` UPX-packed Rust implant).

## Why

Controlled replay in an isolated Windows VM confirmed:

- C2/bootstrap domains: **`fsbrf.org`** (141.133.204.75) and **`cazar.cc`** (104.21.11.52 / 172.67.165.44), using DoH (`salat/2.0`) → QUIC/HTTP3 → TLS 1.3 fallback.
- HTTP bootstrap `POST /sal/` to `fsbrf.org` with JSON body; runtime config delivered with Defender-exclusion PowerShell script.
- TLS leaf certificate for `fsbrf.org`: **CN `webrat.to`**, SANs `fsbrf.org`, `webrat.to`, `wrapi.org`.
- Persistence: self-copy to `%LOCALAPPDATA%\Microsoft\SecurityHealthService.exe` and SYSTEM scheduled task `\SecurityHealthService` (boot + 3-minute repetition for 30 days).
- SYSTEM PowerShell adds Defender exclusions for Windows, Program Files, Program Files (x86), and systemprofile AppData.

## Indicators

**File SHA-256**

- `309afce7f67185255f2a17842dbda681a1ed74311718faf2a00cce1dde3f0bfa` — `Double.exe`
- `0dc05b711b88fa5b34388cf66f2e1b092f319cf639dad28e9c14c78b71656b2d` — `DoubleLoader.exe`
- `c52b525e8930e74eb52806e3f3e7fd72b12095f3e00fcbad1da7f8516e8b59c6` — `SystemSettings.exe` / masquerade copies
- `187ba549c946065376ac753b08c31c26d0dd33346752751648eeee4897e43125` — unpacked implant

**Network**

- `fsbrf.org`, `141.133.204.75`
- `cazar.cc`, `104.21.11.52`, `172.67.165.44`
- `webrat.to`, `wrapi.org` (TLS cert CN/SAN)
- DoH: `1.1.1.1`, `8.8.8.8`, `8.8.4.4`, `dns.google`; `User-Agent: salat/2.0`; `Accept: application/dns-json`
- HTTP: `POST /sal/` (Host `fsbrf.org`)

**Persistence**

- Scheduled task `\SecurityHealthService` (SYSTEM) → `%LOCALAPPDATA%\Microsoft\SecurityHealthService.exe`
- Copies: `%LOCALAPPDATA%\Temp\dasHost.exe`, `%LOCALAPPDATA%\VirtualStore\SecurityHealthSystray.exe`

## Rules Added

- YARA: `DoubleLoader_Outer_AutoIt_Binder_v1`, `Opus_Implant_SystemSettings_UPX_Packed_v1`, `Opus_Implant_SystemSettings_Unpacked_v1`, `Opus_Implant_Runtime_Memory_v1`, `WebRAT_Panel_Infrastructure_Strings_v1`
- Suricata-style hunting rules (HTTP/TLS/QUIC/DoH) — hunting-only, validate FPs before deployment.

## Notes

- No malware binaries/raw dumps included; only rules, hashes, and sanitized indicators.
- Community-supplied WebRAT mirrors/onion/Telegram entries are marked unverified; only `webrat.to`/`wrapi.org` are independently corroborated by the TLS certificate.
- Rules should be tested against local false-positive baselines before enforcement.
