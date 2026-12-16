# PR / Issue Body Template — WebRAT / DoubleCheat & SpooferMax Detection Rules

## Summary

Adds/updates defensive detections for **WebRAT / Web_RAT ("Opus")** malware distributed in two bundles: the fake game-cheat loader (`Double.exe` → `DoubleLoader.exe` decoy + `SystemSettings.exe` UPX-packed Rust implant) and the RobRun-branded `SpooferMax.exe` bundle (RobRun AutoIt binder → HWID-spoofer companion + encrypted stage-1 `SystemSettings.exe` → UPX-packed WebRAT/Opus implant).

## Why

Controlled replay of the DoubleCheat bundle in an isolated Windows VM confirmed:

- C2/bootstrap domains: **`fsbrf.org`** (141.133.204.75) and **`cazar.cc`** (104.21.11.52 / 172.67.165.44), using DoH (`salat/2.0`) → QUIC/HTTP3 → TLS 1.3 fallback.
- HTTP bootstrap `POST /sal/` to `fsbrf.org` with JSON body; runtime config delivered with Defender-exclusion PowerShell script.
- TLS leaf certificate for `fsbrf.org`: **CN `webrat.to`**, SANs `fsbrf.org`, `webrat.to`, `wrapi.org`.
- Persistence: self-copy to `%LOCALAPPDATA%\Microsoft\SecurityHealthService.exe` and SYSTEM scheduled task `\SecurityHealthService` (boot + 3-minute repetition for 30 days).
- SYSTEM PowerShell adds Defender exclusions for Windows, Program Files, Program Files (x86), and systemprofile AppData.

Static analysis of the SpooferMax bundle confirmed:

- Outer AutoIt `AU3!EA06` binder (`SpooferMax.exe`) drops a RobRun HWID-spoofer companion (`SpooferMax_payload.exe`, PyInstaller/Tkinter) and an encrypted stage-1 `SystemSettings.exe`.
- The stage-1 loader decrypts `.data`/`.rdata` with a 32-byte key, then AES-256-CBC + LZNT1 decrypts an inner UPX-packed x64 PE that statically unpacks to a 6,496,256-byte WebRAT/Opus implant (different build, same core markers as the DoubleCheat implant).
- No dynamic replay was performed for SpooferMax; C2 network indicators from the DoubleCheat replay are not assumed specific to the SpooferMax build.

## Indicators

**File SHA-256**

- `309afce7f67185255f2a17842dbda681a1ed74311718faf2a00cce1dde3f0bfa` — `Double.exe`
- `0dc05b711b88fa5b34388cf66f2e1b092f319cf639dad28e9c14c78b71656b2d` — `DoubleLoader.exe`
- `c52b525e8930e74eb52806e3f3e7fd72b12095f3e00fcbad1da7f8516e8b59c6` — `SystemSettings.exe` / masquerade copies (DoubleCheat)
- `187ba549c946065376ac753b08c31c26d0dd33346752751648eeee4897e43125` — unpacked implant (DoubleCheat)
- `983704918fbd2d2ea451f37a117a452fd3215ef872679dcb19dd68b3377d5843` — `SpooferMax.exe` outer RobRun binder
- `166dabbc59e586252c000a83ff42ebb4766f8f99a4d4f9eba51065f2cff073df` — SpooferMax embedded `SystemSettings.exe` stage-1 loader
- `63026f50ea380f4b093448730a2b85fcbc1409c75bb2b48a76ed7b82c596e232` — companion RobRun spoofer (`SpooferMax_payload.exe`)
- `8e2235ebcdfabd82e1ff70ca78a81204b830cac0aeba91c3563905a717336814` — SpooferMax inner UPX-packed payload
- `7b19141f3546b4f25916e5b52dce7b36e739ce68e0756afbe7248c3b514c6baa` — SpooferMax unpacked WebRAT/Opus implant

**Network (DoubleCheat runtime replay; not yet validated for SpooferMax)**

- `fsbrf.org`, `141.133.204.75`
- `cazar.cc`, `104.21.11.52`, `172.67.165.44`
- `webrat.to`, `wrapi.org` (TLS cert CN/SAN)
- DoH: `1.1.1.1`, `8.8.8.8`, `8.8.4.4`, `dns.google`; `User-Agent: salat/2.0`; `Accept: application/dns-json`
- HTTP: `POST /sal/` (Host `fsbrf.org`)

**Persistence (DoubleCheat replay)**

- Scheduled task `\SecurityHealthService` (SYSTEM) → `%LOCALAPPDATA%\Microsoft\SecurityHealthService.exe`
- Copies: `%LOCALAPPDATA%\Temp\dasHost.exe`, `%LOCALAPPDATA%\VirtualStore\SecurityHealthSystray.exe`

## Rules Added

- YARA: `DoubleLoader_Outer_AutoIt_Binder_v1`, `Opus_Implant_SystemSettings_UPX_Packed_v1`, `Opus_Implant_SystemSettings_Unpacked_v1`, `Opus_Implant_Runtime_Memory_v1`, `WebRAT_Panel_Infrastructure_Strings_v1`
- Generic YARA sibling rules covering both bundles: `WebRAT_AutoIt_AU3EA06_Binder_Generic_v1`, `WebRAT_Opus_UPX_Packed_Generic_v1`, `WebRAT_Opus_Implant_Generic_v1`
- Suricata-style hunting rules (HTTP/TLS/QUIC/DoH) — hunting-only, validate FPs before deployment.

## Notes

- No malware binaries/raw dumps included; only rules, hashes, and sanitized indicators.
- Community-supplied WebRAT mirrors/onion/Telegram entries are marked unverified; only `webrat.to`/`wrapi.org` are independently corroborated by the TLS certificate.
- SpooferMax was analyzed statically only; build usernames/paths were redacted.
- Rules should be tested against local false-positive baselines before enforcement.
