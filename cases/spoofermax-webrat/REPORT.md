# SpooferMax / RobRun — WebRAT / Web_RAT ("Opus") Cross-Bundle Analysis

**Generated:** 2026-12-16
**Classification:** Malware — trojan dropper, information stealer, remote-access implant
**Family:** WebRAT / Web_RAT ("Opus")
**Confidence:** High for WebRAT/Opus identity of the embedded `SystemSettings.exe` inner payload; static analysis only
**Handling:** Public defensive report; sanitized. No malware binaries, raw dumps, private keys/tokens, credentials, build usernames/paths, or personal attribution identifiers are included.

---

## 1. Executive Summary

`SpooferMax.exe` is a **RobRun-branded AutoIt v3 `AU3!EA06` binder** (16,653,312 bytes, SHA-256 `983704918fbd2d2ea451f37a117a452fd3215ef872679dcb19dd68b3377d5843`) with a `requireAdministrator` manifest and `ROBRUN_ICON` resource icon. Its RCDATA `SCRIPT` resource contains an AutoIt `FILE` archive that drops:

1. **`SystemSettings.exe`** — 2,654,112 bytes, SHA-256 `166dabbc59e586252c000a83ff42ebb4766f8f99a4d4f9eba51065f2cff073df` — an encrypted x64 stage-1 loader that decrypts to a UPX-packed WebRAT/Opus payload.
2. **`SpooferMax.exe`** (saved for analysis as `SpooferMax_payload.exe`) — 13,012,906 bytes, SHA-256 `63026f50ea380f4b093448730a2b85fcbc1409c75bb2b48a76ed7b82c596e232` — a PyInstaller/Tkinter **RobRun HWID-spoofer** companion.

The AutoIt script creates a build-user `Desktop\source_code` directory (build paths/usernames redacted), writes both files there with overwrite flag 1, and launches both hidden/elevated via `ShellExecute` (`runas`, `@SW_HIDE`), then opens the directory.

Static reversal of the stage-1 `SystemSettings.exe` loader shows an AES-256-CBC + LZNT1 payload pipeline that yields a UPX-packed x64 PE, which statically unpacks to a 6,496,256-byte **WebRAT / Web_RAT ("Opus")** implant (SHA-256 `7b19141f3546b4f25916e5b52dce7b36e739ce68e0756afbe7248c3b514c6baa`). It shares the core WebRAT/Opus markers and stealer-RAT behavior with the DoubleCheat implant but is a distinct build.

**Verdict:** `SpooferMax.exe` is a second **WebRAT / Web_RAT ("Opus")** malware bundle. Its RobRun spoofer companion is a separate tool, not the WebRAT implant. No sample or extracted component was executed during this analysis.

---

## 2. Artifact and Hash Table

| Artifact | Role | Size (bytes) | SHA-256 | Notes |
|---|---|---:|---|---|
| `SpooferMax.exe` (outer) | RobRun AutoIt AU3!EA06 binder | 16,653,312 | `983704918fbd2d2ea451f37a117a452fd3215ef872679dcb19dd68b3377d5843` | PE32 x86 GUI, 6 sections, entry RVA `0x20fab`, `requireAdministrator`, `ROBRUN_ICON` |
| RCDATA `SCRIPT` resource | AutoIt AU3!EA06 FILE archive | 15,673,068 | `b02603e229a6a92ecd7eef78819d9f5a7c0c169e17c3f89e325c7da525c7f484` | RVA `0xed860`, file offset `0xe7460` |
| AutoIt token stream | Decompressed loader script | 18,075 | `0ea9acecd9d20ef18b34e3f247e70d19b566b167c189414c32bef835d3fa57b0` | Reconstructed script behavior in §3 |
| `SystemSettings.exe` (embedded) | Encrypted stage-1 loader stub | 2,654,112 | `166dabbc59e586252c000a83ff42ebb4766f8f99a4d4f9eba51065f2cff073df` | PE32+ x64 GUI, entry `0x140001010` |
| `SpooferMax_payload.exe` | Embedded RobRun HWID-spoofer companion | 13,012,906 | `63026f50ea380f4b093448730a2b85fcbc1409c75bb2b48a76ed7b82c596e232` | PyInstaller/Python 3.15 Tkinter app |
| `SpooferMax_SystemSettings_unpacked.exe` | Inner payload after AES-256-CBC + LZNT1 decryption | 2,406,400 | `8e2235ebcdfabd82e1ff70ca78a81204b830cac0aeba91c3563905a717336814` | PE32+ x64 GUI, UPX0/UPX1/UPX2 packing |
| `SpooferMax_SystemSettings_UPX_unpacked.exe` | Final WebRAT/Opus implant after `upx -d` | 6,496,256 | `7b19141f3546b4f25916e5b52dce7b36e739ce68e0756afbe7248c3b514c6baa` | 6 sections, entry `0x388c30`, WebRAT/Opus core markers |

---

## 3. Outer Binder and AutoIt Archive

- **PE:** PE32 x86 GUI; sections `.text`, `.rdata`, `.data`, `.fptable`, `.rsrc` (high entropy 8.0), `.reloc`; entry RVA `0x20fab`; manifest requests `requireAdministrator`; resource icon group `ROBRUN_ICON`.
- **AutoIt markers:** `This is a third-party compiled AutoIt script` at file offset `0xcb65c`; two copies of the 16-byte `AU3!EA06` signature prefix at `0xb6128` and `0xe7460`; RCDATA `SCRIPT` resource at offset `0xe7460`.
- **Decoded archive entries (all Adler-32 checks valid):**

| # | Entry | csize / usize | SHA-256 |
|---:|---|---|---|
| 0 | `>>>AUTOIT NO CMDEXECUTE<<<` | 0 / 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 1 | `>>>AUTOIT SCRIPT<<<` | 5,136 / 18,075 | `0ea9acecd9d20ef18b34e3f247e70d19b566b167c189414c32bef835d3fa57b0` |
| 2 | `SystemSettings.exe` (archive path redacted) | 2,654,112 / 2,654,112 | `166dabbc59e586252c000a83ff42ebb4766f8f99a4d4f9eba51065f2cff073df` |
| 3 | `SpooferMax.exe` (archive path redacted) | 13,012,906 / 13,012,906 | `63026f50ea380f4b093448730a2b85fcbc1409c75bb2b48a76ed7b82c596e232` |

- **Recovered script behavior:** `#RequireAdmin`; creates `C:\Users\<build-user>\Desktop\source_code`; `FileInstall`s `SystemSettings.exe` and `SpooferMax.exe` into that directory (overwrite flag 1); invokes `ShellExecute` hidden/elevated (`runas`, `@SW_HIDE`) on `SystemSettings.exe`, then `SpooferMax.exe`, then the directory.

---

## 4. Embedded `SystemSettings.exe` — Stage-1 Loader

- **PE:** PE32+ x64 GUI, base `0x140000000`, entry `0x140001010`; `.rdata` RVA `0x27000` size `0x10326`; `.data` RVA `0x38000` size `0x24c000` (entropy 8.0); `.fptable` RVA `0x287000`; TLS directory RVA `0x32c00`.
- **Masquerade / anti-analysis metadata:** invalid security/overlay certificate directory at RVA `0x285600` size `0x29a0` carrying a Realtek signer certificate; version information mimics Logitech `ctfmon.exe` / "System Tray Host"; manifest name `Client.EWYBRMRC.Host`.
- **Entry decryptor:** copies a 32-byte key from RVA `0x32c38`; calls `FUN_14000ce20` to decrypt `.data` and `FUN_14000d170` to decrypt `.rdata`; transfers execution to the loader RVA `0xe440` (`FUN_14000e440` → `FUN_14000eba0` + `FUN_14000e2c0`). (RVA `0x3910` is a VEH/logging branch, not the main loader.)
- **Decrypted loader framework strings:** `[STOMP]` module stomping, `[WD] guard` watchdog, `[PERSIST]`/`[SVC]` with Run/RunOnce/`UserInitMprLogonScript` persistence, `[RTP]` ETW/AMSI unhooking (`EtwEventWrite`, `AmsiScanBuffer`), log file `C:\Users\Public\stub_log.txt`, heartbeat `[HB] alive`, service names `AppSyncService.exe` / `AppProtectionSvc.exe`, mutex `Local\TJZEYUad30d3d680`.
- Decrypted `.data` remains high entropy (7.999) and contains no plaintext WebRAT/Opus/domain markers; the next layer is decrypted programmatically.

---

## 5. Payload Decryption Pipeline (AES-256-CBC → LZNT1 → UPX)

The loader (`FUN_14000b1c0` → `FUN_140003fb0`) implements the following static pipeline:

1. **Key/IV material:** 32-byte key at RVA `0x2832b0`; 16-byte IV at RVA `0x2832d0`. The AES-256 key is `SHA-256(32-byte key)`.
2. **AES-256-CBC:** decrypts the blob at RVA `0x38180`; encrypted length 2,404,656 (field at RVA `0x2832e0`); expected decompressed length 2,406,400 (field at RVA `0x2832e4`). Static replication produced valid PKCS#7 padding.
3. **LZNT1:** `RtlDecompressBuffer` compression format 2 decompresses to exactly 2,406,400 bytes. Output begins with a valid PE (`MZ`, `PE\0\0` at offset `0x78`), saved for analysis as `SpooferMax_SystemSettings_unpacked.exe` (`8e2235eb…`).
4. **UPX stage:** 3 sections `UPX0`/`UPX1`/`UPX2`, x64, entry RVA `0x63dd60`; imports include `advapi32!CredFree`, `d3d11!D3D11CreateDevice`, `mf!MFEnumDeviceSources` and related token/session/setup APIs. Matches `Opus_Implant_SystemSettings_UPX_Packed_v1` and `WebRAT_Opus_UPX_Packed_Generic_v1`.
5. **Static UPX unpack:** `upx -d` yields `SpooferMax_SystemSettings_UPX_unpacked.exe`, 6,496,256 bytes, SHA-256 `7b19141f…`, 6 sections (`.text`, `.rdata`, `.data`, `.pdata`, `.tls`, `.reloc`), entry `0x388c30`.

---

## 6. Final WebRAT / Opus Implant

The unpacked final PE matches both `Opus_Implant_SystemSettings_Unpacked_v1` and `WebRAT_Opus_Implant_Generic_v1`. Core markers include:

- `opus-runscript`, `opus-installscript`, `OpusUpdate`, `OpusSvc`, `OpusElvMigrate`, `OpusElvScreen`, `OpusElvChild`
- `salat/2.0`, `X-HWID`, `X-Offset`
- `src/makelog/invdump/`, `Clients/DiscordTokens.txt`, `Browsers/Cookies_*`, `INV-HWID-PLACEHOLDER`
- `dQw4w9WgXcQ:` (Discord Local Storage decryption prefix), `tonapi.io`, `orbs.network`

These markers, combined with the browser/credential/wallet theft and persistence strings shown in the DoubleCheat family analysis, identify the payload as a WebRAT / Web_RAT ("Opus") stealer-RAT build. It is **not byte-identical** to the DoubleCheat implant (6,508,544 bytes, SHA-256 `187ba549…`) but is the same family/archetype.

---

## 7. Companion RobRun HWID Spoofer

- **File:** embedded `SpooferMax.exe`, analyzed as `SpooferMax_payload.exe`, 13,012,906 bytes, SHA-256 `63026f50…`.
- **Container:** PE32+ x64 GUI, entry RVA `0xe770`; PyInstaller CArchive starting at `0x53600` (12,671,402 B overlay), cookie at `0xc68f52`, 35 entries, Python 3.15 (`python315.dll`).
- **Main script:** `robrun_spoofer (1)` — 26,130 B compressed / 63,492 B raw, SHA-256 `a8fbf879bb6567977b9c5ab1b9b55d7cd877c94f9868fff27be4468c297ff320`.
- **Behavior strings/UI:** Tkinter GUI titled "RobRun Spoofer" with hardware-ID spoofing features (`DISK SERIAL`, `MAC ADDRESS`, `SMBIOS UUID`, `BIOS SERIAL`, `VOLUME ID`, `RAM SERIAL`, "Driver-level spoofing", "Wipe traces when RobRun closes", `LOCAL SYSTEM MONITOR`, `Registry`, `Driver`).
- **Classification:** companion HWID spoofer GUI. It contains no WebRAT/Opus markers and does not match the implant or binder YARA rules.

---

## 8. Detection

### 8.1 YARA validation across both bundles

| Rule | DoubleCheat bundle | SpooferMax bundle |
|---|---|---|
| `WebRAT_AutoIt_AU3EA06_Binder_Generic_v1` | Matches outer `Double.exe` | Matches outer `SpooferMax.exe` |
| `WebRAT_Opus_UPX_Packed_Generic_v1` | Matches `SystemSettings.exe` | Matches inner UPX stage (`8e2235eb…`) |
| `WebRAT_Opus_Implant_Generic_v1` | Matches unpacked implant | Matches final unpacked implant (`7b19141f…`) |
| `Opus_Implant_SystemSettings_UPX_Packed_v1` | Matches packed `SystemSettings.exe` | Matches inner UPX stage |
| `Opus_Implant_SystemSettings_Unpacked_v1` | Matches unpacked implant | Matches final unpacked implant |

Negative controls: the encrypted stage-1 `SystemSettings.exe` stub and the RobRun spoofer companion do not match the implant rules.

### 8.2 Host hunting

- Hunt AutoIt `AU3!EA06` binders with `ROBRUN_ICON` that create `Desktop\source_code` and drop `SystemSettings.exe` + `SpooferMax.exe`.
- Hunt stage-1 `SystemSettings.exe` (~2.65 MB, x64, high-entropy `.data`, Logitech `ctfmon.exe` version masquerade).
- Hunt the inner UPX payload (`8e2235eb…`) and unpacked WebRAT implant (`7b19141f…`).
- Inspect the companion PyInstaller app for "RobRun Spoofer" / HWID spoofing strings; treat it as a separate tool.

### 8.3 Network indicators

None were dynamically observed for `SpooferMax.exe`. The DoubleCheat replay established `fsbrf.org`, `cazar.cc`, `POST /sal/`, and TLS certificate CN `webrat.to`; those remain family-context indicators until validated against this build.

---

## 9. Limitations and Unverified Context

- `SpooferMax.exe` and all extracted payloads were analyzed statically only; no VM replay was performed. Runtime behavior, C2 endpoints, and persistence for this build are not directly observed.
- The outer RobRun branding is a tool/brand string, not a personal attribution claim. No personal identifiers are included.
- The final WebRAT/Opus build differs from the DoubleCheat implant; shared family identification is based on code/string markers and rule matches, not identical hashes.
- No malware binaries, raw memory dumps, private tokens/keys, or build usernames/paths are published in this repository.

---

## 10. Remediation Guidance

If this bundle was executed on a Windows host:

1. Disconnect the host from the network and treat credentials and crypto wallets as compromised; rotate from a clean device.
2. Preserve the dropped `SystemSettings.exe` and `SpooferMax.exe` files for analysis; do not run them.
3. Remove dropped files from the user's desktop `source_code` directory and check for WebRAT/Opus persistence (Run keys, Startup folder items, `OpusUpdate`/`OpusSvc` services, `opus-runscript`/`opus-installscript` tasks, and scheduled task `\SecurityHealthService` as documented in the DoubleCheat case).
4. Check for and remove unauthorized Windows Defender exclusions; run a full offline scan or reimage as appropriate.
5. Hunt for the hashes, YARA rule matches, and RobRun binder/drop-path behavior listed above.
