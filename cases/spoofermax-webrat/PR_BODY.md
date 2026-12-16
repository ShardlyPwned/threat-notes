# PR / Issue Body Template — SpooferMax / RobRun WebRAT (Opus) Bundle & Generic Sibling Rules

## Summary

Adds defensive analysis and YARA detections for the **SpooferMax / RobRun** bundle, a second **WebRAT / Web_RAT ("Opus")** delivery chain, and introduces three generic sibling YARA rules that cover both the DoubleCheat and SpooferMax bundles.

## Why

Static analysis of `SpooferMax.exe` confirmed:

- Outer file is a RobRun-branded AutoIt v3 `AU3!EA06` binder (`ROBRUN_ICON`, `requireAdministrator`) that drops `SystemSettings.exe` and a companion `SpooferMax.exe` into a desktop `source_code` directory and launches both hidden/elevated.
- Embedded `SystemSettings.exe` is an encrypted x64 stage-1 loader (AES-256-CBC + LZNT1) that decrypts to a UPX-packed x64 PE and statically unpacks to a 6,496,256-byte **WebRAT / Opus** implant with `opus-runscript`, `opus-installscript`, `OpusUpdate`, `OpusSvc`, `salat/2.0`, `X-HWID`, `X-Offset`, Discord/browser/wallet theft markers, etc.
- The companion payload (`SpooferMax_payload.exe`) is a PyInstaller/Tkinter "RobRun Spoofer" HWID-spoofing GUI; it is separate from the WebRAT implant.
- No dynamic replay was performed for SpooferMax; runtime network indicators from the DoubleCheat replay are not assumed specific to this build.

## Indicators

**File SHA-256**

- `983704918fbd2d2ea451f37a117a452fd3215ef872679dcb19dd68b3377d5843` — `SpooferMax.exe` outer RobRun AutoIt binder
- `166dabbc59e586252c000a83ff42ebb4766f8f99a4d4f9eba51065f2cff073df` — SpooferMax embedded `SystemSettings.exe` stage-1 loader
- `63026f50ea380f4b093448730a2b85fcbc1409c75bb2b48a76ed7b82c596e232` — companion RobRun spoofer (`SpooferMax_payload.exe`)
- `8e2235ebcdfabd82e1ff70ca78a81204b830cac0aeba91c3563905a717336814` — inner UPX-packed WebRAT/Opus payload
- `7b19141f3546b4f25916e5b52dce7b36e739ce68e0756afbe7248c3b514c6baa` — unpacked WebRAT/Opus implant

**Behavior / host indicators**

- AutoIt `AU3!EA06` binder with `ROBRUN_ICON` creating `Desktop\source_code` and dropping `SystemSettings.exe` + `SpooferMax.exe`.
- Stage-1 `SystemSettings.exe` masquerades as Logitech `ctfmon.exe` / "System Tray Host", manifest `Client.EWYBRMRC.Host`.
- Companion PyInstaller/Tkinter app "RobRun Spoofer" with HWID-spoofing strings (`DISK SERIAL`, `MAC ADDRESS`, `SMBIOS UUID`, `BIOS SERIAL`, `VOLUME ID`, `RAM SERIAL`).

## Rules Added / Updated

- Generic sibling YARA rules validated on both DoubleCheat and SpooferMax bundles:
  - `WebRAT_AutoIt_AU3EA06_Binder_Generic_v1`
  - `WebRAT_Opus_UPX_Packed_Generic_v1`
  - `WebRAT_Opus_Implant_Generic_v1`
- Existing family rules remain: `DoubleLoader_Outer_AutoIt_Binder_v1`, `Opus_Implant_SystemSettings_UPX_Packed_v1`, `Opus_Implant_SystemSettings_Unpacked_v1`, `Opus_Implant_Runtime_Memory_v1`, `WebRAT_Panel_Infrastructure_Strings_v1`.

## Notes

- No malware binaries/raw dumps included; only rules, hashes, and sanitized analysis.
- SpooferMax was analyzed statically only; build usernames/paths and private tokens are redacted.
- Rules should be tested against local false-positive baselines before enforcement.
