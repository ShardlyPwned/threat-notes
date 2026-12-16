# SpooferMax / RobRun / WebRAT (Opus)

Static analysis only. The sample and extracted payloads were not executed.

## Files

| File | Role | Size | SHA-256 |
|---|---|---:|---|
| `SpooferMax.exe` | RobRun AutoIt AU3!EA06 binder | 16,653,312 | `983704918fbd2d2ea451f37a117a452fd3215ef872679dcb19dd68b3377d5843` |
| `SystemSettings.exe` | Embedded stage-1 loader | 2,654,112 | `166dabbc59e586252c000a83ff42ebb4766f8f99a4d4f9eba51065f2cff073df` |
| `SpooferMax_payload.exe` | Embedded RobRun HWID spoofer companion | 13,012,906 | `63026f50ea380f4b093448730a2b85fcbc1409c75bb2b48a76ed7b82c596e232` |
| `SpooferMax_SystemSettings_unpacked.exe` | UPX stage after AES-256-CBC + LZNT1 | 2,406,400 | `8e2235ebcdfabd82e1ff70ca78a81204b830cac0aeba91c3563905a717336814` |
| `SpooferMax_SystemSettings_UPX_unpacked.exe` | Final WebRAT/Opus implant | 6,496,256 | `7b19141f3546b4f25916e5b52dce7b36e739ce68e0756afbe7248c3b514c6baa` |

## Chain

- The outer binder is a 6-section x86 PE with entry RVA `0x20fab`, `requireAdministrator`, and resource icon `ROBRUN_ICON`. Its AutoIt script drops both PEs into a build-user `Desktop\source_code` directory and launches them hidden/elevated.
- The stage-1 loader is x64, entry `0x140001010`. It decrypts `.data`/`.rdata` and transfers to RVA `0xe440`. Decrypted strings include `[STOMP]`, `[PERSIST]`, `[RTP]`, ETW/AMSI unhook, `AppSyncService.exe`, `AppProtectionSvc.exe`, and mutex `Local\TJZEYUad30d3d680`.
- The loader derives an AES-256 key with SHA-256 from a 32-byte key and decrypts the blob at RVA `0x38180` with AES-256-CBC and a 16-byte IV. The plaintext is LZNT1 and decompresses to a 2,406,400-byte UPX-packed x64 PE.
- Static `upx -d` gives a 6,496,256-byte x64 PE with `opus-runscript`, `opus-installscript`, `OpusUpdate`, `OpusSvc`, `salat/2.0`, `X-HWID`, `X-Offset`, and browser/Discord/wallet theft paths. It is a different build from the DoubleCheat implant but the same WebRAT/Opus family.
- The companion is a PyInstaller/Python 3.15 Tkinter app named "RobRun Spoofer" with hardware-ID spoofing strings (disk/MAC/SMBIOS/BIOS/volume/RAM serial). It is not WebRAT and does not match the implant YARA rules.

## Detection notes

- YARA matches are recorded in `iocs.json`. The encrypted stage-1 stub and the RobRun companion are negative controls for the implant rules.
- Network behavior was not observed for this bundle. DoubleCheat network indicators are not assumed specific to this build.
