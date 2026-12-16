# DoubleCheat / WebRAT (Opus)

Dynamic replay was performed in an isolated Windows 10 VM. No real credentials were present.

## Files

| File | Role | Size | SHA-256 |
|---|---|---:|---|
| `Double.exe` | Outer AutoIt AU3!EA06 binder | 51,299,328 | `309afce7f67185255f2a17842dbda681a1ed74311718faf2a00cce1dde3f0bfa` |
| `DoubleLoader.exe` | PyInstaller/PySide6 fake cheat GUI | 47,858,923 | `0dc05b711b88fa5b34388cf66f2e1b092f319cf639dad28e9c14c78b71656b2d` |
| `SystemSettings.exe` | UPX-packed WebRAT/Opus implant | 2,412,032 | `c52b525e8930e74eb52806e3f3e7fd72b12095f3e00fcbad1da7f8516e8b59c6` |
| `SystemSettings_unpacked.exe` | UPX-unpacked implant | 6,508,544 | `187ba549c946065376ac753b08c31c26d0dd33346752751648eeee4897e43125` |

Runtime masquerade copies use the same `SystemSettings.exe` hash at:

- `%LOCALAPPDATA%\Microsoft\SecurityHealthService.exe`
- `%LOCALAPPDATA%\Temp\dasHost.exe`
- `%LOCALAPPDATA%\VirtualStore\SecurityHealthSystray.exe`

## Chain and behavior

`Double.exe` creates a hardcoded temp directory, drops both PEs with `FileInstall`, and launches them hidden/elevated with `ShellExecute`.

`DoubleLoader.exe` is a cosmetic PySide6 demo UI with a hardcoded key check and fake injection progress. It has no network, filesystem, or injection logic.

`SystemSettings.exe` is the real payload. It targets browser cookies/logins/autofill, Discord/Steam/Roblox/Telegram/MAX tokens, crypto wallets, Windows Credential Manager, screen/camera/input capture, token/session abuse, remote commands, file transfer, and persistence via Run keys, Startup folder, services, and scheduled tasks. It also runs PowerShell to add Defender exclusions.

## Runtime replay

- DoH via `1.1.1.1` and `dns.google` (`8.8.8.8`/`8.8.4.4`), `User-Agent: salat/2.0`.
- C2: `fsbrf.org` (`141.133.204.75`) and `cazar.cc` (`104.21.11.52`, `172.67.165.44`), using QUIC/HTTP3 first, then TLS 1.3.
- Bootstrap: `POST /sal/` to `fsbrf.org`. Config response included a Defender exclusion PowerShell script.
- Persistence: self-copy to `%LOCALAPPDATA%\Microsoft\SecurityHealthService.exe` and SYSTEM scheduled task `\SecurityHealthService` (boot trigger and 3-minute repetition for 30 days).
- TLS certificate for `fsbrf.org`: `CN=webrat.to`, SANs `fsbrf.org`, `webrat.to`, `wrapi.org`.
- TLS certificate for `cazar.cc`: `CN=cazar.cc`, SANs `*.cazar.cc`, `cazar.cc`.

## Notes

- Static WebRAT/Opus markers: `OpusUpdate`, `OpusSvc`, `opus-runscript`, `opus-installscript`, `salat/2.0`, `X-HWID`, `X-Offset`, `src/makelog/invdump/`.
- Only certificate-corroborated domains are listed. User-supplied mirror/onion/Telegram details are omitted.
- If run on a host: remove the scheduled task, masquerade copies, temp drops, Run/Startup entries, `OpusUpdate`/`OpusSvc` services, `opus-runscript`/`opus-installscript` tasks, and added Defender exclusions. Rotate credentials and wallet keys.
