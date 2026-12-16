import "pe"

rule DoubleLoader_Outer_AutoIt_Binder_v1
{
    meta:
        description = "Outer AutoIt AU3!EA06 binder observed dropping DoubleLoader.exe and SystemSettings.exe"
        author = "Static triage 2026-12-16"
        sha256 = "309afce7f67185255f2a17842dbda681a1ed74311718faf2a00cce1dde3f0bfa"
        tlp = "WHITE"
    strings:
        $prefix = { a3 48 4b be 98 6c 4a a9 99 4c 53 0a 86 d6 48 7d }
        $magic = "AU3!EA06"
        $autoit = "This is a third-party compiled AutoIt script"
    condition:
        uint16(0) == 0x5A4D and
        filesize > 40MB and
        $prefix at 0x0f1830 and
        $magic at 0x0f1840 and
        $autoit
}

rule Opus_Implant_SystemSettings_Unpacked_v1
{
    meta:
        description = "Opus stealer/RAT implant ('SystemSettings.exe') UPX-unpacked payload"
        author = "Static triage 2026-12-16"
        family = "WebRAT / Web_RAT / Opus (user-supplied alias context)"
        sha256_unpacked = "187ba549c946065376ac753b08c31c26d0dd33346752751648eeee4897e43125"
        sha256_packed = "c52b525e8930e74eb52806e3f3e7fd72b12095f3e00fcbad1da7f8516e8b59c6"
        tlp = "WHITE"
    strings:
        $s1  = "opus-runscript"
        $s2  = "opus-installscript"
        $s3  = "OpusUpdate"
        $s4  = "OpusSvc"
        $s5  = "R2xvYmFsXFdFQlJfQjJPOEdSWktTRFlT"
        $s6  = "vVxxzwjZWJ"
        $s7  = "X-HWID"
        $s8  = "X-Offset"
        $s9  = "/sal//qqkb/"
        $s10 = "src/makelog/invdump/"
        $s11 = "INV-HWID-PLACEHOLDER"
        $s12 = "salat/2.0"
        $s13 = "dQw4w9WgXcQ:"
        $s14 = "tonapi.io"
        $s15 = "orbs.network"
        $s16 = "Clients/DiscordTokens.txt"
        $s17 = "Global\\WEBR_B2O8GRZKSDYS"
        $s18 = "WEBR_B2O8GRZKSDYS"
    condition:
        uint16(0) == 0x5A4D and
        filesize > 5MB and
        10 of them
}

rule Opus_Implant_SystemSettings_UPX_Packed_v1
{
    meta:
        description = "UPX-packed Opus stealer/RAT ('SystemSettings.exe') with credential/process/token APIs"
        author = "Static triage 2026-12-16; dynamic replay 2026-12-16"
        sha256 = "c52b525e8930e74eb52806e3f3e7fd72b12095f3e00fcbad1da7f8516e8b59c6"
        observed_masquerade_paths = "%LOCALAPPDATA%\\Microsoft\\SecurityHealthService.exe; %LOCALAPPDATA%\\Temp\\dasHost.exe; %LOCALAPPDATA%\\VirtualStore\\SecurityHealthSystray.exe"
        tlp = "WHITE"
    condition:
        uint16(0) == 0x5A4D and
        filesize > 1MB and filesize < 4MB and
        pe.number_of_sections == 3 and
        pe.sections[0].name == "UPX0" and
        pe.sections[1].name == "UPX1" and
        pe.sections[2].name == "UPX2" and
        pe.imports("advapi32.dll", "CredFree") and
        pe.imports("d3d11.dll", "D3D11CreateDevice") and
        pe.imports("mf.dll", "MFEnumDeviceSources") and
        pe.imports("wtsapi32.dll", "WTSFreeMemory") and
        pe.imports("rstrtmgr.dll", "RmGetList") and
        pe.imports("setupapi.dll", "SetupDiGetClassDevsW") and
        pe.imports("ws2_32.dll", "bind")
}

rule PyInstaller_PySide6_DoubleLoader_v1
{
    meta:
        description = "PyInstaller PySide6 demo cheat UI (DoubleLoader.exe) observed alongside Opus SystemSettings.exe"
        author = "Static triage 2026-12-16"
        sha256 = "0dc05b711b88fa5b34388cf66f2e1b092f319cf639dad28e9c14c78b71656b2d"
        tlp = "WHITE"
        note = "Benign-looking demo GUI; context-dependent. Use only as a hunting companion rule."
    strings:
        $cookie = { 4d 45 49 0c 0b 0a 0b 0e }
        $py = "python315.dll"
        $main = "double_modern"
        $pyside = "PySide6"
        $qt = "Qt6Widgets"
    condition:
        uint16(0) == 0x5A4D and
        filesize > 40MB and
        all of them
}

rule Opus_Implant_Runtime_Memory_v1
{
    meta:
        family = "WebRAT / Web_RAT / Opus (corroborated by TLS certificate CN=webrat.to)"
        description = "Detects Opus/WebRAT implant memory dumps containing runtime C2/bootstrap domains and protocol/config markers"
        author = "Dynamic replay 2026-12-16"
        tlp = "WHITE"
        note = "Memory-only rule. fsbrf.org, cazar.cc and the HTTP /sal/ exchange were recovered from process memory at runtime; apply to full process dumps/swap, not as a sole on-disk PE rule."
        runtime_evidence_sha256 = "7d92094739fc6717bedc1c7e82246ce85d8c6ff53efac5f6e48708553b826465; 6d44a7be2f6702efccfe87a813612e91d55c00f55fffc77c950ea5adb58c5a66; 13106521c56a6ae52dead2bcf154673f14851ad07095d5e5152e92dc46322eba"
    strings:
        $d1 = "fsbrf.org"
        $d2 = "cazar.cc"
        $s1 = "salat/2.0"
        $h1 = "X-HWID"
        $h2 = "X-Offset"
        $u1 = "wruser.org"
        $p1 = "/sal//qqkb/"
        $m1 = "Global\\WEBR_B2O8GRZKSDYS"
        $c1 = "\"install_autorun\":1"
        $c2 = "\"autorun_service\":2"
        $p2 = "POST /sal/ HTTP/1.1"
        $doh = "application/dns-json"
    condition:
        filesize > 5MB and
        $d1 and $d2 and $s1 and $h1 and $h2 and $doh and
        any of ($u1, $p1, $m1, $c1, $c2, $p2)
}

rule WebRAT_Panel_Infrastructure_Strings_v1
{
    meta:
        description = "Hunts WebRAT / Web_RAT panel mirror, onion, Telegram, reseller and certificate-SAN strings in configs, logs, memory or bundled artifacts"
        author = "Dynamic replay certificate evidence + user-supplied WebRAT infrastructure context 2026-12-16"
        family = "WebRAT / Web_RAT"
        confidence = "observed-in-memory for webrat.to/wrapi.org; user-supplied-unverified for other mirrors/contacts"
        tlp = "WHITE"
        note = "Matched all three run-2 memory dumps via webrat.to in the TLS leaf certificate (CN=webrat.to; SAN fsbrf.org, webrat.to, wrapi.org). Other mirror/onion/Telegram strings are user-supplied context and were not contacted/validated."
    strings:
        $m1 = "webr.at"
        $m2 = "webrat.to"
        $m3 = "webrat.org"
        $m4 = "webrat.es"
        $m5 = "webrat.uk"
        $w1 = "wrapi.org"
        $o1 = "webratxaye7bisbksue6pl4bupvgvyi7lmo2lux7mzxkhkcqu6wd6nid.onion"
        $o2 = "webratxxxxcunmq2qcpbrs7kgnzka6qgakex35oa7u5my6ze5gtvosad.onion"
        $t1 = "@webrsupbot"
        $t2 = "@webnyashbot"
        $t3 = "@nyashsupportbot"
        $n1 = "nyashteam"
    condition:
        any of them
}

rule WebRAT_AutoIt_AU3EA06_Binder_Generic_v1
{
    meta:
        description = "Generic WebRAT-related AutoIt v3 AU3!EA06 dropper/binder (matches DoubleCheat Double.exe and SpooferMax.exe)"
        author = "Static analysis 2026-12-16"
        family = "WebRAT / Web_RAT / Opus related loader-binder"
        confidence = "medium-high (binder context; confirm embedded payload)"
        tlp = "WHITE"
        note = "High-recall sibling rule: AutoIt v3 x86 stub, two copies of the 16-byte AU3!EA06 prefix, .fptable section, large SCRIPT resource, requireAdministrator manifest, and AutoIt WinINet/ShellExecute imports."
    strings:
        $stub = "This is a third-party compiled AutoIt script" ascii
        $sig = { A3 48 4B BE 98 6C 4A A9 99 4C 53 0A 86 D6 48 7D }
        $magic = "AU3!EA06" ascii
        $admin = "requireAdministrator" ascii
        $script_res = "SCRIPT" wide
    condition:
        uint16(0) == 0x5A4D and pe.is_pe and
        pe.machine == pe.MACHINE_I386 and
        pe.number_of_sections == 6 and
        for any section in pe.sections : (section.name == ".fptable") and
        filesize > 5MB and
        $stub and $magic and $admin and $script_res and #sig >= 2 and
        pe.imports("wininet.dll", "InternetOpenW") and
        pe.imports("shell32.dll", "ShellExecuteW")
}

rule WebRAT_Opus_Implant_Generic_v1
{
    meta:
        description = "Generic WebRAT / Web_RAT (Opus) stealer-RAT implant (matches unpacked DoubleCheat and SpooferMax variants)"
        author = "Static analysis 2026-12-16"
        family = "WebRAT / Web_RAT / Opus"
        confidence = "high"
        tlp = "WHITE"
        note = "General string rule for unpacked WebRAT/Opus implants; requires core Opus stealer-RAT and network markers. UPX-packed variants are covered by WebRAT_Opus_UPX_Packed_Generic_v1."
    strings:
        $s1 = "opus-runscript"
        $s2 = "opus-installscript"
        $s3 = "OpusUpdate"
        $s4 = "OpusSvc"
        $s5 = "opus-child-stdin"
        $s6 = "salat/2.0"
        $s7 = "X-HWID"
        $s8 = "X-Offset"
        $s9 = "src/makelog/invdump/"
        $s10 = "Clients/DiscordTokens.txt"
        $s11 = "Browsers/Cookies_"
        $s12 = "INV-HWID-PLACEHOLDER"
        $s13 = "dQw4w9WgXcQ:"
        $s14 = "tonapi.io"
        $s15 = "orbs.network"
        $s16 = "OpusElvMigrate"
        $s17 = "OpusElvScreen"
        $s18 = "OpusElvChild"
    condition:
        uint16(0) == 0x5A4D and pe.is_pe and
        pe.machine == pe.MACHINE_AMD64 and
        filesize > 5MB and
        all of ($s1,$s2,$s3,$s4,$s6,$s7,$s8) and
        4 of ($s5,$s9,$s10,$s11,$s12,$s13,$s14,$s15,$s16,$s17,$s18)
}

rule WebRAT_Opus_UPX_Packed_Generic_v1
{
    meta:
        description = "Generic WebRAT / Web_RAT (Opus) UPX-packed x64 implant stage (matches DoubleCheat and SpooferMax packed payloads)"
        author = "Static analysis 2026-12-16"
        family = "WebRAT / Web_RAT / Opus"
        confidence = "high"
        tlp = "WHITE"
        note = "Generic UPX-stage rule for the WebRAT/Opus implant. Requires UPX0/UPX1/UPX2 layout plus signature imports (CredFree, D3D11CreateDevice, MFEnumDeviceSources, and at least one WTS/Rm/SetupAPI/bind import)."
    condition:
        uint16(0) == 0x5A4D and pe.is_pe and
        pe.machine == pe.MACHINE_AMD64 and
        filesize > 1MB and filesize < 4MB and
        pe.number_of_sections == 3 and
        pe.sections[0].name == "UPX0" and
        pe.sections[1].name == "UPX1" and
        pe.sections[2].name == "UPX2" and
        pe.imports("advapi32.dll", "CredFree") and
        pe.imports("d3d11.dll", "D3D11CreateDevice") and
        pe.imports("mf.dll", "MFEnumDeviceSources") and
        (
            pe.imports("wtsapi32.dll", "WTSFreeMemory") or
            pe.imports("rstrtmgr.dll", "RmGetList") or
            pe.imports("setupapi.dll", "SetupDiGetClassDevsW") or
            pe.imports("ws2_32.dll", "bind")
        )
}
