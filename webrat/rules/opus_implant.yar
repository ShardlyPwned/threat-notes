import "pe"

rule WebRAT_AutoIt_AU3EA06_Binder_Generic_v1
{
    meta:
        description = "WebRAT AutoIt AU3!EA06 binder (Double.exe, SpooferMax.exe)"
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

rule WebRAT_Opus_UPX_Packed_Generic_v1
{
    meta:
        description = "WebRAT/Opus UPX-packed x64 stage"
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

rule WebRAT_Opus_Implant_Generic_v1
{
    meta:
        description = "WebRAT/Opus unpacked x64 implant"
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

rule Opus_Implant_Runtime_Memory_v1
{
    meta:
        description = "Runtime memory indicators from DoubleCheat replay"
    strings:
        $d1 = "fsbrf.org"
        $d2 = "cazar.cc"
        $s1 = "salat/2.0"
        $h1 = "X-HWID"
        $h2 = "X-Offset"
        $doh = "application/dns-json"
        $u1 = "wruser.org"
        $p1 = "POST /sal/ HTTP/1.1"
        $c1 = "\"install_autorun\":1"
        $c2 = "\"autorun_service\":2"
    condition:
        filesize > 5MB and
        $d1 and $d2 and $s1 and $h1 and $h2 and $doh and
        any of ($u1, $p1, $c1, $c2)
}

rule WebRAT_Certificate_Domains_v1
{
    meta:
        description = "Certificate-corroborated WebRAT domains"
    strings:
        $cert1 = "webrat.to"
        $cert2 = "wrapi.org"
    condition:
        any of them
}
