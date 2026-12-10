import "pe"

rule NemesIIS_Xmllite
{
    meta:
        description = "Detects the native x64 xmllite IIS implant embedded in i.ps1"
        author = "QUIRSO Threat Research"
        date = "2026-12-10"
        sample_build = "v2026.12.10.4"
        sample_sha256 = "51ff965d1bb755ce8f9da03e46202f75ed3875fadee1a6de7118cdf6971bcdc7"

    strings:
        $marker_hook = "[xm] hook: iat-patched=" ascii
        $marker_cleaner = "C:\\ProgramData\\xmllite\\clean.ini" ascii
        $marker_config = "C:\\ProgramData\\xmllite\\config.dat" ascii
        $marker_tunnel = "tcp_tunnel_requires_websocket" ascii
        $marker_compat = "[xmrecomp] BUILD v3-factory" ascii

    condition:
        pe.is_pe and
        pe.is_dll() and
        pe.machine == pe.MACHINE_AMD64 and
        pe.exports("CreateXmlReader") and
        pe.exports("RegisterModule") and
        pe.exports("Xm_LoghttpRegister") and
        2 of ($marker_*)
}
