/*
  TzMice_pest — TZRat hunting rules
  Source: ESET TZRat research + malware-ioc/tzrat (defensive string/IoC hunt)
  Read-only detection. Not a malware reproduction.
*/

rule TZRat_String_Fingerprint
{
    meta:
        description = "TZRat developer / C2 / artifact strings from ESET research"
        author = "TzMice_pest"
        reference = "https://github.com/eset/malware-ioc/tree/master/tzrat"
        severity = "critical"
        platform = "android"

    strings:
        $s1 = "tz-admin@android" ascii wide
        $s2 = "tz_keylog.db" ascii wide
        $s3 = "tz_config" ascii wide
        $s4 = "tianzeadmin" ascii wide
        $s5 = "tz-admin" ascii wide
        $s6 = "ka_silence.wav" ascii wide
        $s7 = "libspake2.so" ascii wide
        $s8 = "v3.p9a.xyz" ascii wide
        $s9 = "adb_auto_pair_start" ascii wide
        $s10 = "disguise_chrome" ascii wide
        $s11 = "anti_uninstall_set" ascii wide
        $s12 = "unlock_credential" ascii wide
        $zh1 = "天泽远控" ascii wide
        $zh2 = "天泽科技" ascii wide

    condition:
        3 of them
}

rule TZRat_C2_Domains
{
    meta:
        description = "TZRat C2 / admin panel domains from ESET IoCs"
        author = "TzMice_pest"
        severity = "high"
        platform = "any"

    strings:
        $d1 = "3z4.xyz" ascii wide
        $d2 = "a2d.pw" ascii wide
        $d3 = "v5.p9a.xyz" ascii wide
        $d4 = "4ad.pw" ascii wide
        $d5 = "13d.pw" ascii wide
        $d6 = "2x1.xyz" ascii wide
        $d7 = "g5k.xyz" ascii wide
        $d8 = "1f46k.sbs" ascii wide
        $d9 = "3gi8r.sbs" ascii wide
        $d10 = "v2.p9a.xyz" ascii wide
        $d11 = "l9t.xyz" ascii wide
        $d12 = "v3.p9a.xyz" ascii wide

    condition:
        any of them
}

rule TZRat_Command_Surface
{
    meta:
        description = "Cluster of TZRat websocket command names (Appendix A)"
        author = "TzMice_pest"
        severity = "high"
        platform = "android"

    strings:
        $c1 = "adb_local_shell" ascii
        $c2 = "adb_tunnel_open" ascii
        $c3 = "overlay_phish_start" ascii
        $c4 = "cover_start" ascii
        $c5 = "grant_ai_result" ascii
        $c6 = "pattern_capture_query" ascii
        $c7 = "start_adb_screenshot" ascii
        $c8 = "phish_hook_upsert" ascii
        $c9 = "remote_polyline" ascii
        $c10 = "disguise_transparent" ascii

    condition:
        4 of them
}

rule TZRat_Lure_CoinDisco
{
    meta:
        description = "Hardcoded Romanian crypto lure URL path from TZRat setup"
        author = "TzMice_pest"
        severity = "medium"
        platform = "android"

    strings:
        $u1 = "coindisco.com/buy/crypto/romania" ascii wide nocase
        $u2 = "coindisco.com" ascii wide nocase

    condition:
        any of them
}
