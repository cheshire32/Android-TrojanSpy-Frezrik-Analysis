rule Android_TrojanSpy_Frezrik_Flutter_Stealer_APK
{
    meta:
        description = "Detects polymorphic Android TrojanSpy/InfoStealer packed with Frezrik Jiagu and built on Flutter"
        author = "Independent Security Researcher"
        date = "2026-12-02"
        threat_type = "TrojanSpy / InfoStealer"
        target_os = "Android"

    strings:
        $zip_magic = { 50 4B 03 04 }
        $jiagu_cfg = "assets/jiagu_config" ascii
        $jiagu_so1 = "assets/libjiagu.so" ascii
        $jiagu_so2 = "assets/libjiagu_64.so" ascii
        $jiagu_stub = "com/frezrik/jiagu/StubApp" ascii
        $flutter_so = "libflutter.so" ascii
        $flutter_app = "libapp.so" ascii
        $loc_service = "FlutterLocationService" ascii
        $cert_serial = { D4 54 27 41 23 62 B0 E2 53 50 A8 F9 C6 AD 04 CE 58 85 22 9E }

    condition:
        $zip_magic at 0 and
        filesize > 15MB and filesize < 40MB and
        (
            ($jiagu_cfg and ($jiagu_so1 or $jiagu_so2) and $flutter_so and $flutter_app and $loc_service)
            or
            ($cert_serial and ($jiagu_cfg or $jiagu_stub))
        )
}

rule Android_Packer_Frezrik_Jiagu_Native_Loader
{
    meta:
        description = "Detects the native AES-256-CBC in-memory DEX loader (libjiagu)"
        author = "Independent Security Researcher"
        date = "2026-12-02"

    strings:
        $elf_magic = { 7F 45 4C 46 }
        $stub_class = "com/frezrik/jiagu/StubApp" ascii
        $mem_loader = "dalvik/system/InMemoryDexClassLoader" ascii
        $config_name = "jiagu_config" ascii
        $aes_func1 = "AES_CBC_decrypt_buffer" ascii
        $aes_func2 = "AES_init_ctx_iv" ascii

    condition:
        $elf_magic at 0 and
        filesize < 1MB and
        $stub_class and
        $mem_loader and
        $config_name and
        ($aes_func1 or $aes_func2)
}
