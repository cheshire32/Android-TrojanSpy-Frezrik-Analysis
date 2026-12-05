rule Android_TrojanSpy_iApp_Dex2C_OrangeSuper
{
    meta:
        description = "Detects commercial iApp/Dex2C Android InfoStealer with custom stream-cipher C2 config (OrangeSuper) and NotificationListener exfiltration"
        author = "Independent Security Researcher"
        date = "2026-12-06"
        version = "1.0"
        threat_type = "TrojanSpy / Notification & SMS Stealer"
        target_os = "Android"
        sample_sha256 = "35090183965d16e1621f645d2ae224b2eb2476f60c30a71b93b7f610f79c3580"
        license = "MIT"

    strings:
        $zip_magic  = { 50 4B 03 04 }
        $entry_app  = "i.app.applicationMain" ascii
        $entry_fp   = "i.app.FileProvider" ascii
        $iapp_rt    = "i/runlibrary/app/" ascii
        $notif_svc  = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" ascii
        $sms_perm   = "android.permission.READ_SMS" ascii
        $call_perm  = "android.permission.READ_CALL_LOG" ascii
        $exfil_fmt1 = "[*~*]name:" ascii
        $exfil_fmt2 = "[*=*]title:" ascii
        $exfil_fmt3 = "[*.*]content:" ascii

    condition:
        $zip_magic at 0 and
        filesize > 10MB and filesize < 50MB and
        (
            ($entry_app and $notif_svc and ($sms_perm or $call_perm))
            or
            ($iapp_rt and $exfil_fmt1 and $exfil_fmt2 and $exfil_fmt3)
            or
            ($entry_app and $entry_fp and $iapp_rt)
        )
}

rule Android_Packer_iApp_Dex2C_Native_Core
{
    meta:
        description = "Detects the native Dex2C loader and local socket/Cursor harvesting engine used by this malware family"
        author = "Independent Security Researcher"
        date = "2026-12-06"

    strings:
        $elf_magic   = { 7F 45 4C 46 }
        $jni_wrapper = "getJNIWrapper" ascii
        $cache_init  = "cacheInitial" ascii
        $sock_srv    = "$socketServer" ascii
        $cursor_cls  = "android/database/Cursor" ascii
        $sensor_cls  = "android/hardware/SensorManager" ascii

    condition:
        $elf_magic at 0 and
        filesize < 3MB and
        (
            ($jni_wrapper and $cache_init)
            or
            ($sock_srv and $cursor_cls and $sensor_cls)
        )
}
