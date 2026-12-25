/*
 * AegisGuard Secondary Bundled YARA-X Ruleset
 * File: eicar_and_mobile.yar
 * Engine: VirusTotal YARA-X v1.25.0 (runs alongside YARA-Forge Core custom_rules.yar)
 *
 * Includes:
 *   1. EICAR virus test (benign standard antivirus verification sample - not a virus)
 *   2. Common Android banking/overlay spyware indicators
 *   3. Reverse shell & obfuscated script dropper patterns
 */

rule EICAR_Virus_Test_Sample : test eicar {
    meta:
        author = "AegisGuard"
        description = "EICAR virus test (not a virus lol) - harmless standard antivirus test sample"
        severity = "info"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $eicar_full = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii wide
        $eicar_short = "X5O!P%@AP[4\\PZX54(P^)7CC)7}H+H*" ascii wide
    condition:
        any of them
}

rule Android_SMS_Stealer_Pattern : android trojan sms {
    meta:
        author = "AegisGuard"
        description = "Detects suspicious Android SMS interception paired with dynamic code loading or exfiltration commands"
        severity = "high"
    strings:
        $perm_recv = "android.permission.RECEIVE_SMS" ascii
        $perm_read = "android.permission.READ_SMS" ascii
        $abort = "abortBroadcast" ascii
        $loader = "dalvik/system/DexClassLoader" ascii
        $cmd_exfil = "upload_sms" ascii nocase
        $cmd_fwd = "sms_forward" ascii nocase
    condition:
        filesize < 25MB and ($perm_recv and $perm_read) and ($abort or $loader) and ($cmd_exfil or $cmd_fwd)
}

rule Android_Overlay_Spyware_Indicators : android spyware overlay {
    meta:
        author = "AegisGuard"
        description = "Detects Android accessibility abuse and overlay spyware command strings"
        severity = "high"
    strings:
        $c1 = "disable_play_protect" ascii nocase
        $c2 = "keylog_start" ascii nocase
        $c3 = "steal_pin" ascii nocase
        $c4 = "cmd_overlay" ascii nocase
        $c5 = "anti_uninstall" ascii nocase
        $c6 = "hide_app_icon" ascii nocase
    condition:
        filesize < 30MB and 2 of them
}

rule Suspicious_Reverse_Shell_Script : script backdoor shell {
    meta:
        author = "AegisGuard"
        description = "Detects common Unix/Linux reverse shell command patterns"
        severity = "high"
    strings:
        $bash_tcp = "/bin/bash -i >& /dev/tcp/" ascii nocase
        $sh_tcp = "/bin/sh -i >& /dev/tcp/" ascii nocase
        $nc_sh = "nc -e /bin/sh" ascii nocase
        $nc_bash = "nc -e /bin/bash" ascii nocase
        $mkfifo = "mkfifo /tmp/f; cat /tmp/f" ascii nocase
        $py_pty = "pty.spawn(\"/bin/sh\")" ascii nocase
    condition:
        filesize < 5MB and any of them
}

rule Obfuscated_PowerShell_Dropper : script dropper powershell {
    meta:
        author = "AegisGuard"
        description = "Detects encoded PowerShell download-and-execute dropper cradles"
        severity = "high"
    strings:
        $ps = "powershell" ascii wide nocase
        $enc1 = "-encodedcommand" ascii wide nocase
        $enc2 = "FromBase64String" ascii wide nocase
        $dl1 = "DownloadString(" ascii wide nocase
        $dl2 = "DownloadFile(" ascii wide nocase
        $exec1 = "Invoke-Expression" ascii wide nocase
        $exec2 = "IEX(" ascii wide nocase
    condition:
        filesize < 10MB and $ps and (1 of ($enc*)) and (1 of ($dl*)) and (1 of ($exec*))
}

rule Suspicious_Android_Shell_Dropper : android script dropper {
    meta:
        author = "AegisGuard"
        description = "Detects shell scripts downloading and executing binaries inside temporary Android directories"
        severity = "high"
    strings:
        $tmp1 = "/data/local/tmp/" ascii
        $tmp2 = "/tmp/" ascii
        $chmod = "chmod 777" ascii
        $chmod_x = "chmod +x" ascii
        $dl_wget = "wget " ascii nocase
        $dl_curl = "curl " ascii nocase
    condition:
        filesize < 2MB and (1 of ($tmp*)) and (1 of ($chmod*)) and (1 of ($dl_*))
}
