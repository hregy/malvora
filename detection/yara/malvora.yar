/*
  MALVORA public YARA rules — Persian-language Android bankers/stealers
  (c) 2026 Webamooz / MALVORA, CC BY 4.0.  https://malvora.webamooz.com
  Target: APK files (zip) and raw DEX files (unpacked payloads / memory dumps).
*/
import "hash"

private rule _apk_or_dex { condition: uint32(0) == 0x04034b50 or uint32(0) == 0x0a786564 }

rule MALVORA_Velora_payload_dex
{
    meta: family = "Velora/Vision" description = "Velora core payload (protobuf C2, off-mode SMS fallback)" date = "2026-12-12" reference = "docs/velora-c2-protocol.md"
    strings:
        $p1 = "/GetSettings" ascii
        $p2 = "/SendData" ascii
        $p3 = "/UploadFile" ascii
        $s1 = "offmode_phone" ascii
        $s2 = "offmode_pattern" ascii
        $s3 = "vpn_domain" ascii
        $s4 = "use_socket" ascii
        $s5 = "START_AUTO_SMS" ascii
        $s6 = "NEW_SMS_EVENT" ascii
        $s7 = "FETCH_DOMAIN" ascii
        $c1 = "com/velora/cloud/rpc" ascii
        $c2 = "application/protobuf" ascii
        $k1 = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" ascii
        $x1 = "io.bitpin.app" ascii
        $x2 = "market.nobitex" ascii
    condition:
        _apk_or_dex and ( 2 of ($p*) and 3 of ($s*) ) or ( $c1 and $c2 ) or ( $k1 and 2 of ($s*) and 1 of ($x*) )
}

rule MALVORA_Velora_dropper_apk
{
    meta: family = "Velora/Vision" description = "Velora dropper: encrypted payload disguised as .proto asset + runtime-properties config + libnova stub" date = "2026-12-12"
    strings:
        $a1 = "assets/app_config.cfg" ascii
        $a2 = "runtime.fingerprint=" ascii
        $a3 = "config.format=runtime-properties" ascii
        $a4 = /assets\/[a-z-]{4,24}\.proto/ ascii
        $n1 = /lib\/arm(64-v8a|eabi-v7a)\/libnova[0-9a-f]{4,8}\.so/ ascii
        $o1 = "assets/dd.txt" ascii
        $o2 = "assets/ddv.txt" ascii
    condition:
        uint32(0) == 0x04034b50 and ( ($a1 and ($a2 or $a3) and ($a4 or $n1)) or ($o1 and $o2) )
}

rule MALVORA_Zirex_RAT
{
    meta: family = "Zirex (Dolatyar)" description = "Zirex Kotlin RAT — Velora lineage" date = "2026-12-12"
    strings:
        $c1 = "com/zirex/" ascii
        $c2 = "ZirexAppCore" ascii
        $c3 = "BackgroundCommandWorker" ascii
        $c4 = "HourlyWakeWorker" ascii
        $s1 = "cmd_router" ascii
        $s2 = "offmodeoff" ascii
        $s3 = "cardnumbers" ascii
        $s4 = "banksms" ascii
        $s5 = "changeicon" ascii
        $s6 = "emulator_score" ascii
        $u1 = "ipnumberia.com/api/ip" ascii
    condition:
        _apk_or_dex and ( 2 of ($c*) or 4 of ($s*) or ($u1 and 2 of ($s*)) )
}

rule MALVORA_funytun_stealer
{
    meta: family = "funytun" description = "funytun packed SMS stealer with Cloudflare edge-IP prober" date = "2026-12-12"
    strings:
        $a1 = "zzconf_payload.bin" ascii
        $u1 = "https://ipify.ir" ascii
        $ip1 = "188.114.96." ascii
        $ip2 = "188.114.97." ascii
        $ip3 = "188.114.98." ascii
        $ip4 = "188.114.99." ascii
        $ip5 = "162.159.135." ascii
        $pk = "com.money.funytun" ascii
    condition:
        _apk_or_dex and ( $a1 or $pk or ( $u1 and 3 of ($ip*) ) )
}

rule MALVORA_CatX_builder
{
    meta: family = "CatX" description = "CatX builder output (hidden-icon RAT + bank phishing)" date = "2026-12-12"
    strings:
        $s1 = "catx" ascii nocase
        $s2 = "/Received.php" ascii
        $s3 = "gallerycatx" ascii
        $b1 = "anywheresoftware.b4a" ascii
    condition:
        uint32(0) == 0x04034b50 and ( ($s3) or ($s1 and $s2) or ($b1 and $s1 and $s2) )
}

rule MALVORA_Lebeka_B4A
{
    meta: family = "Lebeka" description = "Lebeka fake judicial-notice SMS banker (B4A)" date = "2026-12-12"
    strings:
        $b1 = "anywheresoftware.b4a" ascii
        $l1 = "lebeka" ascii nocase
        $l2 = "ابلاغیه" wide ascii
        $l3 = "raw.githubusercontent.com" ascii
        $l4 = "assets/url.txt" ascii
        $l5 = "assets/port.txt" ascii
    condition:
        uint32(0) == 0x04034b50 and $b1 and ( $l1 or ($l2 and $l3) or ($l4 and $l5) )
}

rule MALVORA_Spider_RAT
{
    meta: family = "Spider" description = "Spider free-builder RAT (FCM command channel)" date = "2026-12-12"
    strings:
        $p1 = "com.spider.legend" ascii
        $p2 = "spiderlegend" ascii
        $u1 = "/rat/" ascii
        $u2 = "/data/" ascii
        $f1 = "FirebaseMessaging" ascii
    condition:
        uint32(0) == 0x04034b50 and ( 1 of ($p*) or ($u1 and $u2 and $f1) )
}

rule MALVORA_Persian_SMS_stealer_generic
{
    meta: description = "Generic: Persian lure + SMS interception + Telegram Bot API exfil" date = "2026-12-12"
    strings:
        $t1 = "api.telegram.org/bot" ascii
        $t2 = "sendMessage" ascii
        $t3 = "sendDocument" ascii
        $sms1 = "android.provider.Telephony.SMS_RECEIVED" ascii
        $sms2 = "RECEIVE_SMS" ascii
        $fa1 = "شماره کارت" wide ascii
        $fa2 = "رمز دوم" wide ascii
        $fa3 = "یارانه" wide ascii
        $fa4 = "ابلاغیه" wide ascii
        $fa5 = "کارت عروسی" wide ascii
    condition:
        uint32(0) == 0x04034b50 and $t1 and 1 of ($t2, $t3) and 1 of ($sms*) and 1 of ($fa*)
}
