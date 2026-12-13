# Velora / Vision — C2 protocol & operator channels

Reverse-engineered from two memory-dumped payload builds (packages `com.velora.cloud` and an `org.engine`-renamed copy) in December 2026. Schema: [`velora_c2.proto`](velora_c2.proto).

## Transport
* HTTPS `POST`, `Content-Type: application/protobuf`, gzip for bodies > 1 KiB, OkHttp. `http://` is used only when the configured host is a bare IP.
* Endpoints: `/GetSettings` (retried 3×, tolerates Cloudflare 502/520–525), `/SendData`, `/UploadFile` (gallery, screenshots), `/Gateway` (downloads a zip whose `main.html` is rendered in a WebView from `files/gateway/` — the fake bank/login page; results are posted back as `WEB_LOGIN` / `SEND_WEB_DATA`).
* Every request carries `port_info{domain, port_id}` and an HMAC-SHA256 `signature` keyed with the per-build **`port_id`**.

## Where the C2 lives
The dropper decrypts the asset `app_config.cfg` (older builds: `dd.txt`/`ddv.txt`/`data.txt`) into three files in `code_cache/`:
* `d1.dat` — base C2 domain,
* `d2.dat` — **C2 domain used when a VPN is active** (`NetworkCapabilities.hasTransport(VPN)`), so victims behind a VPN are routed to a second host,
* `d0.dat` — JSON settings: `port_id`, `offmode`, `offmode_pattern`, `offmode_active`, `webviewurl`, `permission_force`, `use_socket`, `gateway`, `default_icon`, `fake_apps`, `permissions{}`, `build_id`, `signature`.

Cipher: AES-256-CTR. Key and nonce are assembled from ~26 tiny classes (constant byte arrays XOR 0x55 → base64 → slices). The key is **the same in every build analysed**, i.e. one builder; see `tools/velora_assets_decrypt.py`.

## Off-mode (SMS fallback) and the SMS command channel
When `offmode` is on (settings, SMS command, or server unreachable) every intercepted SMS is forwarded **as an SMS** to the operator's `offmode_phone` in the form `ꜰ: <sender>` / `ꜱ: <sim slot>` / `<body>`. Incoming SMS that start with the 5-character `offmode_pattern` are operator messages. Commands must be prefixed with a 5-character token derived from `HMAC-SHA256(port_id, android_id)` (alphabet `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`), so third parties cannot drive the implant.

SMS commands: `balances`, `domain <host>`, `vpndomain <host>`, `gallery`/`gallery2 [n]`, `inbox`/`inboxs`, `outbox`/`outboxs`, `search`, `send <phone> <text>`, `silent`/`unsilent`, `ussd <code>`, `use <sim>`, `on <phone> [slot]`, `off`, `offline`, `enc`.
**Defender takeaway:** the operator can re-point the C2 of every infected phone with one SMS, so a domain takedown alone does not neutralise an infection.

## Capabilities seen in code
Bank SMS/notification scraping for Mellat, Melli, Resalat, Saderat, Keshavarzi, WePod, Maskan, Melal (`MAP_BALANCES`, `NEW_BANK_DATA`); census of 48 installed crypto-exchange/wallet apps sent on first run; contacts dump; gallery/DCIM upload; screenshots; USSD; bulk SMS sending with per-number accounting (SMS-farm feature); icon swap (`default_icon: chrome`); hide icon; silent mode; fake-app overlays; WorkManager-based persistence (`CoreWorker`, `HeavyWorker`, `StartupWorker`, `WatchdogWorker`, heartbeat receiver).

Internal action names: `FIRST_INSTALL FETCH_DOMAIN FETCH_SETTINGS HEARTBEAT NEW_FCM_TOKEN NEW_FIREBASE_EVENT NEW_SMS_EVENT REPORT_SMS RESEND_SMS RETRY_OFFLINE SMS_STATUS_UPDATE START_AUTO_SMS USSD_RESPONSE HANDLE_AUTOMATION AUTOMATIONS PERMISSIONS_UPDATE HIDE WEB_LOGIN SEND_WEB_DATA ERROR`.

## Anti-analysis
Telemetry rather than blocking: `isDebuggerConnected`, `goldfish`/`generic` build checks, Xiaomi/Huawei auto-start detection. The native stub `libnova*.so` in the dropper crashes under Frida; an out-of-process memory dumper is enough to recover the payload.
