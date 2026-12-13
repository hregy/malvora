# Deep analysis of dumped payloads — 2026-12-12/13

Scope: the 11 DEX files in `intel/unpacked/` (7 unique by SHA-256), decompiled with jadx 1.5 (checksum of the two Velora memory dumps had to be re-computed first — memdex dumps carry the in-memory adler32). Static only; nothing was run.

| dump | unique sha256 (payload) | what it really is |
|---|---|---|
| velora_c2ac5f0e | 5db25081… | **Velora core** (`com.velora.cloud`, protobuf RPC) |
| velora_00926bd8 | bd8fcc3e… | Velora core, identical code, package renamed `org.engine` (build com.learnsphere.pathfinder) |
| funytun_0f2f07a6 / packed_0f2f07a6 | 5548f0c4… | funytun SMS stealer, C2 `powerofsky.site` (+ Cloudflare edge-IP prober, 34 hard-coded 188.114.x/104.x/172.67.x IPs) |
| unknown_75d9d81e | 49660cd7… | same funytun build, C2 `jojekoskesh.space` |
| packed_50b0d681 (Dolatyar) | bd4dc5b0… | **Zirex** RAT (`com.zirex.*`, Kotlin/ktor), C2 `er.rdomers.buzz`, geo check `ipnumberia.com/api/ip` |
| packed_8364b7d3 (Delfan) | b6b5a894… | **NOT malware** — pirated-movie streaming app (`com.delfan.madp2`, API `googfilmazapp<N>downfilmmedis.xyz`), zero SMS/accessibility API → reclassified out of scope |
| catx_5d6530c0 = catx_c0dcc277 = packed_db50fe2a = unknown_7af64648 | d563fa1e… | **Android System WebView** (`com.android.webview.chromium`, 3 872 classes). memdex picked up the WebView provider dex loaded into the CatX/Spider processes, not a malware payload. The CatX and Spider code lives in their main classes.dex (B4A / Java) and was already analysed statically; their C2s are in `infra.json`. Lesson: memdex output must be filtered against known system dex hashes — added to the audit checklist below. |

## 1. Velora — full C2 protocol (from `com.velora.cloud.rpc.*`)

Transport: HTTPS POST, `Content-Type: application/protobuf`, gzip above 1 KiB, OkHttp. Base URL = `https://<domain>` (plain `http://` only if the domain is a bare IP). Endpoints: **`/GetSettings`** (3 retries, tolerates CF 502/520–525), **`/SendData`**, **`/UploadFile`** (files: gallery, screenshots; `FtRequest{port_info, meta_data, signature, nonce, androidId}`), **`/Gateway`** (downloads a zip with `main.html` that is rendered from `files/gateway/` in a WebView = the fake bank/login page; results come back as `WEB_LOGIN` / `SEND_WEB_DATA`).

Every request: `Request{request_data, port_info{domain, port_id}, device_info, meta_data{msg_id, bank_code, path, package_name, package_version, icon_state, custom_fields}, signature, nonce}` — signature is HMAC-SHA256 keyed with the per-build `port_id`.

`RequestData` oneof: FIREBASE(token,new,wepod,banks) · PING · USSD_RESPONSE · SMS_RESPONSE · SMS_BULK_RESPONSE(total/invalid/duplicates/sent/failed, file, sent_type) · ERROR · NEW_BANK_DATA · NEW_SMS(sender, body, simSlot, senderName) · LAST_SMS · NEW_NOTIF(title,text,pack) · STATUS_CHANGE · ICON_STATUS_CHANGE · SILENT_MODE_STATUS_CHANGE · HIDE_ALL_STATUS_CHANGE · MAP_BALANCES(data, wepod, saderat) · PERMISSIONS(battery_opt, accessibility, contacts, call, read_sms, send_sms, write_contacts, gallery) · ACTION(action, message, file, batch_files).

`DeviceInfo`: androidId, androidVersion, battery, brand, model, screen, sim1/sim2 carrier + status + displayName + **number**, volume, permissions.

Server→client `Settings` proto: domain, auto_target, auto_text, **offmode, offmode_pattern, offmode_phone**, automations[], jwt, auto_start_initial_delay.

Internal worker actions (`n1`): FIRST_INSTALL, FETCH_DOMAIN, FETCH_SETTINGS, HEARTBEAT, NEW_FCM_TOKEN, NEW_FIREBASE_EVENT, NEW_SMS_EVENT, REPORT_SMS, RESEND_SMS, RETRY_OFFLINE, SMS_STATUS_UPDATE, START_AUTO_SMS, USSD_RESPONSE, HANDLE_AUTOMATION, AUTOMATIONS, PERMISSIONS_UPDATE, HIDE, WEB_LOGIN, SEND_WEB_DATA, ERROR. Scheduled through WorkManager (CoreWorker / HeavyWorker / StartupWorker / WatchdogWorker + HeartbeatReceiver, SystemEventsReceiver) — survives reboot and Doze.

### 1a. Config storage & crypto (how the C2 is hidden)
The loader decrypts the asset `app_config.cfg` and writes three files into `code_cache/`: **`d1.dat` = base C2 domain**, **`d2.dat` = C2 domain used when a VPN is active** (`NetworkCapabilities.hasTransport(VPN)` → different host, so a filtered/VPN'd victim still reaches the panel), **`d0.dat` = JSON settings** (`port_id`, `offmode`, `offmode_pattern`, `offmode_active`, `webviewurl`, `permission_force`, `use_socket`, `gateway`, `default_icon`, `fake_apps`, `permissions{}`, `build_id`, `signature`). The payload maps `data.txt/dd.txt/ddv.txt → d0/d1/d2.dat` (`e8`), decrypts with **AES-256-CTR**, key/nonce derived from a chain of 26 tiny classes (`d41` + `hs0..ns0` byte arrays XOR 0x55 → base64 → key=dec[8:40], nonce=dec[40:48]‖0⁸).

Recovered key (identical in both builds → **one builder, one key for the whole Velora family**): `5160766a1e9a59ec42be90d9c9f7aa7bca7245abb3d3716e9b0178acef6dd2ef`, nonce `93b3a259ea954395`. Tool: `tools/velora_assets_decrypt.py` (works on APKs carrying `dd/ddv/data.txt`); for the newer `app_config.cfg` loader the lab now captures `code_cache/*.dat` live via the new **appdata** step (see §5) and decrypts the same way.

Decrypted from live runs 2026-12-13:
| build | d1 (C2) | d2 (C2 on VPN) | port_id | offmode phone (operator SIM) | offmode_pattern |
|---|---|---|---|---|---|
| c2ac5f0e (com.velora.cloud) | api.enchancedbased.cfd | api.jaliliwebsites.click | 6a4560ec4767b31d6b5ec3ef | +98 <phone-redacted> (**new**) | 19lJT |
| 00926bd8 (com.learnsphere.pathfinder, «کارت پستال») | api.bemeabolytr.click | api.jaliliwebsites.click | 6abc3aad3585e50a693a9047 | +98 <phone-redacted> (known) | AVdg9 |

All three domains were already in `infra.json` (decrypted earlier from ddv.txt builds) — **no missed C2**. `api.jaliliwebsites.click` is the shared VPN-path C2 of ≥3 builds → the single most valuable Velora takedown target (Cloudflare + Dynadot, already reported; keep pushing).

### 1b. Off-mode: SMS-to-operator fallback
When `offmode` is on (set by settings JSON, by an SMS command, or when the server is unreachable), every stolen SMS is **forwarded as an SMS** to `+98<offmode_phone>` in the format `ꜰ: <sender>\nꜱ: <sim slot>\n<body>` (`c20`). Incoming SMS whose body starts with `offmode_pattern` (5 chars) are treated as operator messages. Operator SMS commands must be prefixed with a **5-char HMAC token** = base32-ish(HMAC-SHA256(port_id, android_id))[:5] (alphabet `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`), so a third party cannot drive the bot by SMS.

SMS command set (`ic0`): `balances`, `domain <new C2>`, `vpndomain <new C2>`, `gallery`/`gallery2 [count]`, `inbox`/`inboxs`, `outbox`/`outboxs`, `search`, `send <phone> <text>`, `silent`/`unsilent`, `ussd <code>`, `use <sim>`, `off`, `offline`, `on <phone> [slot]` (enables off-mode), plus `enc` (encrypted payload variant). ⇒ the operator can **re-point the C2 by sending one SMS** to an infected phone — takedowns must therefore cover the operator SIM numbers too (we record them, we never contact them).

### 1c. Targeting
- Bank notification parsing (`jw.a`): Mellat, Melli, Resalat, Saderat, Keshavarzi, WePod, Maskan, Melal → `MAP_BALANCES`, `NEW_BANK_DATA{BankName, Address, Balance, Date, AccountNumber}` scraped from SMS/notification text (`lw.e`).
- **Crypto-exchange census** (`jw.b`, 48 packages: Nobitex, Wallex, Bitpin, Tabdeal, OKEx-Iran, Ramzinex, Excoino, Exir, Tetherland, TrustWallet, TronLink, Atomic …): on first install the list of installed exchange apps is sent as `ACTION` message → victims with crypto are flagged for the operator.
- Contacts dump (`lw.g`, pretty-printed box), gallery/DCIM upload, screenshots (`/UploadFile`), USSD, bulk SMS sending (`SMS_BULK_RESPONSE` with per-number accounting = the "SMS farm" feature), icon swap (`default_icon: chrome`), hide icon, silent mode, fake-app overlays (`fake_apps`).
- Anti-analysis is **telemetry, not blocking**: `isDebuggerConnected`, `goldfish/generic`, Xiaomi/Huawei autostart detection (`nn1.u`) only change behaviour; the native stub `libnova*.so` is what crashes under frida. Our harden profile passes (9/9 memdex runs).

## 2. Zirex (= Dolatyar 50b0d681) — Velora's Kotlin sibling
`com.zirex.*` + 797 obfuscated `z.*` classes, ktor client, WorkManager (`BackgroundCommandWorker`, `HourlyWakeWorker`, `PersistenceWorker`, `WatchdogService`, `KeepAliveWidget`), a stub **SyncAdapter/Authenticator** for persistence, FCM for wake-ups. C2 `https://er.rdomers.buzz/` (paths `/ports/`, `/screenshots/`, `cmd_router`), geo-IP via `https://ipnumberia.com/api/ip`.
Command set (`Z8`): `sendsms`, `ussd`, `allsms`, `lastsms`, `searchsms`, `banksms`, `cardnumbers`, `balance`, `userphone`/`phoneall`, `hide`/`unhide`, `changeicon {chrome|youtube|telegram|googleplay|samsung|google}`, `silent`, `offmode`/`offmodeoff`, `offline`/`offlineoff`, `power`, `reinsert`, `fullinfo`, `stop`; keep-alives `heartbeat`, `pingone`, `pingall`, `firstinstall`/`oldinstall`.
Anti-analysis (`z.Sb`): computes `emulator_score` (genymotion/vbox/nox/bluestacks/ranchu/goldfish/test-keys), `root` (su paths, `/sbin/.magisk`), `hook` (frida/xposed/substrate), `debugger`, `pin_ok`, `apk_integrity_ok` and **reports all of it to the C2**; it only self-terminates on `hook`. Same crypto-exchange list and same off-mode/silent vocabulary as Velora → assessed as the **same developer lineage** (Velora RaaS → Zirex rewrite).

## 3. funytun (0f2f07a6 / 75d9d81e)
Confirmed: identical code, only the C2 differs (`powerofsky.site` vs `jojekoskesh.space`); FCM; TLS pinning; fetches `https://ipify.ir` for geo; probes 34 Cloudflare edge IPs and uses the fastest as SNI-fronting for the C2. Hostinger/Cloudflare reports already sent 12-12.

## 4. Verdict changes
- 8364b7d3 (Delfan): `packed (unknown family)` → **out of scope — pirate streaming app**, risky=false.
- db50fe2a / 7af64648 (Spider), 5d6530c0 / c0dcc277 (CatX): payload dump = WebView; families unchanged, C2 unchanged.
- New infra item: operator SIM `<phone-redacted>` (Velora off-mode, build c2ac5f0e) → `infra.json` kind `offmode-sms`.

## 5. Lab improvements made during this analysis
- **appdata step** in `device_job.py`: after the dex dump, copies `/data/data/<pkg>/{code_cache,files,shared_prefs,databases,cache,no_backup}` (files < 2 MB) into `<run>/appdata/` — captures decrypted configs, prefs, SQLite DBs for every family from now on.
- `tools/velora_assets_decrypt.py` — decrypts Velora `dd/ddv/data.txt` or `d0/d1/d2.dat` with the recovered family key.
- Audit checklist addition: hash every memdex dump against known system dex (WebView, GMS) before calling it a payload.
