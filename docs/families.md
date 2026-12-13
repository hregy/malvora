# Tracked families (public summary)

| Family | Speciality | Typical lures | Monetisation | Technical notes |
|---|---|---|---|---|
| **Velora / Vision** | SMS & OTP stealer, banking data scraper; the largest network | wedding invitation, subsidy decile, "sigheh" dating, free Yalda internet, PDF/photo viewers | Malware-as-a-service: 30-day panel ≈ US$80 (paid in TRX); card cash-out | Protobuf C2 (`/GetSettings`, `/SendData`, `/UploadFile`, `/Gateway`), per-build `port_id` HMAC, encrypted config assets (AES-CTR, one family key), **separate C2 domain used when a VPN is active**, off-mode SMS-to-operator fallback, SMS command channel, census of 48 Iranian crypto-exchange apps, bulk-SMS farm feature, native anti-Frida stub |
| **Zirex** (a.k.a. Dolatyar) | Kotlin rewrite of the same tool set | government-subsidy ("دولت‌یار") app | panel rental | ktor client, WorkManager + SyncAdapter persistence, telemetry of root/hook/emulator sent to C2, commands `sendsms ussd allsms banksms cardnumbers balance hide changeicon silent offmode…` |
| **Lebeka** | fake judicial notice ("ابلاغیه") | "electronic notice", "Sana" | account draining with second password | B4A, C2 address dead-dropped in a GitHub text file (removed), Iranian hosting to dodge filtering |
| **CatX** | remote control + simultaneous bank phishing site | office circulars, monthly report cards, lost documents | builder sales | hidden icon, 30-second command polling, XOR+HMAC config, Hostinger behind Cloudflare |
| **Spider** | free builder → many low-skill customers | games, "loan" tools, Yalda internet | free builder, paid panel | FCM command channel, panels under `/data/<owner>/rat/<customer>/`, 2 600+ members in the sales channel |
| **funytun** | packed SMS stealer with Cloudflare edge scanner | BtcMiner, caller-ID, digital postcard | access rental | payload in `zzconf_payload.bin`, probes 34 Cloudflare edge IPs and picks the fastest, FCM, TLS pinning |
| **xnotice / Netix** | panel on Cloudflare Workers | notices, government alerts | selling access to infected phones | commands stored in Workers KV |
| **SMS farms / tax & judicial lures** | mass SMS sent from victims' phones | welfare package, fines, tax links | selling lines & sending panels, cheap `.click`/`.sbs` domains | multi-day domains, pages that both harvest cards and serve the APK |

Prices were read from public sales channels; nothing was purchased.
