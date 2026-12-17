<p align="center"><img src="docs/malvora-logo.png" width="160" alt="MALVORA"></p>

# MALVORA — Persian-language Android malware & phishing tracker

**Public threat-intelligence feed of the MALVORA research project** (by [Webamooz](https://webamooz.com), takedowns filed under [ScamMinder](https://scamminder.com)).
Live dashboard: **https://malvora.webamooz.com**

MALVORA collects Android malware that targets Persian-speaking users (SMS/OTP stealers, banking RATs, fake "judicial notice" / "subsidy" / "wedding card" lures), detonates it in an isolated sinkhole lab, extracts the command-and-control infrastructure and files abuse reports with registrars, hosters, Cloudflare, Google and GitHub. This repository publishes everything that is safe to share publicly.

| | |
|---|---|
| Last update | 2026-12-17 |
| Samples analysed | 284 |
| Malware sample hashes published | 131 |
| Network / Firebase indicators | 196 |
| Attacker crypto wallets | 24 |
| Attacker Firebase projects | 25 |
| Takedown requests filed | 87 |

## What is in here

| Path | Content |
|---|---|
| `iocs/indicators.csv` / `malvora_iocs.json` | C2 domains, IPs, URLs, Firebase project numbers, Telegram bot IDs — with family, role, last liveness check and whether a takedown was filed |
| `iocs/samples_sha256.csv` | SHA-256 of malicious APKs (samples themselves are **not** hosted here — look them up on VirusTotal / MalwareBazaar by hash) |
| `iocs/crypto_wallets.csv` | TRON / TON / BTC addresses used by the operators to sell panels and cash out |
| `iocs/malvora_stix21.json` | The same indicators as a STIX 2.1 bundle (MISP / OpenCTI / TIP import) |
| `detection/yara/malvora.yar` | YARA rules for Velora/Vision, Zirex, funytun, CatX, Lebeka, Spider APKs and their unpacked payloads |
| `detection/network/suricata.rules` | Suricata/Snort signatures for the C2 protocols (Velora protobuf endpoints, geo-IP checks, Cloudflare edge probing) |
| `docs/velora-c2-protocol.md` + `velora_c2.proto` | Reverse-engineered Velora C2 protocol (protobuf schema, endpoints, HMAC signing, off-mode SMS fallback, operator command set) |
| `docs/families.md` | Who is who: Velora/Vision RaaS, Zirex, Lebeka, CatX, Spider, funytun, xnotice, SMS farms — specialities, lures, pricing seen in their sales channels |
| `docs/methodology.md` | How the lab works (sinkhole phone, anti-evasion profile, memory DEX dumping, packer sweep) and our red lines |
| `reports/` | Sanitised round reports and the payload deep-dive |
| `tools/` | Defensive tooling: `packer_sweep.py` (APK packer/zip-trick triage), `memdex.c` (DEX dumper from process memory, for rooted lab devices), `velora_assets_decrypt.py` (decrypts Velora's AES-CTR config assets with the recovered family key), `site_build.py` (the dashboard generator) |
| `data/stats.json` | Aggregate statistics behind the dashboard |

## What is deliberately **not** here
No malware binaries or dumped payloads, no attacker panel source code, no credentials/tokens/keys harvested from samples, no victim data of any kind (the lab never collects it), no personal phone numbers, no private Telegram invite links, no identities. See `docs/DISCLOSURE.md`.

## Using the feed
```bash
# domains only, Velora family, still alive at last check
python3 - <<'PY'
import csv; [print(r['indicator']) for r in csv.DictReader(open('iocs/indicators.csv')) if r['type']=='domain' and r['family']=='Velora' and r['last_check']=='up']
PY
yara -r detection/yara/malvora.yar suspicious.apk
```

## Reporting a sample
Got a suspicious APK sent to you over Telegram/SMS? Don't install it — send it to the MALVORA report bot linked on https://malvora.webamooz.com, or e-mail `abuse@scamminder.com`.

## Licence
Data and documents: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Code under `tools/`: MIT. Please credit **MALVORA / Webamooz**.

