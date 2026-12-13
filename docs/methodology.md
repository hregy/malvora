# Lab methodology

1. **Intake** — Telegram report bot, e-mail, and passive monitoring of public sales channels/bots (no joining of private groups without an invitation that was itself public, no interaction with sellers).
2. **Static triage** — manifest/permissions, DEX strings, B4A/Kotlin/Flutter detection, embedded configs (`url.txt`/`port.txt`, Firebase `google-services`, Telegram bot IDs), `packer_sweep.py` for packer libraries, fake `encrypted` zip flags, overlapped zip entries and SignatureKiller-style tricks.
3. **Detonation** — a real rooted Android phone on an isolated hotspot; all traffic goes to a mitmproxy sinkhole that answers geo-IP services with Iranian-looking responses and returns valid empty JSON / `ok:true` to Telegram Bot API calls. The phone runs an anti-evasion profile: root manager hidden, developer settings off, Iranian SIM/time-zone properties, special-access permissions pre-granted, early-exit detection and relaunch, indicator scan for root/emulator/hook checks after the run.
4. **Unpacking** — `memdex` reads `/proc/<pid>/mem` from outside the process (no injection, so native anti-Frida stubs don't trigger) and restores wiped DEX headers; Frida is used only when memdex is insufficient. App-private files (`code_cache`, `shared_prefs`, databases) are copied after each run to recover decrypted configs.
5. **Infrastructure mapping** — RDAP/WHOIS, passive DNS, urlscan, Firebase project enumeration, shared-IP and name-server pivots, wallet clustering.
6. **Takedown** — evidence packages to registrars, hosters, Cloudflare, Google (Firebase) and GitHub under the ScamMinder abuse desk; status re-checked with periodic HTTP probes.

## Red lines
No access to attacker panels (even with leaked credentials), no victim data collection or storage, no purchases or messages to operators, no counter-hacking, no identification of individuals, no reporting to entities that could endanger victims.
