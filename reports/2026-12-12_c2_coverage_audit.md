# C2 coverage audit — 2026-12-12

Goal: prove that every risky sample in the corpus has a confirmed command-and-control (C2) channel, and that no packed/encrypted sample slipped through static triage.

## Result
| | |
|---|---|
| Samples in corpus | 190 |
| Risky (SMS/accessibility/overlay/packed or known family) | 119 |
| Risky with at least one confirmed C2 (static or dynamic) | 115 |
| Explained without C2 | 4 — a WAP-push helper tool, an empty builder template, an SMS-command-only RAT (no network C2 by design), and a crash-on-start packed app whose payload never loads |
| Archives/kits re-verified | 35 |
| Packed samples | 52 (all unpacked statically or by memory dump) |
| New C2 discovered during the audit | 0 — every C2 was already in the feed |

## Method
1. **Static sweep** (`tools/packer_sweep.py`) over all APKs: packer libraries, stub-DEX + high-entropy asset pairs, DEX/APK inside assets, string-encryption and reflection density, anti-analysis strings, multidex, zip tricks (fake *encrypted* flag, overlapped entries, SignatureKiller). The sweep reads zip entries itself so that the fake-encryption flag and overlaps cannot hide content from the analyst (Android ignores both).
2. **Dynamic runs** with the anti-evasion profile for every packed/suspicious sample; traffic captured in the sinkhole; **memdex** (out-of-process `/proc/<pid>/mem` DEX dumper) at three points of each run to recover payloads that never touch disk. 9/9 dumps succeeded, including Velora whose native stub kills any Frida-instrumented process.
3. **Evasion-indicator scan** of each dumped payload (root/emulator/debugger/hook checks) to confirm nothing short-circuited the run.
4. Cross-check of every risky sample against the infrastructure database.

## Findings worth noting
* Fake `encrypted` zip flags on 72 samples and overlapped entries on 15 — enough to break several common analysis tools while running fine on Android.
* 52 samples carry an encrypted payload disguised as a `.proto`, `.bin` or `.txt` asset; one family key (Velora) decrypts all of its builds.
* Memory dumps of CatX/Spider processes returned the Android System WebView DEX rather than a payload — those families are not packed; their code lives in the main `classes.dex`. Dumps are now hashed against known system DEX before analysis.
* Zirex (Dolatyar) reports root/hook/emulator telemetry to its C2 and terminates only on hook detection; an out-of-process dumper is therefore sufficient.

Follow-up write-up: [`2026-12-12_payload_deep_dive.md`](2026-12-12_payload_deep_dive.md).
