# Disclosure & publication policy

**Purpose.** This repository exists so defenders (telecom SOCs, banks, antivirus vendors, CERTs, researchers) can detect and block the campaigns we track. It is not a malware archive.

**Published:** attacker-controlled infrastructure (domains, IPs, URLs, Firebase project numbers, Telegram bot IDs, crypto wallets), cryptographic hashes of malicious APKs, detection rules, reverse-engineering write-ups of malware behaviour and protocols, aggregate statistics, and our own defensive tooling.

**Never published:** malware binaries or unpacked payloads; attacker panel source code or builders; any credential, token or key found in samples; anything captured from victims (the lab's sinkhole discards victim-side data; our analysis phones carry no real data); phone numbers, national IDs, card numbers; private Telegram invite links or chat dumps; the real identity of any person. Operator contact numbers extracted from malware configs are kept internally and shared only with the relevant providers.

**Timing.** Indicators are published after the corresponding takedown request has been filed with the provider. Detection rules may lag a few days so that takedowns land first.

**Corrections.** Legitimate services abused by attackers (e.g. public geo-IP APIs, CDNs, legitimate Iranian web services embedded as decoys) are excluded; if you find one listed, open an issue and it will be removed quickly.

**Legal.** All collection is passive: no logins to attacker panels, no purchases, no contact with operators, no exploitation of attacker systems. Samples were received from the public through our report bot or collected from public sales channels.
