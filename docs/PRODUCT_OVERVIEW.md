# Adatech Antivirus — Product Overview & Competitive Positioning

*A plain-English overview you can use to explain and sell Adatech — and an honest look at how it stacks up against ESET and other modern antivirus products.*

Last updated: 2026-12-05 · Version 1.2.0

---

## 1. What Adatech is

Adatech Antivirus is a **fast, modern malware-protection app for Windows 10 and 11**, built from the ground up in **Rust** (the same language used for security-critical systems because it eliminates whole classes of memory bugs).

It is a complete, self-contained security app — not a stripped-down "free scanner." It runs quietly in the background, protects files in real time, and updates itself with one click.

**In one sentence:** *Adatech gives you real-time malware, ransomware, and phishing protection in a lightweight app that respects your privacy and your PC's speed.*

---

## 2. What it actually does (feature by feature)

| Capability | What it means for the user |
|---|---|
| **Real-time file protection** | Watches Downloads, Desktop, Documents and temp folders; scans files the instant they are created, downloaded, or opened. |
| **On-demand scanning** | Full, quick, or custom scans whenever you want. |
| **Ransomware behaviour shield** | Detects the tell-tale pattern of mass file-encryption and stops it before your documents are lost. Tunable sensitivity. |
| **Signature detection** | Matches known malware by hash and byte-pattern (EICAR, real malware families via the threat feeds). |
| **Heuristics** | Flags brand-new or disguised malware by *how it behaves* and what it looks like (suspicious PowerShell, double extensions, high-entropy/packed files), not just by known fingerprints. |
| **PE (program) analysis** | Inspects Windows executables for malicious structure. |
| **Archive scanning** | Looks inside .zip and nested archives (configurable depth) so malware can't hide by being zipped. |
| **Phishing & malicious-URL checks** | Flags known phishing and malware-hosting domains. |
| **Quarantine & safe restore** | Threats are isolated safely; anything flagged by mistake can be restored in one click. |
| **Threat-feed auto-update** | Pulls fresh malware hashes and malicious domains from public threat-intelligence feeds (abuse.ch, URLhaus, and more) on a schedule. |
| **One-click app updates** | The app checks GitHub and installs new versions itself — no reinstalling. |
| **Signed, device-locked licensing** | Every licence is cryptographically signed (RSA-2048) and tied to one PC, so keys can't be forged or shared. |
| **Privacy-first** | No account required to run it, no selling of data, no heavy telemetry. |
| **Light footprint** | Written in Rust; small install, low memory and CPU use. |

### Current threat-intelligence coverage (live)
- **~128,000** malware file hashes
- **~18,000** malicious / phishing domains
- Refreshed automatically from public feeds.

---

## 3. Engineering quality signals

These matter when convincing a technical buyer that it's a *real* product, not a weekend script:

- **Written in Rust** — memory-safe by design; avoids the buffer-overflow bugs that have historically plagued C/C++ security software (including some in big-name AV engines).
- **27 automated tests, all passing** — covering the scanner, heuristics, ransomware detection, signature engine, PE parser, quarantine round-trip, licensing/signature verification, phishing scoring, and the updater. (Run `cargo test` to see for yourself.)
- **Open source** — the full code is public at `github.com/adamu3k/adatech-antivirus`, so anyone can audit exactly what it does. (Most commercial AVs are closed boxes.)
- **Cryptographically signed licensing** — the private signing key never leaves the server; the app verifies signatures with an embedded public key.
- **Reproducible single-file installer** — no bundled junk, no toolbars.

---

## 4. Honest comparison: Adatech vs ESET vs Windows Defender

> I'm keeping this honest on purpose — overselling against a product people can look up will cost you credibility. Here's the real picture.

| | **Adatech** | **ESET** (NOD32 / Internet Security) | **Windows Defender** (built-in) |
|---|---|---|---|
| Real-time protection | ✅ | ✅ | ✅ |
| Ransomware shield | ✅ | ✅ | ✅ (Controlled Folder Access) |
| Heuristic / behaviour detection | ✅ | ✅ (mature) | ✅ |
| Phishing / web protection | ✅ (domain lists) | ✅ (browser integration) | ✅ (SmartScreen) |
| Signature database size | ~128k hashes (public feeds) | Tens of millions (proprietary cloud) | Very large (Microsoft cloud) |
| Cloud reputation lookups | ❌ (not yet) | ✅ (LiveGrid) | ✅ (MAPS) |
| Independent lab certification (AV-TEST / AV-Comparatives) | ❌ (not yet tested) | ✅ (consistently top-rated) | ✅ |
| Firewall / banking mode / parental controls | ❌ | ✅ (higher tiers) | Partial (Windows Firewall) |
| System footprint | Very light (Rust) | Light | Light–moderate |
| Privacy / telemetry | Minimal, no account needed | Standard vendor telemetry | Microsoft telemetry |
| Source code auditable | ✅ Open source | ❌ Closed | ❌ Closed |
| Price | Your pricing ($3/mo, $20/yr, $49 lifetime) | ~$40–60 / year / device | Free |

### Where Adatech genuinely wins
- **Transparency** — open source; nothing hidden.
- **Privacy** — no mandatory account, minimal telemetry.
- **Speed & size** — Rust engine, tiny footprint.
- **Fair, flexible pricing** — including a true **lifetime** option, which ESET does not offer.
- **Device-locked, forge-proof licences** — strong anti-piracy for a small vendor.

### Where the established players are still ahead (be upfront about this)
- **Independent lab scores** — ESET and Defender have years of AV-TEST / AV-Comparatives certifications. Adatech hasn't been through those labs yet.
- **Cloud detection scale** — their proprietary clouds see far more samples per day than public feeds.
- **Extra suite features** — full firewalls, banking protection, parental controls, VPNs in premium tiers.
- **24/7 research teams** pushing updates around the clock.

### The honest positioning line
> *"Adatech is a fast, private, open-source antivirus that covers the essentials every PC needs — real-time, ransomware, and phishing protection — at a fraction of the price, with a lifetime option the big names don't offer. It's ideal as affordable everyday protection, especially for people who value privacy and a light, no-nonsense app."*

Avoid claiming it "beats ESET at detection" — you can't prove that yet, and a knowledgeable person will push back. Sell the **real** advantages: price, privacy, transparency, speed, lifetime licensing.

---

## 5. Who it's a great fit for

- **Friends, family, and everyday home users** who want solid protection without a yearly subscription or a heavy app.
- **Privacy-conscious users** who don't want another data-harvesting program.
- **Budget-conscious buyers** — the lifetime key is a one-time cost.
- **People on older/slower PCs** where heavyweight suites drag performance.

## 6. Who should still consider a big suite
- Businesses needing central management / EDR and compliance.
- Users who specifically want a bundled firewall, VPN, and banking protection in one subscription.
- Anyone who requires independent lab certification for policy reasons.

---

## 7. Quick talking points (for a pitch or a post)

1. **"Real-time protection against malware, ransomware, and phishing."**
2. **"Built in Rust — fast, safe, and light on your PC."**
3. **"Open source — you can see exactly what it does."**
4. **"Your licence is signed and locked to your device, so it can't be stolen or faked."**
5. **"One-click updates — it keeps itself current."**
6. **"Privacy-first: no account required, no data selling."**
7. **"Affordable — and a lifetime key the big brands don't offer."**

---

## 8. The roadmap that closes the gap (optional, for credibility)
If someone asks "what's next?", these are the honest next steps that would move Adatech toward the big players:
- Submit to **AV-Comparatives / AV-TEST** once the detection corpus is larger.
- Add **cloud reputation lookups** for unknown files.
- Add an optional **firewall / network module**.
- Expand the **signature cloud** beyond public feeds.
