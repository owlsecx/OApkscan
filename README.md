<h1 align="center">🦉 OApkscan</h1>

<p align="center"><b>APK / IPA / AAB Static Analysis Engine</b><br/>
permissions · secrets · malware · obfuscation · certificates · entropy · C2 · stalkerware</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OMobile-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OMobile"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OApkscan/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only apps you own or are authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OApkscan is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

Point OApkscan at an `.apk`, `.ipa` or `.aab` and it pulls the thing apart statically — no install, no emulator, no network required. It reads the manifest, scores the permission set, hunts for hardcoded secrets and C2 indicators, measures DEX entropy to flag packers, inspects the signing scheme and certificate, spots ad/tracking SDKs, and rolls everything into a single risk score with a readable breakdown.

Out of the box it works on the Python standard library alone. If you happen to have `androguard`, `cryptography`, `yara` or `requests` installed it will quietly use them for deeper parsing — but nothing is required.

---

## ✨ Features

- **Permissions** — dangerous combos, exported components, deep links, intent filters
- **Secrets** — API keys, tokens, private keys, cloud credentials via pattern matching
- **Malware signals** — known bad packages, C2 URL/IP patterns, stalkerware permission combos
- **Obfuscation & packing** — DEX entropy analysis, multi-DEX heuristics, sparse-string detection
- **Certificates** — fingerprints, v1/v2 signing scheme, self-signed and debug-cert checks
- **Reporting** — console, `json`, `txt`, `csv`, `html`; single file or batch over a directory
- **VirusTotal** — optional hash lookup with `--vt` (needs `VT_API_KEY`)

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OApkscan` from the
[v1.0 release](https://github.com/owlsecx/OApkscan/releases/tag/v1.0):

```bash
chmod +x OApkscan
./OApkscan
```

**From source:**

```bash
git clone https://github.com/owlsecx/OApkscan.git
cd OApkscan
python3 OApkscan --help
```

---

## 🚀 Usage

```bash
python3 OApkscan                 # interactive menu
python3 OApkscan -f app.apk      # analyse one file
python3 OApkscan -f app.ipa -o report.html --format html
python3 OApkscan -d ./apks --threads 8 --min-score 35
python3 OApkscan -f app.apk --vt
```

Run `python3 OApkscan --help` for the full flag list.

Run `./OApkscan` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
OApkscan
oapkscan/
oapkscan/__init__.py
oapkscan/__main__.py
oapkscan/analysis.py
oapkscan/apk.py
oapkscan/batch.py
oapkscan/cli.py
oapkscan/common.py
oapkscan/deps.py
oapkscan/ipa.py
oapkscan/models.py
oapkscan/report.py
oapkscan/risk.py
oapkscan/state.py
oapkscan/ui.py
oapkscan/util.py
oapkscan/vt.py
```

---

## 🔍 Transparency

OApkscan is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OApkscan/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
