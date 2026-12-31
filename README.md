<h1 align="center">🦉 OApkscan</h1>

<p align="center"><b>APK / IPA / AAB Static Analysis Engine</b><br/>
permissions · secrets · malware · obfuscation · certificates · entropy · C2 · stalkerware</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OMobile-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OApkscan/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only apps you own or are authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OApkscan is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

Point OApkscan at an app and it pulls the thing apart statically — no install, no emulator, no network required. It reads the compiled manifest and the tables of the code files itself, weighs permissions by what they allow together, looks at the methods the code refers to, hunts for keys and suspicious servers, inspects signature schemes and certificates, and rolls everything into one score with a readable breakdown.

It works on the Python standard library alone. What could not be read is said, and a file that is no app gets no verdict instead of a clean one.

---

## ✨ Features

- **Formats** — `.apk`, `.aab`, bundles (`.xapk`, `.apks`, `.apkm`) and `.ipa`
- **Permissions** — what they allow together, services for accessibility and administrator rights, open components, deep links
- **Code** — the methods an app refers to (SMS, screen recording, loading further code …) and names of known malware, also inside other apps
- **Secrets and servers** — keys, tokens, private keys; servers by number, dynamic name or in the Tor network
- **Packers and tricks** — known packers, encrypted or missing code, hidden code files, archives built to mislead
- **Signatures** — schemes v1, v2, v3 with subject, validity and fingerprints of the certificate (the signature itself is not checked)
- **iOS** — privacy keys, entitlements out of the code signature, enterprise profiles, injected libraries, App Store encryption
- **Accepted findings** — a JSON list with reason and end date
- **Reporting** — console, `json`, `txt`, `csv` and a self-contained `html` page; one file or a whole folder
- **VirusTotal** — optional lookup of the SHA-256 with `--vt` (needs `VT_API_KEY`); nothing else is ever sent

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OApkscan` from the
[v2.0.0 release](https://github.com/owlsecx/OApkscan/releases/tag/v2.0.0):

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
python3 OApkscan -f app.ipa -o report.html
python3 OApkscan -d ./apks --threads 8 --min-score 35 -o all.json
python3 OApkscan -f app.apk --accept accepted.json
VT_API_KEY=… python3 OApkscan -f app.apk --vt
```

Other options: `--format`, `--no-color`, `--log-level`, `--log-file`; `--help` lists every one.
Exit code: 0 fine, 3 SUSPICIOUS or worse, 1 failed or not judged, 2 wrong option.

| Score | Verdict |
|---|---|
| 0–14 | CLEAN — nothing that stands out |
| 15–34 | LOW RISK |
| 35–59 | SUSPICIOUS |
| 60–79 | HIGH RISK — behaves like malware |
| 80–100 | MALICIOUS — only for software known by name |

### Accepted findings

```json
[
  {"rule": "permission", "where": "com.example.camera", "reason": "a camera app", "expires": "2027-06-30"}
]
```

`where` is compared with the package, the file name, its SHA-256 and the detail of a finding and may use `*`
and `?`; `expires` is optional. Accepted findings are not counted but stay listed.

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
oapkscan/accepted.py
oapkscan/analysis.py
oapkscan/apk.py
oapkscan/batch.py
oapkscan/binxml.py
oapkscan/certs.py
oapkscan/cli.py
oapkscan/common.py
oapkscan/dex.py
oapkscan/htmlkit.py
oapkscan/identity.py
oapkscan/interrupt.py
oapkscan/ipa.py
oapkscan/macho.py
oapkscan/models.py
oapkscan/report.py
oapkscan/risk.py
oapkscan/strings_scan.py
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
