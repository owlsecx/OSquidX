<h1 align="center">🦉 OSquidX</h1>

<p align="center"><b>Squid Proxy Configuration Hardening Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONet"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSquidX is an offline, read-only Squid proxy configuration hardening auditor for both forward and reverse deployments. It parses squid.conf (with include globs and continuations), evaluates http_access rules for open-proxy and SSRF exposure, and reviews SSL-Bump, authentication, cache-manager and peer settings. Secrets are masked throughout, and findings mapped to CWE/MITRE are exportable as TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- Stdlib squid.conf parser with line continuation, include globs (conf.d/*.conf) and loop detection
- http_access evaluator: allow-all, missing deny-all, open proxy, CONNECT !SSL_ports, cloud-metadata SSRF
- SSL-Bump & TLS review: sslproxy_cert_error, DONT_VERIFY_PEER, tls-min-version, weak ciphers, CA key perms
- Auth helper checks: basic over cleartext, passwd file perms, credentialsttl, LDAP/NTLM bind secrets
- cachemgr_passwd, ICP/HTCP/SNMP, cache_peer login=, accel vhost relay and logging/privacy checks
- Secrets masked, offline --root trees, CWE+MITRE mapping and TXT/MD/JSON/CSV/SARIF export with CI gates

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSquidX.git
cd OSquidX
pip install .          # installs the `OSquidX` command
# or run it without installing:
python3 -m osquidx
```

## 🚀 Usage

```bash
OSquidX                                  # interactive menu
OSquidX --scan -f sarif -o squid.sarif
OSquidX -c /etc/squid/squid.conf --min-severity medium
OSquidX -r /mnt/image --fail-on high --json
OSquidX --demo
OSquidX --help

# without installing:
python3 -m osquidx --help
```

## 🗂️ Project layout

A Python package (`osquidx/`): `audit`, `checks`, `cli`, `config`, `constants`, `demo`, `deps`, `discovery`, `entry_point`, `export`, `finding_model`, `interactive`, `knowledge`, `masking`, `menu`, `parser`, `paths`, `render`, `rules`, `save`, `templates`, `ui`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSquidX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
