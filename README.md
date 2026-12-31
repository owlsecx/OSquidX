<h1 align="center">🦉 OSquidX</h1>

<p align="center"><b>Squid Proxy Configuration Hardening Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSquidX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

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
- Secrets masked, offline --root trees, CWE+MITRE mapping and HTML / TXT / Markdown/JSON/CSV/SARIF export with CI gates
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any Squid setting is refused instead of graded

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
OSquidX --root ./image -o report.html            # the file name decides the format
OSquidX --root ./image --accept accepted.json    # known exceptions, see below
OSquidX --root ./image --baseline old.json       # new and resolved findings
OSquidX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a Squid configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OSQ-040", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`osquidx/`): `audit`, `checks`, `cli`, `config`, `constants`, `demo`, `deps`, `discovery`, `entry_point`, `export`, `finding_model`, `interactive`, `knowledge`, `masking`, `menu`, `parser`, `paths`, `render`, `rules`, `save`, `templates`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSquidX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
