

#!/usr/bin/env python3
# ============================================================
#     OSquidX — Squid Proxy Configuration Hardening Auditor
#   Forward / Reverse Proxy | http_access | SSL-Bump | Auth
#    Open Proxy | CONNECT | Cache Manager | Peers | Logging
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Stdlib squid.conf parser — line continuation, include
#          globs (conf.d/*.conf), loop detection, quoted ACL files
#   [NEW]  http_access evaluator — allow all, missing deny all,
#          open proxy, CONNECT !SSL_ports, Safe_ports, manager,
#          to_localhost / to_linklocal (cloud metadata SSRF)
#   [NEW]  SSL-Bump & TLS — sslproxy_cert_error, DONT_VERIFY_PEER,
#          tls-min-version, weak ciphers, sslcrtd db & CA key perms
#   [NEW]  Auth helpers — basic over cleartext, passwd file perms,
#          credentialsttl, LDAP bind secrets, keytab, NTLM
#   [NEW]  cachemgr_passwd, ICP / HTCP / SNMP, cache_peer login=,
#          accel vhost relay, privacy headers, logging, cache_dir
#   [NEW]  Secrets masked everywhere; --root offline trees; CWE + MITRE
#   [NEW]  Export TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  Self-test --demo, CI gates --fail-on / --min-severity
# ============================================================

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import glob
import gzip
import io
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
