

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, json, os, shutil, tempfile
from .audit import audit_targets
from .config import CONFIG
from .export import EXPORTERS
from .masking import mask_secret
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .templates import HARDENED_TEMPLATES
from .ui import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS: List[str] = ["Sup3rS3cretMgrPw", "P4rentPassw0rd", "LdapB1ndS3cret"]

_DEMO_WEAK_MAIN = """# OSquidX demo — deliberately insecure forward + reverse proxy
#  WELCOME TO SQUID 3.5.27
acl localnet src 0.0.0.0/0
acl SSL_ports port 443 1-65535
acl Safe_ports port 80 21 443 1-1024 1025-65535
acl CONNECT method CONNECT
acl blocked dstdomain "/etc/squid/blocked_sites.txt"
acl partners dstdomain "/etc/squid/partners.txt"
acl partner dstdomain .partner.example
acl authed proxy_auth REQUIRED
acl snmppublic snmp_community public

http_access allow manager
http_access allow localnet
http_access allow partner
http_access allow Safe_ports
http_access allow all
http_access deny blocked
http_access deny badguys
http_access deny CONNECT !SSL_ports

http_port 3128
http_port 0.0.0.0:8080 transparent
http_port 80 accel vhost allow-direct
https_port 8443 tls-cert=/etc/squid/ssl/server.pem tls-key=/etc/squid/ssl/server.key \\
    tls-min-version=1.0 cipher=ALL:RC4-SHA:DES-CBC3-SHA:EXP-RC4-MD5

include /etc/squid/conf.d/*.conf
include /etc/squid/missing.d/extra.conf

cachemgr_passwd Sup3rS3cretMgrPw all
cachemgr_passwd none menu shutdown
follow_x_forwarded_for allow all

icp_port 3130
icp_access allow all
htcp_port 4827
htcp_access allow all
snmp_port 3401
snmp_access allow snmppublic

cache_peer parent.example.com parent 3128 0 no-query login=PASS
cache_peer upstream.example.com parent 8080 0 no-query login=parentuser:P4rentPassw0rd
cache_peer secure-parent.example.com parent 3129 0 no-query tls tls-flags=DONT_VERIFY_PEER login=PASSTHRU

via on
forwarded_for on
httpd_suppress_version_string off
strip_query_terms off
log_mime_hdrs on
access_log none
logfile_rotate 0
debug_options ALL,9
cache_effective_user root
cache_effective_group root
cache_dir ufs /var/spool/squid 100 16 256
coredump_dir /tmp
pid_filename /tmp/squid.pid
request_body_max_size 0
dns_v4_first on
ssl_unclean_shutdown on
"""

_DEMO_WEAK_BUMP = """# conf.d/10-bump.conf — insecure TLS interception
http_port 3129 ssl-bump tls-cert=/etc/squid/ssl/bump-ca.pem generate-host-certificates=on
sslcrtd_program /usr/lib/squid/security_file_certgen -s /var/lib/squid/ssl_db -M 4MB
ssl_bump client-first all
ssl_bump bump all
sslproxy_cert_error allow all
sslproxy_cert_sign signTrusted all
tls_outgoing_options flags=DONT_VERIFY_PEER,DONT_VERIFY_DOMAIN min-version=1.0
sslproxy_flags DONT_VERIFY_PEER
sslproxy_version 3
"""

_DEMO_WEAK_AUTH = """# conf.d/20-auth.conf — weak authentication helpers
auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd
auth_param basic credentialsttl 30 days
auth_param basic casesensitive off
auth_param digest program /usr/lib/squid/digest_file_auth /etc/squid/digest_passwd
auth_param ntlm program /usr/bin/ntlm_auth --helper-protocol=squid-2.5-ntlmssp
auth_param negotiate program /usr/lib/squid/negotiate_kerberos_auth -d -k /etc/squid/HTTP.keytab
"""

_DEMO_WEAK_REVERSE = """# OSquidX demo — reverse proxy with LDAP auth problems
#  WELCOME TO SQUID 6.6
https_port 443 accel defaultsite=www.example.com tls-cert=/etc/squid/ssl/www.pem tls-key=/etc/squid/ssl/www.key tls-min-version=1.2
cache_peer 10.0.0.5 parent 80 0 no-query originserver name=web
auth_param basic program /usr/lib/squid/basic_ldap_auth -b dc=example,dc=com -D cn=squid,dc=example,dc=com -w LdapB1ndS3cret -f uid=%s -H ldap://ldap.example.com
acl our_sites dstdomain www.example.com
acl staff proxy_auth REQUIRED
http_access allow our_sites staff
http_access deny all
cache_log /dev/null
via off
httpd_suppress_version_string on
cachemgr_passwd disable all
"""

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    "squid.conf": [
        ("OSQ-001", "http_access allow all"), ("OSQ-002", "no final deny all"), ("OSQ-003", "port-only allow"),
        ("OSQ-004", "localnet = 0.0.0.0/0"), ("OSQ-005", "CONNECT guard after allow"),
        ("OSQ-006", "no deny !Safe_ports"), ("OSQ-007", "SSL_ports 1-65535"), ("OSQ-009", "shadowed rules"),
        ("OSQ-010", "allow manager"), ("OSQ-014", "dst-only allow"), ("OSQ-016", "missing ACL file"),
        ("OSQ-017", "world-writable ACL file"), ("OSQ-019", "auth not enforced"), ("OSQ-020", "XFF allow all"),
        ("OSQ-030", "cachemgr_passwd none"), ("OSQ-031", "cachemgr plaintext"), ("OSQ-032", "shutdown action"),
        ("OSQ-040", "wildcard port, no auth"), ("OSQ-041", "intercept on all interfaces"),
        ("OSQ-042", "ICP open"), ("OSQ-043", "HTCP open"), ("OSQ-045", "SNMP unrestricted"),
        ("OSQ-046", "community public"), ("OSQ-047", "SNMP on"),
        ("OSQ-051", "cert_error allow all"), ("OSQ-052", "tls_outgoing DONT_VERIFY_PEER"),
        ("OSQ-053", "sslproxy_flags"), ("OSQ-054", "DONT_VERIFY_DOMAIN"), ("OSQ-055", "TLS 1.0"),
        ("OSQ-056", "SSLv3"), ("OSQ-057", "weak ciphers"), ("OSQ-058", "bump port no min version"),
        ("OSQ-059", "bump all"), ("OSQ-060", "ssl_db world-writable"), ("OSQ-061", "ssl_db keys readable"),
        ("OSQ-062", "bump CA key readable"), ("OSQ-063", "https key readable"), ("OSQ-064", "signTrusted all"),
        ("OSQ-065", "client-first"),
        ("OSQ-070", "basic over http_port"), ("OSQ-071", "passwd world-readable"),
        ("OSQ-072", "passwd world-writable"), ("OSQ-074", "digest file missing"), ("OSQ-075", "ttl 30 days"),
        ("OSQ-076", "digest plaintext"), ("OSQ-077", "keytab readable"), ("OSQ-078", "NTLM"),
        ("OSQ-079", "casesensitive off"), ("OSQ-080", "helper -d"),
        ("OSQ-090", "login=PASS"), ("OSQ-091", "peer password"), ("OSQ-092", "peer DONT_VERIFY_PEER"),
        ("OSQ-093", "peer creds cleartext"), ("OSQ-094", "PASSTHRU"),
        ("OSQ-100", "accel open relay"), ("OSQ-101", "allow-direct"), ("OSQ-102", "vhost without origin"),
        ("OSQ-110", "via on"), ("OSQ-111", "forwarded_for on"), ("OSQ-112", "version string"),
        ("OSQ-113", "no header stripping"), ("OSQ-114", "query strings logged"), ("OSQ-115", "log_mime_hdrs"),
        ("OSQ-120", "access_log none"), ("OSQ-121", "logfile_rotate 0"), ("OSQ-122", "debug ALL,9"),
        ("OSQ-123", "access.log readable"), ("OSQ-124", "log dir world-writable"),
        ("OSQ-130", "cache_dir 0777"), ("OSQ-132", "root user"), ("OSQ-133", "root group"),
        ("OSQ-134", "coredump /tmp"), ("OSQ-135", "squid.conf 0666"), ("OSQ-137", "secrets world-readable"),
        ("OSQ-138", "pid in /tmp"), ("OSQ-139", "no body limit"),
        ("OSQ-140", "Squid 3.5 EOL"), ("OSQ-141", "obsolete directive"), ("OSQ-143", "transparent"),
        ("OSQ-160", "missing include"), ("OSQ-162", "undefined ACL"),
    ],
    "squid-reverse.conf": [
        ("OSQ-081", "LDAP cleartext"), ("OSQ-082", "LDAP -w on command line"), ("OSQ-095", "no cache_peer_access"),
        ("OSQ-125", "cache_log /dev/null"), ("OSQ-142", "Squid 6 supported"), ("OSQ-150", "deny all last"),
    ],
}
# Forward-proxy-only rules must never fire on a pure accelerator; dns_v4_first must be skipped.
_DEMO_FORBID: Dict[str, List[str]] = {
    "squid-reverse.conf": ["OSQ-003", "OSQ-005", "OSQ-006", "OSQ-012", "OSQ-013", "OSQ-040", "OSQ-100",
                           "OSQ-070", "OSQ-102"],
    "squid.conf": ["OSQ-150"],
}
_DEMO_EXPECT_PASS: Dict[str, List[str]] = {
    "squid.conf": ["OSQ-150", "OSQ-151", "OSQ-152", "OSQ-153", "OSQ-154", "OSQ-142"],
    "squid-reverse.conf": ["OSQ-150", "OSQ-151", "OSQ-153", "OSQ-142"],
}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_mkdir(p: Path, mode: int) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, mode)
    return p

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

_PEM_CERT = "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n"
_PEM_KEY = "-----BEGIN PRIVATE KEY-----\nDEMO-NOT-A-REAL-KEY\n-----END PRIVATE KEY-----\n"

def _demo_build(tmp: Path) -> Dict[str, Any]:
    w, h = tmp / "weak", tmp / "hard"
    # ── weak root ──
    ws = w / "etc" / "squid"
    main = _demo_write(ws / "squid.conf", _DEMO_WEAK_MAIN, 0o666)
    _demo_write(ws / "conf.d" / "10-bump.conf", _DEMO_WEAK_BUMP, 0o644)
    _demo_write(ws / "conf.d" / "20-auth.conf", _DEMO_WEAK_AUTH, 0o644)
    rev = _demo_write(ws / "squid-reverse.conf", _DEMO_WEAK_REVERSE, 0o640)
    _demo_write(ws / "blocked_sites.txt", ".evil.example\n", 0o666)
    _demo_write(ws / "passwd", "alice:$apr1$demo$hashhashhash\n", 0o666)
    _demo_write(ws / "HTTP.keytab", "DEMO-KEYTAB\n", 0o644)
    _demo_write(ws / "ssl" / "server.pem", _PEM_CERT, 0o644)
    _demo_write(ws / "ssl" / "server.key", _PEM_KEY, 0o644)
    _demo_write(ws / "ssl" / "bump-ca.pem", _PEM_CERT + _PEM_KEY, 0o644)
    _demo_write(ws / "ssl" / "www.pem", _PEM_CERT, 0o644)
    _demo_write(ws / "ssl" / "www.key", _PEM_KEY, 0o600)
    _demo_mkdir(w / "var" / "lib" / "squid" / "ssl_db", 0o777)
    _demo_write(w / "var" / "lib" / "squid" / "ssl_db" / "certs" / "1.pem", _PEM_CERT + _PEM_KEY, 0o644)
    _demo_mkdir(w / "var" / "spool" / "squid", 0o777)
    _demo_mkdir(w / "var" / "log" / "squid", 0o777)
    _demo_write(w / "var" / "log" / "squid" / "access.log", "1700000000.000 1 10.0.0.1 TCP_MISS/200\n", 0o644)
    _demo_mkdir(w / "tmp", 0o777)
    # ── hardened root (the shipped templates verbatim) ──
    hs = h / "etc" / "squid"
    hmain = _demo_write(hs / "squid.conf", HARDENED_TEMPLATES["forward"][1], 0o640)
    hrev = _demo_write(hs / "squid-reverse.conf", HARDENED_TEMPLATES["reverse"][1], 0o640)
    _demo_write(hs / "conf.d" / "00-local.conf", "# site-local overrides\n", 0o640)
    _demo_write(hs / "acl" / "nobump.txt", ".bank.example\n.health.example\n", 0o644)
    _demo_write(hs / "HTTP.keytab", "DEMO-KEYTAB\n", 0o640)
    _demo_write(hs / "ssl" / "bump-ca.pem", _PEM_CERT, 0o644)
    _demo_write(hs / "ssl" / "bump-ca.key", _PEM_KEY, 0o600)
    _demo_write(hs / "ssl" / "www.example.com.pem", _PEM_CERT, 0o644)
    _demo_write(hs / "ssl" / "www.example.com.key", _PEM_KEY, 0o600)
    _demo_mkdir(h / "var" / "lib" / "squid" / "ssl_db", 0o700)
    _demo_write(h / "var" / "lib" / "squid" / "ssl_db" / "certs" / "1.pem", _PEM_CERT + _PEM_KEY, 0o600)
    _demo_mkdir(h / "var" / "spool" / "squid", 0o750)
    _demo_mkdir(h / "var" / "log" / "squid", 0o750)
    _demo_write(h / "var" / "log" / "squid" / "access.log", "", 0o640)
    return {"weak_root": w, "hard_root": h, "weak": [main, rev], "hard": [hmain, hrev]}

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="osquidx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        res_w = audit_targets({"squid": built["weak"]}, Ctx(str(built["weak_root"])))
        res_h = audit_targets({"squid": built["hard"]}, Ctx(str(built["hard_root"])))
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by = {Path(r["path"]).name: r for r in res_w["reports"]}
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            _demo_check(by.get(key), exp, missed)
            r = by.get(key)
            if r:
                got = {f["rule"] for f in r["findings"]}
                for rid in _DEMO_FORBID.get(key, []):
                    if rid in got:
                        err(rid + "  false positive on " + key); missed.append("fp-" + rid)
                if any("dns_v4_first" in f["evidence"] for f in r["findings"]):
                    err("dns_v4_first should be skipped"); missed.append("dns_v4_first")
        r = by.get("squid.conf")
        if r and r["score"]["grade"] not in ("E", "F"):
            err("weak squid.conf graded " + r["score"]["grade"] + " (expected E/F)"); missed.append("grade")
        section("hardened templates (forward + reverse)")
        for r in res_h["reports"]:
            name = Path(r["path"]).name
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + name)
            else:
                ok("hardened " + name.ljust(20) + " no medium/high/critical findings (grade " +
                   r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(name, []):
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened templates clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
