

from __future__ import annotations
from .deps import Dict, Optional, Tuple, re, textwrap
from .finding_model import CATEGORIES
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "forward": ("squid-forward-hardened.conf", """#  WELCOME TO SQUID 6.10
# ── OSquidX hardened baseline — authenticated forward proxy with selective SSL-Bump ──
acl localnet src 10.0.0.0/8
acl localnet src 192.168.0.0/16
acl SSL_ports port 443
acl Safe_ports port 80 21 443 70 210 1025-65535 280 488 591 777
acl CONNECT method CONNECT
acl authenticated proxy_auth REQUIRED
acl maxip max_user_ip -s 2
acl step1 at_step SslBump1
acl no_bump_sites ssl::server_name "/etc/squid/acl/nobump.txt"

# Kerberos / Negotiate — no cleartext passwords on the wire
auth_param negotiate program /usr/lib/squid/negotiate_kerberos_auth -k /etc/squid/HTTP.keytab -s HTTP/proxy.example.com@EXAMPLE.COM
auth_param negotiate children 20 startup=0 idle=1
auth_param negotiate keep_alive on

http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access deny to_localhost
http_access deny to_linklocal
http_access allow localhost manager
http_access deny manager
http_access deny maxip
http_access allow localnet authenticated
http_access deny all

# listen on the internal interface only; CA key chmod 0400 root:proxy
http_port 10.0.0.1:3128 ssl-bump tls-cert=/etc/squid/ssl/bump-ca.pem tls-key=/etc/squid/ssl/bump-ca.key generate-host-certificates=on dynamic_cert_mem_cache_size=16MB tls-min-version=1.2 cipher=HIGH:!aNULL:!eNULL:!MD5:!RC4:!3DES
sslcrtd_program /usr/lib/squid/security_file_certgen -s /var/lib/squid/ssl_db -M 16MB
sslcrtd_children 8
ssl_bump peek step1
ssl_bump splice no_bump_sites
ssl_bump bump all
sslproxy_cert_error deny all
tls_outgoing_options min-version=1.2 cipher=HIGH:!aNULL:!eNULL:!MD5:!RC4:!3DES cafile=/etc/ssl/certs/ca-certificates.crt

cachemgr_passwd disable all
follow_x_forwarded_for deny all
icp_port 0
htcp_port 0
snmp_port 0

via off
forwarded_for delete
httpd_suppress_version_string on
request_header_access X-Forwarded-For deny all
request_header_access Via deny all
reply_header_access Server deny all
strip_query_terms on
log_mime_hdrs off

access_log daemon:/var/log/squid/access.log squid
cache_log /var/log/squid/cache.log
logfile_rotate 14
debug_options ALL,1

cache_effective_user proxy
cache_effective_group proxy
cache_dir ufs /var/spool/squid 10000 16 256
coredump_dir /var/spool/squid
request_body_max_size 50 MB

include /etc/squid/conf.d/*.conf
"""),
    "reverse": ("squid-reverse-hardened.conf", """#  WELCOME TO SQUID 6.10
# ── OSquidX hardened baseline — TLS reverse proxy / accelerator ──
https_port 443 accel vhost defaultsite=www.example.com tls-cert=/etc/squid/ssl/www.example.com.pem tls-key=/etc/squid/ssl/www.example.com.key tls-min-version=1.2 cipher=HIGH:!aNULL:!eNULL:!MD5:!RC4:!3DES
cache_peer 10.0.0.5 parent 8443 0 no-query originserver tls tls-cafile=/etc/squid/ssl/backend-ca.pem name=web

acl our_sites dstdomain www.example.com
http_access allow our_sites
http_access deny all
cache_peer_access web allow our_sites
cache_peer_access web deny all

cachemgr_passwd disable all
icp_port 0
htcp_port 0
snmp_port 0
via off
forwarded_for transparent
httpd_suppress_version_string on
request_header_access Proxy-Authorization deny all
reply_header_access Server deny all
reply_header_access X-Powered-By deny all

access_log daemon:/var/log/squid/access.log squid
logfile_rotate 14
cache_effective_user proxy
cache_effective_group proxy
coredump_dir none
request_body_max_size 20 MB
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("forward", "reverse"))

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OSQ-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
