

from __future__ import annotations
from .deps import Dict, Set, Tuple, re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

# ACL types that restrict WHO the client is.
_CLIENT_ACL_TYPES: Set[str] = {
    "src", "srcdomain", "srcdom_regex", "src_as", "arp", "eui64", "proxy_auth", "proxy_auth_regex",
    "ext_user", "ext_user_regex", "external", "myip", "localip", "myportname", "myport", "localport",
    "user_cert", "ca_cert", "client_connection_mark", "note", "max_user_ip", "ident", "ident_regex",
}
_AUTH_ACL_TYPES: Set[str] = {"proxy_auth", "proxy_auth_regex", "ext_user", "ext_user_regex", "external"}
# ACL types that restrict WHERE the request goes.
_DEST_ACL_TYPES: Set[str] = {"dstdomain", "dst", "dstdom_regex", "url_regex", "urlpath_regex",
                             "ssl::server_name", "ssl::server_name_regex", "dst_as", "server_cert_fingerprint"}
_BUILTIN_ACLS: Dict[str, str] = {"all": "src", "manager": "url_regex", "localhost": "src",
                                 "to_localhost": "dst", "to_linklocal": "dst", "CONNECT": "method"}

_SINGLE_VALUED: Set[str] = {
    "cache_effective_user", "cache_effective_group", "via", "forwarded_for", "httpd_suppress_version_string",
    "visible_hostname", "coredump_dir", "pid_filename", "cache_log", "logfile_rotate", "icp_port", "htcp_port",
    "snmp_port", "strip_query_terms", "log_mime_hdrs", "sslcrtd_program", "request_body_max_size",
}

_OBSOLETE: Dict[str, str] = {
    "sslproxy_flags": "tls_outgoing_options flags=", "sslproxy_version": "tls_outgoing_options min-version=",
    "sslproxy_options": "tls_outgoing_options options=", "sslproxy_cipher": "tls_outgoing_options cipher=",
    "sslproxy_cafile": "tls_outgoing_options cafile=", "sslproxy_capath": "tls_outgoing_options capath=",
    "sslproxy_client_certificate": "tls_outgoing_options cert=", "sslproxy_client_key": "tls_outgoing_options key=",
    "ssl_unclean_shutdown": "(removed)", "emulate_httpd_log": "logformat common",
    "log_ip_on_direct": "logformat", "referer_log": "logformat referrer", "useragent_log": "logformat useragent",
    "cache_peer_domain": "cache_peer_access", "hierarchy_stoplist": "(removed)",
    "ignore_ims_on_miss": "(removed)", "refresh_stale_hit": "(removed)", "cache_dns_program": "(removed)",
    "ftp_list_width": "(removed)", "log_icap": "(removed)",
}
# dns_v4_first is deliberately NOT reported: it is irrelevant to security posture.
_IGNORED_DIRECTIVES: Set[str] = {"dns_v4_first"}

_WEAK_CIPHER_RE = re.compile(r"^(RC4|.*-RC4-|.*RC4-|DES|.*DES-CBC|.*-DES-|3DES|.*DES-CBC3|NULL|eNULL|aNULL|EXP|"
                             r"EXPORT|.*EXP-|.*-MD5$|MD5|LOW|ADH|AECDH|.*_anon_|SEED|IDEA|PSK)", re.I)

_SENSITIVE_PORTS: Tuple[int, ...] = (22, 23, 25, 110, 143, 445, 3306, 5432, 6379, 11211)
_WORLD_DIRS: Tuple[str, ...] = ("/tmp", "/var/tmp", "/dev/shm", "/")
