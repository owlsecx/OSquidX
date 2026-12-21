

from __future__ import annotations
from .deps import Any, Dict, Optional, Tuple
from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── http_access / open proxy ────────────────────────────────
    _rule('OSQ-001', 'access', 'critical', 'http_access allow all', 'CWE-284', 'T1090',
          'An unconditional "http_access allow all" (or a bare "http_access allow") grants every client on every'
          ' reachable network the right to use the proxy. Open proxies are found within hours and abused for'
          ' spam, credential stuffing, fraud and to launder attack traffic through your IP space.',
          'Replace with "http_access allow localnet" (src-restricted) and finish the list with'
          ' "http_access deny all".'),
    _rule('OSQ-002', 'access', 'high', 'No final "http_access deny all"', 'CWE-276', 'T1090',
          'The last http_access line is not "deny all". Squid applies the OPPOSITE of the last rule to requests'
          ' that match nothing, so a trailing deny happens to fail closed but a trailing allow fails OPEN; the'
          ' behaviour silently flips whenever someone appends a rule in conf.d.',
          'Always end the http_access list with an explicit "http_access deny all".'),
    _rule('OSQ-003', 'access', 'critical', 'Open proxy — allow rule without client restriction', 'CWE-284', 'T1090.002',
          'An http_access allow rule matches only on method / port / protocol / time ACLs and has no src, proxy_auth,'
          ' external or myportname restriction, so any Internet client matching it can relay traffic.',
          'Add a client ACL (src localnet, proxy_auth REQUIRED, external ...) to every allow rule.'),
    _rule('OSQ-004', 'access', 'critical', 'Client ACL covers the whole Internet', 'CWE-1220', 'T1090.002',
          'A src ACL used to grant access contains 0.0.0.0/0, ::/0, "all" or a huge range (prefix < /8), making'
          ' "allow localnet" equivalent to "allow all".',
          'List only the RFC 1918 / RFC 4193 ranges actually used by your clients.'),
    _rule('OSQ-005', 'access', 'high', 'CONNECT not restricted to SSL ports', 'CWE-441', 'T1090',
          '"http_access deny CONNECT !SSL_ports" is missing or placed after an allow rule. Clients can open raw'
          ' TCP tunnels to any port (SMTP 25, SSH 22, databases), turning the proxy into a generic pivot / spam relay.',
          'Add "acl SSL_ports port 443" and "http_access deny CONNECT !SSL_ports" before the first allow.'),
    _rule('OSQ-006', 'access', 'medium', 'Safe_ports guard missing', 'CWE-441', 'T1090',
          'No "http_access deny !Safe_ports" (or the Safe_ports ACL is not defined), so plain HTTP requests can'
          ' target arbitrary ports — cross-protocol attacks against internal SMTP/IMAP/memcached/redis.',
          'Define Safe_ports (80 21 443 70 210 1025-65535 280 488 591 777) and deny !Safe_ports first.'),
    _rule('OSQ-007', 'access', 'medium', 'SSL_ports ACL too broad', 'CWE-183', 'T1090',
          'The port ACL used for CONNECT allows non-TLS service ports (e.g. 22, 25) or wide ranges, defeating the'
          ' CONNECT restriction.', 'Keep SSL_ports to 443 (plus documented exceptions such as 8443).'),
    _rule('OSQ-008', 'access', 'low', 'Safe_ports includes sensitive service ports', 'CWE-183', 'T1090',
          'Safe_ports explicitly covers ports such as 22, 23, 25, 110, 143, 445, 3306 or 6379 via a low range.',
          'Use the upstream default list; never include SMTP / SSH / SMB / database ports.'),
    _rule('OSQ-009', 'access', 'low', 'Unreachable http_access rules after allow all', 'CWE-561', '',
          'Rules after an unconditional allow are never evaluated; deny rules there (blocklists, CONNECT guards) give'
          ' a false sense of protection.', 'Move deny rules above allow rules; remove the allow all.'),
    _rule('OSQ-010', 'access', 'high', 'Cache manager open to non-local clients', 'CWE-306', 'T1046',
          'An http_access rule allows the "manager" ACL without restricting the client to localhost / an admin'
          ' subnet. cache_object:// exposes active connections, client IPs, URLs and configuration.',
          'Use "http_access allow localhost manager" followed by "http_access deny manager".'),
    _rule('OSQ-011', 'access', 'medium', 'No "http_access deny manager"', 'CWE-284', 'T1046',
          'manager requests are not explicitly denied, so every client allowed by later rules (e.g. localnet) can'
          ' query the cache manager.', 'Add "http_access deny manager" right after the localhost manager allow.'),
    _rule('OSQ-012', 'access', 'low', 'Requests to localhost not denied', 'CWE-918', 'T1090',
          '"http_access deny to_localhost" is absent: clients may reach services bound to the proxy host loopback'
          ' (admin panels, metrics, the cache manager itself) through the proxy.',
          'Add "http_access deny to_localhost" before the allow rules.'),
    _rule('OSQ-013', 'access', 'medium', 'Link-local / cloud metadata reachable via proxy', 'CWE-918', 'T1552.005',
          'Neither to_linklocal nor a 169.254.0.0/16 dst ACL is denied. On cloud hosts any proxy user can fetch'
          ' instance credentials from http://169.254.169.254/.',
          'Add "http_access deny to_linklocal" (Squid 6) or "acl metadata dst 169.254.0.0/16" + deny.'),
    _rule('OSQ-014', 'access', 'medium', 'Forward access granted by destination only', 'CWE-284', 'T1090',
          'An allow rule restricts only the destination (dstdomain / dst / url_regex) but not the client, so the'
          ' proxy is open to the Internet for those destinations.',
          'Combine destination ACLs with a src / proxy_auth ACL on the same line.'),
    _rule('OSQ-015', 'access', 'medium', 'No http_access rules at all', 'CWE-1188', '',
          'With no http_access lines Squid denies everything, which often leads admins to paste "allow all"; the'
          ' configuration also documents no intent.', 'Start from the hardened template access list.'),
    _rule('OSQ-016', 'access', 'medium', 'Referenced ACL file missing', 'CWE-1286', '',
          'An acl "…/file" path does not exist. Depending on version Squid refuses to start or the ACL matches'
          ' nothing — a blocklist silently stops working.', 'Deploy the file or fix the path.'),
    _rule('OSQ-017', 'access', 'high', 'ACL file world-writable', 'CWE-732', 'T1562.001',
          'Any local user can edit an ACL list (allowed clients, blocked domains, no-bump sites) and widen access'
          ' on the next reconfigure.', 'chown root:squid; chmod 0644 or stricter.'),
    _rule('OSQ-018', 'access', 'low', 'ACL file group-writable', 'CWE-732', 'T1562.001',
          'Group members can edit an ACL list referenced by squid.conf.', 'chmod g-w unless required.'),
    _rule('OSQ-019', 'access', 'medium', 'Authentication configured but not enforced', 'CWE-306', 'T1078',
          'auth_param helpers are defined but no proxy_auth / ext_user ACL is used in any http_access allow rule,'
          ' so credentials are never required.', 'Use "acl authenticated proxy_auth REQUIRED" and'
          ' "http_access allow localnet authenticated".'),
    _rule('OSQ-020', 'access', 'high', 'follow_x_forwarded_for trusts any client', 'CWE-290', 'T1090',
          'follow_x_forwarded_for allow all lets any client spoof X-Forwarded-For and be treated as an internal'
          ' address by src ACLs — a direct bypass of localnet restrictions and log forgery.',
          'Only allow the IPs of trusted load balancers: follow_x_forwarded_for allow lb_ips; deny all.'),
    _rule('OSQ-021', 'access', 'low', 'miss_access / always_direct allow all', 'CWE-284', '',
          'miss_access allow all lets sibling caches fetch through you; always_direct allow all bypasses filtering'
          ' parents.', 'Restrict to the peers / clients that need it.'),
    # ── manager ─────────────────────────────────────────────────
    _rule('OSQ-030', 'manager', 'high', 'cachemgr_passwd none', 'CWE-306', 'T1046',
          'cachemgr_passwd none grants the listed cache-manager actions without any password, including'
          ' "shutdown", "reconfigure" or "config" (which prints the whole squid.conf).',
          'Use "cachemgr_passwd disable all" or a strong password limited to read-only actions.'),
    _rule('OSQ-031', 'manager', 'medium', 'cachemgr_passwd stored in plaintext', 'CWE-256', 'T1552.001',
          'The cache manager password is stored in clear text and is also sent unencrypted over HTTP.',
          'Prefer "cachemgr_passwd disable all"; restrict manager to localhost and protect squid.conf (0640).'),
    _rule('OSQ-032', 'manager', 'high', 'Cache manager shutdown/config action enabled', 'CWE-749', 'T1489',
          'cachemgr_passwd enables "all", "shutdown", "reconfigure" or "config" actions; anyone with the password'
          ' (or none) can stop the proxy or read its full configuration.',
          'Disable dangerous actions: cachemgr_passwd disable shutdown reconfigure config.'),
    # ── listening ports & side protocols ────────────────────────
    _rule('OSQ-040', 'listen', 'medium', 'Forward proxy port on all interfaces without authentication', 'CWE-1327', 'T1090',
          'http_port listens on 0.0.0.0 / :: (no address given) and no proxy authentication is enforced; access'
          ' control relies solely on src ACLs and host firewalling.',
          'Bind http_port to the internal interface (http_port 10.0.0.1:3128) and/or require proxy_auth.'),
    _rule('OSQ-041', 'listen', 'low', 'Intercept port on all interfaces', 'CWE-1327', 'T1090',
          'An intercept / tproxy port is bound to every interface; it must only receive NAT-redirected traffic,'
          ' direct connections cause forwarding loops and host-header spoofing.',
          'Bind intercept ports to 127.0.0.1 or the redirect interface and firewall them.'),
    _rule('OSQ-042', 'listen', 'high', 'ICP open to any peer', 'CWE-284', 'T1046',
          'icp_port is enabled and icp_access allows all; anyone can query cache contents (which URLs your users'
          ' visited) and poison peer selection.', 'Set icp_port 0, or icp_access allow known_peers + deny all.'),
    _rule('OSQ-043', 'listen', 'high', 'HTCP open to any peer', 'CWE-284', 'T1046',
          'htcp_port is enabled and htcp_access / htcp_clr_access allow all: cache probing and remote purging (CLR).',
          'Set htcp_port 0, or htcp_access allow known_peers + deny all.'),
    _rule('OSQ-044', 'listen', 'low', 'ICP / HTCP enabled without any cache_peer', 'CWE-1188', '',
          'Inter-cache protocols are listening although no sibling/parent is configured — pure attack surface.',
          'Set icp_port 0 and htcp_port 0.'),
    _rule('OSQ-045', 'listen', 'high', 'SNMP access not restricted', 'CWE-284', 'T1046',
          'snmp_port is enabled and snmp_access allows clients without a src restriction.',
          'snmp_access allow snmpmgr_ip community; snmp_access deny all — or snmp_port 0.'),
    _rule('OSQ-046', 'listen', 'high', 'SNMP community "public" / "private"', 'CWE-1392', 'T1046',
          'An snmp_community ACL uses a well-known default community string.',
          'Use a long random community restricted to the management host, or disable SNMP.'),
    _rule('OSQ-047', 'listen', 'low', 'SNMP agent enabled', 'CWE-1188', 'T1046',
          'SNMPv1/v2c is cleartext and community based.', 'Disable (snmp_port 0) unless monitored this way.'),
    # ── TLS / SSL-Bump ──────────────────────────────────────────
    _rule('OSQ-050', 'tls', 'medium', 'SSL-Bump without explicit "sslproxy_cert_error deny all"', 'CWE-295', 'T1557',
          'The proxy decrypts TLS but does not explicitly pin certificate-error handling. Any future'
          ' "sslproxy_cert_error allow" added in conf.d silently disables upstream validation for all users.',
          'Add "sslproxy_cert_error deny all" next to the ssl_bump rules.'),
    _rule('OSQ-051', 'tls', 'critical', 'sslproxy_cert_error allow all', 'CWE-295', 'T1557',
          'Upstream certificate errors are ignored for bumped connections. Users see a valid proxy-minted'
          ' certificate even when the real server is an attacker — the proxy launders MITM attacks.',
          'Use "sslproxy_cert_error deny all"; allow specific broken sites by dstdomain only.'),
    _rule('OSQ-052', 'tls', 'high', 'tls_outgoing_options flags=DONT_VERIFY_PEER', 'CWE-295', 'T1557',
          'Squid does not verify upstream server certificates on outgoing TLS (bumped traffic and https peers).',
          'Remove DONT_VERIFY_PEER and set cafile= to the system CA bundle.'),
    _rule('OSQ-053', 'tls', 'high', 'sslproxy_flags DONT_VERIFY_PEER', 'CWE-295', 'T1557',
          'Legacy (Squid ≤3.5/4) directive disabling upstream certificate verification.',
          'Remove it; migrate to tls_outgoing_options without DONT_VERIFY_PEER.'),
    _rule('OSQ-054', 'tls', 'medium', 'Upstream hostname verification disabled (DONT_VERIFY_DOMAIN)', 'CWE-297', 'T1557',
          'Any valid certificate for any domain is accepted for upstream connections.',
          'Remove DONT_VERIFY_DOMAIN.'),
    _rule('OSQ-055', 'tls', 'medium', 'Legacy TLS minimum version (1.0 / 1.1)', 'CWE-327', 'T1600',
          'tls-min-version / min-version allows TLS 1.0 or 1.1 (deprecated by RFC 8996).',
          'Set tls-min-version=1.2 on ports and min-version=1.2 in tls_outgoing_options.'),
    _rule('OSQ-056', 'tls', 'high', 'SSLv2 / SSLv3 enabled', 'CWE-327', 'T1600',
          'sslproxy_version / version= selects SSLv2/SSLv3 (POODLE, DROWN).', 'Use TLS 1.2+ only.'),
    _rule('OSQ-057', 'tls', 'medium', 'Weak TLS ciphers enabled', 'CWE-327', 'T1600',
          'cipher= / sslproxy_cipher includes RC4, DES/3DES, NULL, EXPORT, MD5, anonymous or LOW suites.',
          'Use cipher=HIGH:!aNULL:!eNULL:!MD5:!RC4:!3DES (or the Mozilla intermediate list).'),
    _rule('OSQ-058', 'tls', 'low', 'TLS port without minimum version', 'CWE-327', 'T1600',
          'An https_port / ssl-bump port sets no tls-min-version; older Squid / OpenSSL builds still accept TLS 1.0.',
          'Add tls-min-version=1.2.'),
    _rule('OSQ-059', 'tls', 'info', 'All TLS traffic is decrypted (ssl_bump bump all)', 'CWE-359', '',
          'Every HTTPS session including banking / health sites is decrypted and possibly logged. Often a legal and'
          ' privacy problem.', 'Splice sensitive categories: ssl_bump splice no_bump_sites before bump.'),
    _rule('OSQ-060', 'tls', 'high', 'sslcrtd certificate database world-writable', 'CWE-732', 'T1587.003',
          'The security_file_certgen database (-s DIR) is world-writable: local users can plant certificates that'
          ' Squid will serve to clients, signed by your trusted interception CA.',
          'chown -R proxy:proxy; chmod 0700 the ssl_db directory.'),
    _rule('OSQ-061', 'tls', 'high', 'Minted certificate keys in ssl_db readable', 'CWE-732', 'T1552.004',
          'Files in the sslcrtd database (which contain generated host keys) are group/world-readable.',
          'chmod -R go-rwx the ssl_db directory.'),
    _rule('OSQ-062', 'tls', 'critical', 'SSL-Bump CA private key readable by other users', 'CWE-732', 'T1552.004',
          'The signing CA key of an ssl-bump port is group/world-readable. Every client trusts this CA, so a local'
          ' user can impersonate ANY website to the whole organisation.',
          'chown root:proxy; chmod 0400/0440; consider an HSM or a short-lived intermediate CA.'),
    _rule('OSQ-063', 'tls', 'high', 'TLS private key readable by other users', 'CWE-732', 'T1552.004',
          'An https_port / cache_peer private key is world-readable.', 'chmod 0600 / 0640 (group proxy).'),
    _rule('OSQ-064', 'tls', 'critical', 'sslproxy_cert_sign signTrusted all', 'CWE-295', 'T1557',
          'Mimicked certificates for UNTRUSTED or self-signed origin servers are signed with the trusted CA,'
          ' hiding MITM / invalid certificates from users.',
          'Use the default (signUntrusted for untrusted, signSelf for self-signed).'),
    _rule('OSQ-065', 'tls', 'high', 'Legacy ssl_bump client-first / server-first', 'CWE-295', 'T1557',
          'client-first bumps before contacting the server and cannot mimic upstream certificate errors;'
          ' server-first is deprecated. Both are Squid 3.x era modes.',
          'Use peek / stare / splice / bump step-based rules (Squid 4+).'),
    _rule('OSQ-066', 'tls', 'info', 'sslcrtd database directory not found', 'CWE-1286', '',
          'The -s directory of sslcrtd_program does not exist (inside --root); permissions could not be checked.',
          'Initialise it with security_file_certgen -c -s DIR -M 4MB.'),
    _rule('OSQ-067', 'tls', 'low', 'ssl_bump rules without an ssl-bump port', 'CWE-1286', '',
          'ssl_bump directives exist but no http_port / https_port carries the ssl-bump option.',
          'Remove the dead rules or add ssl-bump to the intended port.'),
    _rule('OSQ-068', 'tls', 'medium', 'TLS port certificate / key file missing', 'CWE-1286', '',
          'tls-cert / tls-key / cert / key points to a file that does not exist.', 'Fix the path.'),
    # ── authentication ──────────────────────────────────────────
    _rule('OSQ-070', 'auth', 'high', 'Basic auth over plaintext http_port', 'CWE-319', 'T1040',
          'auth_param basic is configured and clients reach Squid via a non-TLS http_port: credentials travel'
          ' base64-encoded (i.e. cleartext) on every request.',
          'Use Negotiate/Kerberos, or expose the proxy via https_port and use basic only inside TLS.'),
    _rule('OSQ-071', 'auth', 'high', 'Password file world-readable', 'CWE-732', 'T1552.001',
          'The basic_ncsa_auth / digest passwd file is readable by every local user (offline cracking of hashes).',
          'chown root:proxy; chmod 0640.'),
    _rule('OSQ-072', 'auth', 'critical', 'Password file world-writable', 'CWE-732', 'T1098',
          'Any local user can add an account to the proxy password file.', 'chmod 0640; owner root.'),
    _rule('OSQ-073', 'auth', 'low', 'Password file group-readable by a non-proxy group', 'CWE-732', 'T1552.001',
          'The passwd file is group-readable; acceptable only when the group is the squid run-time group.',
          'Verify the group is proxy/squid; otherwise chmod 0600.'),
    _rule('OSQ-074', 'auth', 'medium', 'Authentication helper file missing', 'CWE-1286', '',
          'The passwd / digest / keytab file referenced by an auth helper does not exist; helpers crash and'
          ' authentication fails (sometimes leading admins to disable it).', 'Fix the path.'),
    _rule('OSQ-075', 'auth', 'low', 'Very long credentialsttl', 'CWE-613', 'T1078',
          'auth_param basic credentialsttl exceeds the configured threshold; revoked or changed passwords keep'
          ' working from Squid\'s cache for that long.', 'Use 1-2 hours.'),
    _rule('OSQ-076', 'auth', 'medium', 'Digest password file stores plaintext passwords', 'CWE-256', 'T1552.001',
          'digest_file_auth runs without -c, i.e. the file contains user:password in clear text.',
          'Store HA1 hashes and run digest_file_auth -c.'),
    _rule('OSQ-077', 'auth', 'high', 'Kerberos keytab readable by other users', 'CWE-732', 'T1558',
          'The HTTP/ service keytab used by negotiate_kerberos_auth is world-readable; it allows forging service'
          ' tickets (silver tickets) for the proxy SPN.', 'chown root:proxy; chmod 0640.'),
    _rule('OSQ-078', 'auth', 'medium', 'NTLM authentication scheme enabled', 'CWE-327', 'T1557.001',
          'auth_param ntlm relies on NTLM which is relayable and, with NTLMv1, crackable.',
          'Use Negotiate/Kerberos (negotiate_kerberos_auth / negotiate_wrapper).'),
    _rule('OSQ-079', 'auth', 'low', 'Case-insensitive usernames', 'CWE-178', '',
          'auth_param basic casesensitive off folds usernames, which can merge identities and confuse per-user'
          ' ACLs and logs.', 'Set casesensitive on.'),
    _rule('OSQ-080', 'auth', 'low', 'Auth helper debug mode', 'CWE-532', 'T1552.001',
          'A helper runs with -d; several helpers log usernames, tokens or LDAP responses to cache.log.',
          'Remove -d in production.'),
    _rule('OSQ-081', 'auth', 'high', 'LDAP helper binds over cleartext', 'CWE-319', 'T1040',
          'basic_ldap_auth / ext_ldap_group_acl talk to ldap:// without -Z/-ZZ (StartTLS); user passwords and the'
          ' bind password cross the network in clear text.', 'Use ldaps:// (-H ldaps://...) or -ZZ.'),
    _rule('OSQ-082', 'auth', 'medium', 'LDAP bind password on the helper command line', 'CWE-214', 'T1552.001',
          '-w <password> exposes the bind password in squid.conf and in the process list (ps aux).',
          'Use -W /etc/squid/ldappass (chmod 0640).'),
    _rule('OSQ-083', 'auth', 'info', 'No per-user IP limit', 'CWE-308', '',
          'Authentication is enforced but no max_user_ip ACL limits credential sharing.',
          'acl maxip max_user_ip -s 2; http_access deny maxip.'),
    # ── peers ───────────────────────────────────────────────────
    _rule('OSQ-090', 'peer', 'medium', 'cache_peer login=PASS forwards user credentials', 'CWE-522', 'T1557',
          'Client proxy credentials are forwarded to the peer; a compromised or plaintext peer harvests every'
          ' user password.', 'Use a dedicated service account or login=NEGOTIATE; only to trusted TLS peers.'),
    _rule('OSQ-091', 'peer', 'high', 'cache_peer login= contains a plaintext password', 'CWE-798', 'T1552.001',
          'login=user:password embeds peer credentials in squid.conf.', 'Rotate; restrict squid.conf to 0640.'),
    _rule('OSQ-092', 'peer', 'high', 'cache_peer TLS verification disabled', 'CWE-295', 'T1557',
          'tls-flags= / sslflags= DONT_VERIFY_PEER on a cache_peer — anyone on the path can impersonate the peer.',
          'Remove the flag and set tls-cafile=.'),
    _rule('OSQ-093', 'peer', 'medium', 'cache_peer credentials over plaintext', 'CWE-319', 'T1040',
          'A peer with login= is reached without tls / ssl, so the Proxy-Authorization header is cleartext.',
          'Add tls (Squid 4+) / ssl to the peer line.'),
    _rule('OSQ-094', 'peer', 'low', 'cache_peer login=PASSTHRU', 'CWE-522', '',
          'Proxy-Authorization from clients is passed through unchanged to the peer.',
          'Only use with trusted, TLS-protected peers.'),
    _rule('OSQ-095', 'peer', 'low', 'Origin peer without cache_peer_access', 'CWE-284', '',
          'An originserver peer has no cache_peer_access rules: every accepted request (any Host) is forwarded'
          ' to it.', 'cache_peer_access NAME allow our_sites; cache_peer_access NAME deny all.'),
    # ── reverse proxy ───────────────────────────────────────────
    _rule('OSQ-100', 'reverse', 'high', 'accel port without destination restriction', 'CWE-441', 'T1090',
          'A reverse-proxy (accel) port exists but http_access allows requests without a dstdomain / dst ACL. With'
          ' vhost, any Host header is served — the accelerator becomes an open relay / SSRF gadget.',
          'acl our_sites dstdomain www.example.com; http_access allow our_sites; http_access deny all.'),
    _rule('OSQ-101', 'reverse', 'high', 'accel allow-direct', 'CWE-918', 'T1090',
          'allow-direct on an accel port permits Squid to go DIRECT to whatever host the client names.',
          'Remove allow-direct; route via cache_peer ... originserver.'),
    _rule('OSQ-102', 'reverse', 'medium', 'accel vhost without an originserver peer', 'CWE-918', 'T1090',
          'An accel vhost port with no cache_peer originserver resolves the client-supplied Host header via DNS'
          ' and connects there.', 'Define cache_peer <backend> parent 80 0 no-query originserver name=web.'),
    # ── privacy ─────────────────────────────────────────────────
    _rule('OSQ-110', 'privacy', 'info', 'Via header enabled', 'CWE-200', 'T1592',
          'via on (default) adds "Via: 1.1 host (squid/x.y)" disclosing the proxy host name and version.',
          'via off'),
    _rule('OSQ-111', 'privacy', 'low', 'X-Forwarded-For discloses client IPs', 'CWE-200', 'T1590.005',
          'forwarded_for on (default) sends internal client addresses to every destination.',
          'forwarded_for delete (forward proxy) or transparent (when a trusted backend needs it).'),
    _rule('OSQ-112', 'privacy', 'low', 'Squid version string not suppressed', 'CWE-200', 'T1592.002',
          'httpd_suppress_version_string off — error pages and Server headers reveal the exact Squid version.',
          'httpd_suppress_version_string on'),
    _rule('OSQ-113', 'privacy', 'info', 'No request_header_access stripping', 'CWE-200', '',
          'No request_header_access ... deny rules — internal headers (X-Forwarded-For, Via, Proxy-Connection,'
          ' internal tokens) pass upstream unchanged.', 'request_header_access X-Forwarded-For deny all; Via deny all.'),
    _rule('OSQ-114', 'privacy', 'medium', 'Full query strings logged (strip_query_terms off)', 'CWE-532', 'T1552.001',
          'URLs are logged with query strings, which carry session ids, OAuth codes, API keys and reset tokens.',
          'strip_query_terms on (default).'),
    _rule('OSQ-115', 'privacy', 'medium', 'HTTP headers logged (log_mime_hdrs on)', 'CWE-532', 'T1552.001',
          'Request headers including Authorization, Proxy-Authorization and Cookie are written to access.log.',
          'log_mime_hdrs off'),
    # ── logging ─────────────────────────────────────────────────
    _rule('OSQ-120', 'logging', 'medium', 'Access logging disabled (access_log none)', 'CWE-778', 'T1562.002',
          'No audit trail of who accessed what — incident response and abuse handling become impossible.',
          'access_log daemon:/var/log/squid/access.log squid (ship to SIEM).'),
    _rule('OSQ-121', 'logging', 'info', 'logfile_rotate 0', 'CWE-779', '',
          'Squid itself never rotates; fine with logrotate (Debian default), otherwise logs grow unbounded.',
          'Confirm an external logrotate policy or set logfile_rotate 10.'),
    _rule('OSQ-122', 'logging', 'low', 'Verbose debug_options', 'CWE-532', 'T1005',
          'debug_options ALL,5+ writes request/response details (incl. headers) to cache.log.',
          'debug_options ALL,1'),
    _rule('OSQ-123', 'logging', 'medium', 'Access log readable by other users', 'CWE-532', 'T1005',
          'access.log holds client IPs, user names and URLs and is world-readable.', 'chmod 0640 (owner proxy, group adm).'),
    _rule('OSQ-124', 'logging', 'high', 'Log directory world-writable', 'CWE-732', 'T1070.002',
          'Any user can delete or forge proxy logs, or plant symlinks that Squid (often root at start) follows.',
          'chown proxy:proxy; chmod 0750.'),
    _rule('OSQ-125', 'logging', 'low', 'cache_log discarded (/dev/null)', 'CWE-778', 'T1562.002',
          'Errors, helper failures and security warnings are thrown away.', 'cache_log /var/log/squid/cache.log'),
    # ── system ──────────────────────────────────────────────────
    _rule('OSQ-130', 'system', 'high', 'cache_dir world-writable', 'CWE-732', 'T1565.001',
          'Local users can plant or modify cached objects (cache poisoning for every client).',
          'chown -R proxy:proxy; chmod 0750.'),
    _rule('OSQ-131', 'system', 'low', 'cache_dir group-writable', 'CWE-732', '',
          'Group members can modify cached objects.', 'chmod g-w.'),
    _rule('OSQ-132', 'system', 'critical', 'cache_effective_user root', 'CWE-250', 'T1068',
          'Squid workers and helpers run as root: any parser / helper bug becomes full host compromise.',
          'cache_effective_user proxy (Debian) / squid (RHEL).'),
    _rule('OSQ-133', 'system', 'medium', 'cache_effective_group root', 'CWE-250', 'T1068',
          'Workers run with the root group, gaining access to root-group files.', 'cache_effective_group proxy'),
    _rule('OSQ-134', 'system', 'medium', 'coredump_dir in a shared / world-writable location', 'CWE-528', 'T1003',
          'Core dumps contain cached credentials and TLS keys; /tmp or / are readable/plantable by others.',
          'coredump_dir /var/spool/squid (0750) or none.'),
    _rule('OSQ-135', 'system', 'high', 'Configuration file world-writable', 'CWE-732', 'T1574',
          'Any local user can rewrite squid.conf or an included file (e.g. add http_access allow all).',
          'chown root:proxy; chmod 0640.'),
    _rule('OSQ-136', 'system', 'medium', 'Configuration file group-writable', 'CWE-732', 'T1574',
          'Group members can modify the proxy configuration.', 'chmod g-w.'),
    _rule('OSQ-137', 'system', 'medium', 'Config with secrets is world-readable', 'CWE-538', 'T1552.001',
          'A file containing cachemgr / peer / LDAP passwords is readable by every local user.', 'chmod 0640.'),
    _rule('OSQ-138', 'system', 'low', 'PID file in a world-writable directory', 'CWE-377', 'T1574',
          'pid_filename points into /tmp-like directories; a local user can pre-create or symlink it.',
          'pid_filename /run/squid.pid'),
    _rule('OSQ-139', 'system', 'low', 'No request body size limit', 'CWE-770', 'T1499',
          'request_body_max_size is unset or 0 (unlimited): uploads of any size are relayed (DoS, exfiltration'
          ' at scale).', 'request_body_max_size 50 MB (adjust to policy).'),
    # ── version ─────────────────────────────────────────────────
    _rule('OSQ-140', 'version', 'info', 'End-of-life Squid version', 'CWE-1104', 'T1190',
          'Squid releases before 5.x receive no security fixes (e.g. CVE-2021-28116, CVE-2023-46846 request'
          ' smuggling, the 2023 "55 vulnerabilities" disclosure).', 'Upgrade to Squid 6.x.'),
    _rule('OSQ-141', 'version', 'low', 'Obsolete / removed directive', 'CWE-477', '',
          'The directive was removed or renamed in modern Squid; it is ignored or breaks startup, and its intended'
          ' control is not applied.', 'Migrate to the current equivalent (see squid -k parse).'),
    _rule('OSQ-142', 'version', 'pass', 'Supported Squid release', '', '',
          'The detected Squid major version is 6 or newer.', '—'),
    _rule('OSQ-143', 'version', 'low', 'Deprecated "transparent" port mode', 'CWE-477', '',
          'transparent was renamed intercept; old syntax suggests an unmaintained configuration.', 'Use intercept.'),
    # ── pass rules ──────────────────────────────────────────────
    _rule('OSQ-150', 'access', 'pass', 'Access list ends with deny all', '', '',
          'http_access is default-deny.', '—'),
    _rule('OSQ-151', 'manager', 'pass', 'Cache manager passwords disabled', '', '',
          'cachemgr_passwd disable all.', '—'),
    _rule('OSQ-152', 'tls', 'pass', 'Upstream TLS verification intact', '', '',
          'SSL-Bump with certificate errors denied and no DONT_VERIFY flags.', '—'),
    _rule('OSQ-153', 'privacy', 'pass', 'Proxy fingerprint suppressed', '', '',
          'via off and httpd_suppress_version_string on.', '—'),
    _rule('OSQ-154', 'access', 'pass', 'CONNECT and Safe_ports guards present', '', '',
          'deny !Safe_ports and deny CONNECT !SSL_ports precede the allow rules.', '—'),
    # ── parser ──────────────────────────────────────────────────
    _rule('OSQ-160', 'parser', 'low', 'Included file not found', 'CWE-1286', '',
          'An include pattern matches no file; settings intended there are not applied.', 'Fix the include path.'),
    _rule('OSQ-161', 'parser', 'low', 'Include loop / depth exceeded', 'CWE-674', '',
          'A file includes itself (directly or indirectly) or nesting exceeds the depth limit.',
          'Remove the recursive include.'),
    _rule('OSQ-162', 'parser', 'low', 'Undefined ACL referenced', 'CWE-1286', '',
          'An access rule uses an ACL name that is never defined; Squid refuses to start (squid -k parse fails).',
          'Define the ACL or fix the name.'),
    _rule('OSQ-163', 'parser', 'low', 'ACL redefined with a different type', 'CWE-1286', '',
          'The same ACL name is declared with two types; Squid rejects the configuration.', 'Rename one ACL.'),
    _rule('OSQ-164', 'parser', 'info', 'Configuration summary', '', '',
          'Parsed configuration overview.', '—'),
    _rule('OSQ-165', 'parser', 'info', 'Internal check error', '', '',
          'A check raised an unexpected exception.', 'Report this to owlsec.org.'),
    _rule('OSQ-166', 'parser', 'info', 'File could not be read', '', '',
          'I/O error reading a configuration file.', 'Check path and permissions.'),
    _rule('OSQ-167', 'parser', 'low', 'Unknown http_access action', 'CWE-1286', '',
          'An *_access line does not start with allow or deny.', 'Fix the syntax.'),
    _rule('OSQ-168', 'parser', 'low', 'Single-valued directive set more than once', 'CWE-1286', '',
          'Only the last occurrence is effective, which hides the intended value (often across conf.d files).',
          'Keep one definition.'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
