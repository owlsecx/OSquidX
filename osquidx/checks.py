

from __future__ import annotations
from .presence import path_exists, path_is_dir
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, os, re
from .config import CONFIG
from .knowledge import _IGNORED_DIRECTIVES, _OBSOLETE, _SENSITIVE_PORTS, _SINGLE_VALUED, _WORLD_DIRS
from .parser import AccessRule, Directive, SquidConf, _broad_net, is_loopback, is_wildcard_host, parse_duration_h, port_addr, port_ranges, tls_min_weak, weak_ciphers
from .paths import is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# CHECK HELPERS
# ═══════════════════════════════════════════════════════════════

def F(rid: str, d: Optional[Directive] = None, ev: str = "", file: str = "", line: int = 0,
      severity: Optional[str] = None) -> Dict[str, Any]:
    return finding(rid, evidence=ev or (d.safe if d else ""), file=(d.file if d else file),
                   line=(d.line if d else line), severity=severity)

def _perms_on() -> bool:
    return bool(CONFIG.get("check_perms", True))

_VALUE_FLAGS: Set[str] = {"-b", "-D", "-w", "-W", "-f", "-H", "-h", "-k", "-s", "-p", "-u", "-F", "-t", "-R",
                          "-v", "-P", "-g", "-B", "-S", "-K", "-T", "-e", "-r", "-i"}

def helper_args(params: List[str]) -> Tuple[Dict[str, str], List[str]]:
    opts: Dict[str, str] = {}
    pos: List[str] = []
    i = 0
    while i < len(params):
        t = params[i]
        if t.startswith("-") and len(t) > 1:
            if t in _VALUE_FLAGS and i + 1 < len(params):
                opts[t] = params[i + 1]
                i += 2
                continue
            if len(t) > 2 and t[:2] in _VALUE_FLAGS and not t.startswith("--") and t != "-ZZ":
                opts[t[:2]] = t[2:]
            else:
                opts[t] = ""
        else:
            pos.append(t)
        i += 1
    return opts, pos

def _first_allow_idx(c: SquidConf) -> int:
    for i, r in enumerate(c.rules["http_access"]):
        if r.action == "allow" and "manager" not in r.positives():
            return i
    return 10 ** 6

def _is_forward(c: SquidConf) -> bool:
    return bool(c.forward_ports()) or not c.ports()

# ═══════════════════════════════════════════════════════════════
# CHECKS — http_access / open proxy
# ═══════════════════════════════════════════════════════════════

def check_access(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    ha = c.rules["http_access"]
    forward = _is_forward(c)
    if not ha:
        ff.append(F("OSQ-015", ev="no http_access lines in " + str(len(c.files)) + " file(s)", file=c.display))
    seen_all: Optional[AccessRule] = None
    for r in ha:
        if seen_all is not None:
            ff.append(F("OSQ-009", r.d, ev=r.text() + "   (after line " + str(seen_all.d.line) + ")"))
            continue
        if r.action != "allow":
            continue
        pos = r.positives()
        if not r.acls or (pos and all(n == "all" for n in pos) and not r.negatives()):
            ff.append(F("OSQ-001", r.d))
            seen_all = r
            continue
        broad = [n for n in pos if n != "all" and c.is_broad_src(n)]
        for n in broad:
            vals = [v for v in c.acl_values(n) if _broad_net(v)]
            ff.append(F("OSQ-004", r.d, ev=r.text() + "   [acl " + n + " src " + " ".join(vals[:3]) + "]"))
        has_client = any(c.is_client_acl(n) for n in pos)
        if "manager" in pos:
            if not has_client:
                ff.append(F("OSQ-010", r.d))
            continue
        if has_client or broad:
            continue
        if any(c.is_dest_acl(n) for n in pos):
            if c.forward_ports():
                ff.append(F("OSQ-014", r.d))
        elif forward:
            ff.append(F("OSQ-003", r.d))
    if ha:
        last = ha[-1]
        if last.action == "deny" and last.positives() == ["all"] and not last.negatives():
            ff.append(F("OSQ-150", last.d))
        else:
            ff.append(F("OSQ-002", last.d, ev="last rule: " + last.text()))
    # CONNECT / Safe_ports guards
    first_allow = _first_allow_idx(c)
    connect_acls = {n for n, e in c.acls.items() if e["type"] == "method" and
                    any(v.upper() == "CONNECT" for v in e["values"])}
    if "CONNECT" not in c.acls:
        connect_acls.add("CONNECT")         # predefined since Squid 4
    port_acls = set(c.acls_of_type("port"))
    guard_i, guard_acl, safe_i, safe_acl = -1, "", -1, ""
    for i, r in enumerate(ha):
        if r.action != "deny":
            continue
        pos, neg = r.positives(), r.negatives()
        if guard_i < 0 and any(n in connect_acls for n in pos) and any(n in port_acls for n in neg):
            guard_i, guard_acl = i, [n for n in neg if n in port_acls][0]
        elif safe_i < 0 and not pos and any(n in port_acls for n in neg):
            safe_i, safe_acl = i, [n for n in neg if n in port_acls][0]
    if forward:
        if guard_i < 0:
            ff.append(F("OSQ-005", ev="no 'http_access deny CONNECT !SSL_ports' rule", file=c.display))
        elif guard_i > first_allow:
            ff.append(F("OSQ-005", ha[guard_i].d, ev=ha[guard_i].text() + "   (placed after allow at line " +
                                                      str(ha[first_allow].d.line) + ")"))
        if safe_i < 0:
            why = "Safe_ports ACL not defined" if "Safe_ports" not in c.acls else "no 'http_access deny !Safe_ports'"
            ff.append(F("OSQ-006", ev=why, file=c.display))
        elif safe_i > first_allow:
            ff.append(F("OSQ-006", ha[safe_i].d, ev=ha[safe_i].text() + "   (placed after an allow rule)"))
        if 0 <= guard_i < first_allow and 0 <= safe_i < first_allow:
            ff.append(F("OSQ-154", ha[guard_i].d))
    if guard_acl:
        rng = port_ranges(c.acl_values(guard_acl))
        bad = [str(lo) + ("-" + str(hi) if hi != lo else "") for lo, hi in rng
               if hi - lo > 1000 or any(lo <= p <= hi for p in (22, 25, 23))]
        if bad:
            ad = c.acls[guard_acl]["d"]
            ff.append(F("OSQ-007", ad, ev=ad.safe + "   [" + ", ".join(bad) + "]"))
    if safe_acl:
        rng = port_ranges(c.acl_values(safe_acl))
        hit = sorted({p for lo, hi in rng if lo < 1025 for p in _SENSITIVE_PORTS if lo <= p <= hi})
        if hit:
            ad = c.acls[safe_acl]["d"]
            ff.append(F("OSQ-008", ad, ev=ad.safe + "   [covers " + ", ".join(str(p) for p in hit) + "]"))
    # SSRF to the proxy host / link-local
    if forward and ha and seen_all is None:
        def denies(pred: Any) -> bool:
            return any(r.action == "deny" and any(pred(n) for n in r.positives()) for r in ha)
        if not denies(lambda n: n == "to_localhost" or (c.acl_type(n) == "dst" and any(
                v.startswith("127.") or v == "::1" for v in c.acl_values(n)))):
            ff.append(F("OSQ-012", ev="no 'http_access deny to_localhost'", file=c.display))
        if not denies(lambda n: n == "to_linklocal" or (c.acl_type(n) == "dst" and any(
                v.startswith("169.254.") or v.lower().startswith("fe80") for v in c.acl_values(n)))):
            ff.append(F("OSQ-013", ev="no deny for to_linklocal / 169.254.169.254", file=c.display))
        if not any(r.action == "deny" and "manager" in r.positives() for r in ha):
            ff.append(F("OSQ-011", ev="manager not explicitly denied", file=c.display))
    # authentication enforced?
    if c.auth_schemes() and not c.auth_enforced():
        d0 = list(c.auth_schemes().values())[0][0]
        ff.append(F("OSQ-019", d0, ev=d0.safe + "   (no proxy_auth ACL in any http_access allow)"))
    for r in c.rules["follow_x_forwarded_for"]:
        if r.action == "allow" and not any(c.is_client_acl(n) for n in r.positives()):
            ff.append(F("OSQ-020", r.d))
    for kind in ("miss_access", "always_direct"):
        for r in c.rules[kind]:
            if r.action == "allow" and (not r.acls or r.positives() == ["all"]):
                ff.append(F("OSQ-021", r.d))
    # ACL files
    for name, raw, real, d in c.acl_files:
        if not path_exists(real):
            ff.append(F("OSQ-016", d, ev="acl " + name + " → " + raw + " (not found)"))
        elif _perms_on():
            if is_world_writable(real):
                ff.append(F("OSQ-017", d, ev=raw + " mode " + mode_str(real)))
            elif is_group_writable(real):
                ff.append(F("OSQ-018", d, ev=raw + " mode " + mode_str(real)))
    return ff

def check_hygiene(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for kind, d, what in c.include_issues:
        ff.append(F("OSQ-160" if kind == "missing" else "OSQ-161", d, ev=d.safe + ("" if kind == "missing" else
                                                                                   "   → " + what)))
    reported: Set[str] = set()
    for kind, rules in c.rules.items():
        for r in rules:
            for _neg, n in r.acls:
                if not c.acl_defined(n) and n not in reported:
                    reported.add(n)
                    ff.append(F("OSQ-162", r.d, ev=r.text() + "   [acl '" + n + "' undefined]"))
    for d in c.acl_conflicts:
        ff.append(F("OSQ-163", d))
    for d in c.bad_actions:
        ff.append(F("OSQ-167", d))
    for name in sorted(_SINGLE_VALUED):
        xs = c.all(name)
        if len(xs) > 1 and len({" ".join(x.args) for x in xs}) > 1:
            ff.append(F("OSQ-168", xs[-1], ev=name + " defined " + str(len(xs)) + "× — effective: " + xs[-1].safe))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — cache manager
# ═══════════════════════════════════════════════════════════════

def check_manager(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for d in c.all("cachemgr_passwd"):
        if not d.args:
            continue
        pw, actions = d.args[0], [a.lower() for a in d.args[1:]]
        if pw == "disable":
            if "all" in actions:
                ff.append(F("OSQ-151", d))
            continue
        ff.append(F("OSQ-030" if pw == "none" else "OSQ-031", d))
        danger = [a for a in actions if a in ("all", "shutdown", "reconfigure", "config", "rotate")]
        if danger:
            ff.append(F("OSQ-032", d, ev=d.safe + "   [" + ", ".join(danger) + "]"))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — listening ports, ICP / HTCP / SNMP
# ═══════════════════════════════════════════════════════════════

def _num(v: str) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0

def check_listen(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    auth = c.auth_enforced()
    flagged = False
    for d in c.ports():
        o = d.opts()
        h, _p = port_addr(d)
        if "transparent" in o:
            ff.append(F("OSQ-143", d))
        if "intercept" in o or "tproxy" in o or "transparent" in o:
            if is_wildcard_host(h):
                ff.append(F("OSQ-041", d))
            continue
        if "accel" in o or d.name == "https_port":
            continue
        if is_wildcard_host(h) and not auth and not flagged:
            ff.append(F("OSQ-040", d))
            flagged = True
    if not c.ports() and not auth:
        ff.append(F("OSQ-040", ev="no http_port line — Squid default http_port 3128 on all interfaces",
                    file=c.display))
    peers = c.all("cache_peer")
    for port_dir, acc_kinds, rid in (("icp_port", ("icp_access",), "OSQ-042"),
                                     ("htcp_port", ("htcp_access", "htcp_clr_access"), "OSQ-043")):
        d = c.last(port_dir)
        if not d or _num(d.args[0] if d.args else "0") <= 0:
            continue
        for k in acc_kinds:
            for r in c.rules[k]:
                if r.action == "allow" and not any(c.is_client_acl(n) for n in r.positives()):
                    ff.append(F(rid, r.d))
        if not peers:
            ff.append(F("OSQ-044", d))
    sd = c.last("snmp_port")
    if sd and _num(sd.args[0] if sd.args else "0") > 0:
        ff.append(F("OSQ-047", sd))
        for r in c.rules["snmp_access"]:
            pos = r.positives()
            if r.action == "allow" and not any(c.acl_type(n) == "src" and not c.is_broad_src(n) for n in pos):
                ff.append(F("OSQ-045", r.d))
    for n in c.acls_of_type("snmp_community"):
        if any(v.lower() in ("public", "private") for v in c.acl_values(n)):
            ff.append(F("OSQ-046", c.acls[n]["d"]))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — SSL-Bump & TLS
# ═══════════════════════════════════════════════════════════════

def _key_check(c: SquidConf, d: Directive, bump: bool) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    o = d.opts()
    cert = o.get("tls-cert") or o.get("cert") or ""
    key = o.get("tls-key") or o.get("key") or ""
    for label, path in (("cert", cert), ("key", key)):
        if path and not path_exists(c.ctx.real(path, base=c.path.parent)):
            ff.append(F("OSQ-068", d, ev=label + " " + path + " (not found)"))
    kpath = key
    if not kpath and cert:
        try:
            if "PRIVATE KEY" in c.ctx.real(cert, base=c.path.parent).read_text(encoding="utf-8", errors="replace"):
                kpath = cert
        except OSError:
            pass
    if kpath and _perms_on():
        real = c.ctx.real(kpath, base=c.path.parent)
        if path_exists(real) and is_world_readable(real):
            ff.append(F("OSQ-062" if bump else "OSQ-063", d, ev=kpath + " mode " + mode_str(real)))
    return ff

def check_tls(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    bump_ports = c.bump_ports()
    bump_rules = c.rules["ssl_bump"]
    bumping = bool(bump_ports) and any(r.action in ("bump", "stare", "peek", "client-first", "server-first")
                                       for r in bump_rules)
    fails: Set[str] = set()
    ce = c.rules["sslproxy_cert_error"]
    for r in ce:
        if r.action == "allow" and (not r.acls or r.positives() == ["all"]):
            ff.append(F("OSQ-051", r.d)); fails.add("051")
    deny_all = any(r.action == "deny" and r.positives() == ["all"] for r in ce)
    if bumping and not deny_all and "051" not in fails:
        ff.append(F("OSQ-050", bump_ports[0], ev="ssl-bump active; no 'sslproxy_cert_error deny all'"))
    for d in c.all("tls_outgoing_options"):
        o = d.opts()
        flags = o.get("flags", "").upper()
        if "DONT_VERIFY_PEER" in flags:
            ff.append(F("OSQ-052", d)); fails.add("052")
        if "DONT_VERIFY_DOMAIN" in flags:
            ff.append(F("OSQ-054", d)); fails.add("054")
        if tls_min_weak(o.get("min-version", "")):
            ff.append(F("OSQ-055", d))
        wc = weak_ciphers(o.get("cipher", ""))
        if wc:
            ff.append(F("OSQ-057", d, ev=d.safe + "   [" + ", ".join(wc[:5]) + "]"))
    for d in c.all("sslproxy_flags"):
        up = " ".join(d.args).upper()
        if "DONT_VERIFY_PEER" in up:
            ff.append(F("OSQ-053", d)); fails.add("053")
        if "DONT_VERIFY_DOMAIN" in up:
            ff.append(F("OSQ-054", d)); fails.add("054")
    for d in c.all("sslproxy_version"):
        if d.args and d.args[0] in ("2", "3"):
            ff.append(F("OSQ-056", d))
    for d in c.all("sslproxy_cipher"):
        wc = weak_ciphers(" ".join(d.args))
        if wc:
            ff.append(F("OSQ-057", d, ev=d.safe + "   [" + ", ".join(wc[:5]) + "]"))
    for d in c.ports():
        o = d.opts()
        is_tls = d.name == "https_port" or "ssl-bump" in o
        if not is_tls:
            continue
        if tls_min_weak(o.get("tls-min-version", "")):
            ff.append(F("OSQ-055", d))
        elif "tls-min-version" not in o and "NO_TLSV1" not in o.get("options", "").upper():
            ff.append(F("OSQ-058", d))
        if o.get("version", "") in ("2", "3"):
            ff.append(F("OSQ-056", d))
        wc = weak_ciphers(o.get("cipher", ""))
        if wc:
            ff.append(F("OSQ-057", d, ev=d.safe + "   [" + ", ".join(wc[:5]) + "]"))
        ff.extend(_key_check(c, d, "ssl-bump" in o))
    for r in bump_rules:
        if r.action in ("client-first", "server-first"):
            ff.append(F("OSQ-065", r.d))
        if r.action == "bump" and r.positives() == ["all"]:
            ff.append(F("OSQ-059", r.d))
    if bump_rules and not bump_ports:
        ff.append(F("OSQ-067", bump_rules[0].d))
    for r in c.rules["sslproxy_cert_sign"]:
        if r.action.lower() == "signtrusted" and (not r.acls or r.positives() == ["all"]):
            ff.append(F("OSQ-064", r.d)); fails.add("064")
    d = c.last("sslcrtd_program")
    if d:
        opts, _pos = helper_args(d.args[1:])
        db = opts.get("-s", "")
        if db:
            real = c.ctx.real(db, base=c.path.parent)
            if not path_is_dir(real):
                ff.append(F("OSQ-066", d, ev="-s " + db + " (not found)"))
            elif _perms_on():
                if is_world_writable(real):
                    ff.append(F("OSQ-060", d, ev=db + " mode " + mode_str(real)))
                leaky = []
                for dp, _dn, fns in os.walk(real):
                    for fn in fns:
                        fp = Path(dp) / fn
                        if (fn.endswith(".pem") or fn.endswith(".key") or "certs" in dp) and \
                                (is_world_readable(fp) or is_group_readable(fp)):
                            leaky.append(fp)
                    if len(leaky) > 50:
                        break
                if leaky:
                    ff.append(F("OSQ-061", d, ev=str(len(leaky)) + " file(s) e.g. " + c.ctx.display(leaky[0]) +
                                " mode " + mode_str(leaky[0])))
    if bumping and deny_all and not fails:
        ff.append(F("OSQ-152", bump_ports[0], ev="sslproxy_cert_error deny all; upstream verification on"))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — authentication helpers
# ═══════════════════════════════════════════════════════════════

def _secret_file_check(c: SquidConf, d: Directive, path: str, keytab: bool = False) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    real = c.ctx.real(path, base=c.path.parent)
    if not path_exists(real):
        return [F("OSQ-074", d, ev=path + " (not found)")]
    if not _perms_on():
        return ff
    if keytab:
        if is_world_readable(real):
            ff.append(F("OSQ-077", d, ev=path + " mode " + mode_str(real)))
        return ff
    if is_world_writable(real):
        ff.append(F("OSQ-072", d, ev=path + " mode " + mode_str(real)))
    if is_world_readable(real):
        ff.append(F("OSQ-071", d, ev=path + " mode " + mode_str(real)))
    elif is_group_readable(real):
        ff.append(F("OSQ-073", d, ev=path + " mode " + mode_str(real)))
    return ff

def _ldap_check(d: Directive, params: List[str]) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    opts, _pos = helper_args(params)
    uri = opts.get("-H", "")
    tls = uri.lower().startswith("ldaps://") or "-Z" in opts or "-ZZ" in opts
    if (uri or opts.get("-h") or not opts.get("-H")) and not tls:
        ff.append(F("OSQ-081", d))
    if "-w" in opts:
        ff.append(F("OSQ-082", d))
    return ff

def check_auth(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    schemes = c.auth_schemes()
    for scheme, lines in schemes.items():
        if scheme == "ntlm":
            ff.append(F("OSQ-078", lines[0]))
        for d in lines:
            if len(d.args) < 2:
                continue
            key = d.args[1].lower()
            if key == "program" and len(d.args) >= 3:
                helper = Path(d.args[2]).name
                params = d.args[3:]
                opts, pos = helper_args(params)
                if "-d" in opts:
                    ff.append(F("OSQ-080", d))
                if helper.startswith("basic_ncsa_auth") or helper == "ncsa_auth":
                    if pos:
                        ff.extend(_secret_file_check(c, d, pos[-1]))
                elif helper.startswith("digest_file_auth") or helper == "digest_pw_auth":
                    if "-c" not in opts:
                        ff.append(F("OSQ-076", d))
                    if pos:
                        ff.extend(_secret_file_check(c, d, pos[-1]))
                elif "kerberos" in helper or helper.startswith("negotiate_wrapper"):
                    kt = opts.get("-k", "")
                    m = re.search(r"KRB5_KTNAME=(?:FILE:)?(\S+)", d.raw)
                    kt = kt or (m.group(1) if m else "")
                    if kt:
                        ff.extend(_secret_file_check(c, d, kt, keytab=True))
                elif "ldap" in helper:
                    ff.extend(_ldap_check(d, params))
                    if "-W" in opts:
                        ff.extend(_secret_file_check(c, d, opts["-W"]))
            elif key == "credentialsttl" and scheme == "basic":
                h = parse_duration_h(d.args[2:])
                if h is not None and h > float(CONFIG.get("max_credentials_ttl_h", 8)):
                    ff.append(F("OSQ-075", d, ev=d.safe + "   (≈" + str(round(h, 1)) + " h)",
                                severity="medium" if h > 24 * 7 else None))
            elif key == "casesensitive" and scheme == "basic":
                if len(d.args) > 2 and d.args[2].lower() == "off":
                    ff.append(F("OSQ-079", d))
    for d in c.all("external_acl_type"):
        if "ldap" in d.raw.lower():
            toks = d.args
            idx = next((i for i, t in enumerate(toks) if "/" in t and "ldap" in t.lower()), -1)
            if idx >= 0:
                ff.extend(_ldap_check(d, toks[idx + 1:]))
                if "-d" in toks[idx + 1:]:
                    ff.append(F("OSQ-080", d))
    if "basic" in schemes:
        plain = [d for d in c.ports() if d.name == "http_port" and not ({"intercept", "tproxy", "transparent"}
                                                                         & set(d.opts()))]
        if plain or not c.ports():
            d = plain[0] if plain else schemes["basic"][0]
            ff.append(F("OSQ-070", d, ev=d.safe + "   + auth_param basic"))
    if c.auth_enforced() and not c.acls_of_type("max_user_ip"):
        ff.append(F("OSQ-083", ev="no max_user_ip ACL", file=c.display))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — cache_peer & reverse proxy
# ═══════════════════════════════════════════════════════════════

def check_peers(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    peer_access = {r.args[0] for r in c.all("cache_peer_access") if r.args}
    for d in c.all("cache_peer"):
        if len(d.args) < 2:
            continue
        host = d.args[0]
        o = Directive("x", d.args[4:], d.file, d.line, d.raw, d.base).opts()
        name = o.get("name", host)
        login = o.get("login", "")
        tls = any(k in o for k in ("tls", "ssl"))
        if login.upper() == "PASS":
            ff.append(F("OSQ-090", d))
        elif login.upper() == "PASSTHRU":
            ff.append(F("OSQ-094", d))
        elif ":" in login:
            ff.append(F("OSQ-091", d))
        flags = (o.get("tls-flags", "") + "," + o.get("sslflags", "")).upper()
        if "DONT_VERIFY_PEER" in flags:
            ff.append(F("OSQ-092", d))
        if login and login.upper() not in ("PASSTHRU", "NEGOTIATE") and not tls and not is_loopback(host):
            ff.append(F("OSQ-093", d))
        if "originserver" in o and name not in peer_access and host not in peer_access:
            ff.append(F("OSQ-095", d))
    return ff

def check_reverse(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    accel = c.accel_ports()
    if not accel:
        return ff
    for d in accel:
        if "allow-direct" in d.opts():
            ff.append(F("OSQ-101", d))
    for r in c.rules["http_access"]:
        if r.action != "allow":
            continue
        pos = r.positives()
        if "manager" in pos:
            continue
        if not any(c.is_dest_acl(n) for n in pos) and not any(c.is_client_acl(n) for n in pos):
            ff.append(F("OSQ-100", r.d, ev=r.text() + "   (accel " + accel[0].safe[:60] + ")"))
            break
    origins = [d for d in c.all("cache_peer") if "originserver" in " ".join(d.args).lower()]
    for d in accel:
        o = d.opts()
        if ("vhost" in o or "vport" in o) and not origins:
            ff.append(F("OSQ-102", d))
            break
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — privacy, logging, system, version
# ═══════════════════════════════════════════════════════════════

def check_privacy(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    via, fwd, sup = c.value("via", "on"), c.value("forwarded_for", "on"), c.value("httpd_suppress_version_string", "off")
    if via != "off":
        ff.append(F("OSQ-110", c.last("via"), ev="" if c.last("via") else "via on (default)", file=c.display))
    if fwd == "on":
        ff.append(F("OSQ-111", c.last("forwarded_for"), ev="" if c.last("forwarded_for") else
                    "forwarded_for on (default)", file=c.display))
    if sup != "on":
        ff.append(F("OSQ-112", c.last("httpd_suppress_version_string"),
                    ev="" if c.last("httpd_suppress_version_string") else "httpd_suppress_version_string off (default)",
                    file=c.display))
    if via == "off" and sup == "on":
        ff.append(F("OSQ-153", c.last("httpd_suppress_version_string")))
    if not any(len(d.args) > 1 and d.args[1].lower() == "deny" for d in c.all("request_header_access")):
        ff.append(F("OSQ-113", ev="no request_header_access … deny", file=c.display))
    if c.value("strip_query_terms", "on") == "off":
        ff.append(F("OSQ-114", c.last("strip_query_terms")))
    if c.value("log_mime_hdrs", "off") == "on":
        ff.append(F("OSQ-115", c.last("log_mime_hdrs")))
    return ff

def _log_path(arg: str) -> str:
    for pre in ("daemon:", "stdio:"):
        if arg.startswith(pre):
            return arg[len(pre):]
    if arg.startswith("/"):
        return arg
    return ""

def check_logging(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    al = c.all("access_log") + c.all("cache_access_log")
    if al and al[0].args and al[0].args[0].lower() == "none" and len(al[0].args) == 1:
        ff.append(F("OSQ-120", al[0]))
    d = c.last("logfile_rotate")
    if d and d.args and d.args[0] == "0":
        ff.append(F("OSQ-121", d))
    d = c.last("debug_options")
    if d:
        lv = [_num(a.split(",")[1]) for a in d.args if "," in a]
        if lv and max(lv) >= 5:
            ff.append(F("OSQ-122", d))
    cl = c.last("cache_log")
    if cl and cl.args and cl.args[0] == "/dev/null":
        ff.append(F("OSQ-125", cl))
    if not _perms_on():
        return ff
    access_paths = [_log_path(x.args[0]) for x in al if x.args] + ["/var/log/squid/access.log"]
    other = [_log_path(cl.args[0]) if cl and cl.args else "/var/log/squid/cache.log"]
    seen_dirs: Set[str] = set()
    for p in [x for x in access_paths + other if x and x != "/dev/null"]:
        real = c.ctx.real(p)
        if not path_exists(real):
            continue
        if p in access_paths and is_world_readable(real):
            ff.append(F("OSQ-123", ev=p + " mode " + mode_str(real), file=c.ctx.display(real)))
        par = real.parent
        if str(par) not in seen_dirs and is_world_writable(par):
            seen_dirs.add(str(par))
            ff.append(F("OSQ-124", ev=c.ctx.display(par) + " mode " + mode_str(par), file=c.ctx.display(par)))
    from .audit import dedupe
    return dedupe(ff)

def check_system(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for d in c.all("cache_dir"):
        if len(d.args) < 2 or not _perms_on():
            continue
        real = c.ctx.real(d.args[1])
        if path_exists(real):
            if is_world_writable(real):
                ff.append(F("OSQ-130", d, ev=d.args[1] + " mode " + mode_str(real)))
            elif is_group_writable(real):
                ff.append(F("OSQ-131", d, ev=d.args[1] + " mode " + mode_str(real)))
    if c.value("cache_effective_user") == "root":
        ff.append(F("OSQ-132", c.last("cache_effective_user")))
    if c.value("cache_effective_group") in ("root", "wheel"):
        ff.append(F("OSQ-133", c.last("cache_effective_group")))
    d = c.last("coredump_dir")
    if d and d.args and d.args[0] != "none":
        p = d.args[0].rstrip("/") or "/"
        if p in _WORLD_DIRS or (_perms_on() and is_world_writable(c.ctx.real(p))):
            ff.append(F("OSQ-134", d))
    d = c.last("pid_filename")
    if d and d.args and d.args[0] != "none":
        par = str(Path(d.args[0]).parent)
        if par in _WORLD_DIRS or (_perms_on() and is_world_writable(c.ctx.real(par))):
            ff.append(F("OSQ-138", d))
    d = c.last("request_body_max_size")
    if d is None or (d.args and d.args[0] in ("0", "none")):
        ff.append(F("OSQ-139", d, ev="" if d else "request_body_max_size unset (unlimited)", file=c.display))
    if _perms_on():
        for p in c.files:
            disp = c.ctx.display(p)
            if is_world_writable(p):
                ff.append(F("OSQ-135", ev=disp + " mode " + mode_str(p), file=disp))
            elif is_group_writable(p):
                ff.append(F("OSQ-136", ev=disp + " mode " + mode_str(p), file=disp))
            if disp in c.secret_files and is_world_readable(p):
                ff.append(F("OSQ-137", ev=disp + " mode " + mode_str(p), file=disp))
    return ff

def check_version(c: SquidConf) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for d in c.directives:
        if d.name in _OBSOLETE and d.name not in _IGNORED_DIRECTIVES:
            ff.append(F("OSQ-141", d, ev=d.safe + "   → " + _OBSOLETE[d.name]))
    if c.version:
        vs = str(c.version[0]) + "." + str(c.version[1])
        if c.version[0] < int(CONFIG.get("eol_major", 5)):
            ff.append(F("OSQ-140", ev="Squid " + vs + " (from " + c.version_src + ")", file=c.display))
        elif c.version[0] >= 6:
            ff.append(F("OSQ-142", ev="Squid " + vs + " (from " + c.version_src + ")", file=c.display))
    return ff

def squid_summary(c: SquidConf) -> Dict[str, Any]:
    fwd, acc = c.forward_ports(), c.accel_ports()
    role = ("forward + reverse proxy" if fwd and acc else "reverse proxy (accel)" if acc else "forward proxy")
    if any({"intercept", "tproxy", "transparent"} & set(d.opts()) for d in fwd):
        role += " + intercept"
    return {
        "role": role,
        "version": (str(c.version[0]) + "." + str(c.version[1])) if c.version else "unknown",
        "files": len(c.files),
        "ports": ", ".join(d.name.replace("_port", "") + " " + (d.args[0] if d.args else "?")
                           for d in c.ports()[:6]) or "3128 (default)",
        "http_access": len(c.rules["http_access"]),
        "acls": len(c.acls),
        "auth": ", ".join(sorted(c.auth_schemes())) or "none",
        "ssl_bump": "yes" if c.bump_ports() else "no",
        "peers": len(c.all("cache_peer")),
        "cache_user": c.value("cache_effective_user", "(default)"),
    }

_CHECKS: List[Any] = [check_access, check_manager, check_listen, check_tls, check_auth, check_peers,
                      check_reverse, check_privacy, check_logging, check_system, check_version, check_hygiene]

def audit_squid(c: SquidConf) -> List[Dict[str, Any]]:
    from .audit import _safe_run
    ff: List[Dict[str, Any]] = []
    for fn in _CHECKS:
        _safe_run(ff, lambda fn=fn: fn(c), c.display)
    return ff
