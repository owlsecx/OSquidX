

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, glob, gzip, ipaddress, os, re
from .config import CONFIG
from .knowledge import _AUTH_ACL_TYPES, _BUILTIN_ACLS, _CLIENT_ACL_TYPES, _DEST_ACL_TYPES, _WEAK_CIPHER_RE
from .masking import _LOGIN_RE, _PW_OPT_RE, redact
from .paths import Ctx

# ═══════════════════════════════════════════════════════════════
# SQUID.CONF PARSER
# ═══════════════════════════════════════════════════════════════

_TOKEN_RE = re.compile(r'"[^"]*"|\S+')

class Directive:
    __slots__ = ("name", "args", "file", "line", "raw", "base")

    def __init__(self, name: str, args: List[str], file: str, line: int, raw: str, base: Path) -> None:
        self.name, self.args, self.file, self.line, self.raw, self.base = name, args, file, line, raw, base

    @property
    def safe(self) -> str:
        return redact(self.raw)

    def opts(self) -> Dict[str, str]:
        """key=value and bare flags of a port / peer / helper line."""
        out: Dict[str, str] = {}
        for a in self.args:
            if "=" in a:
                k, _, v = a.partition("=")
                out[k.lower()] = v
            else:
                out[a.lower()] = ""
        return out

class AccessRule:
    __slots__ = ("kind", "action", "acls", "d")

    def __init__(self, kind: str, action: str, acls: List[Tuple[bool, str]], d: Directive) -> None:
        self.kind, self.action, self.acls, self.d = kind, action, acls, d

    def positives(self) -> List[str]:
        return [n for neg, n in self.acls if not neg]

    def negatives(self) -> List[str]:
        return [n for neg, n in self.acls if neg]

    def text(self) -> str:
        return self.d.safe

_ACCESS_KINDS: Tuple[str, ...] = (
    "http_access", "icp_access", "htcp_access", "htcp_clr_access", "snmp_access", "miss_access",
    "follow_x_forwarded_for", "sslproxy_cert_error", "ssl_bump", "always_direct", "never_direct",
    "http_reply_access", "adapted_http_access", "sslproxy_cert_sign",
)

class SquidConf:
    """One main squid.conf with all of its includes resolved."""

    def __init__(self, path: Path, ctx: Ctx, display: str) -> None:
        self.path, self.ctx, self.display = path, ctx, display
        self.directives: List[Directive] = []
        self.files: List[Path] = []
        self.read_errors: List[Tuple[str, str]] = []
        self.include_issues: List[Tuple[str, Directive, str]] = []
        self.acls: Dict[str, Dict[str, Any]] = {}
        self.acl_conflicts: List[Directive] = []
        self.acl_files: List[Tuple[str, str, Path, Directive]] = []
        self.rules: Dict[str, List[AccessRule]] = {k: [] for k in _ACCESS_KINDS}
        self.bad_actions: List[Directive] = []
        self.version: Optional[Tuple[int, int]] = None
        self.version_src = ""
        self.secret_files: Set[str] = set()

    # ── loading ────────────────────────────────────────────────
    def load(self) -> "SquidConf":
        self._load(self.path, 0, [])
        self._index()
        self._detect_version()
        return self

    def _load(self, p: Path, depth: int, stack: List[str], via: Optional[Directive] = None) -> None:
        key = os.path.abspath(p)
        if key in stack or depth > int(CONFIG.get("max_include_depth", 16)):
            if via is not None:
                self.include_issues.append(("loop", via, self.ctx.display(p)))
            return
        if len(self.files) >= int(CONFIG.get("max_files", 400)):
            return
        disp = self.ctx.display(p)
        try:
            if p.stat().st_size > 8 * 1024 * 1024:
                raise OSError("file larger than 8 MiB")
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_errors.append((disp, str(e)))
            return
        self.files.append(p)
        stack = stack + [key]
        pending, start = "", 0
        for no, line in enumerate(text.splitlines(), 1):
            if not pending:
                start = no
                m = re.search(r"WELCOME TO SQUID\s+(\d+)\.(\d+)", line, re.I)
                if m and self.version is None:
                    self.version = (int(m.group(1)), int(m.group(2)))
                    self.version_src = disp + ":" + str(no)
            s = line.rstrip()
            if s.endswith("\\"):
                pending += s[:-1] + " "
                continue
            s = (pending + s).strip()
            pending = ""
            if not s or s.startswith("#"):
                continue
            s = re.sub(r"\s#.*$", "", s)       # a comment may follow the values
            toks = _TOKEN_RE.findall(s)
            name = toks[0].lower()
            args = toks[1:]
            if name in ("if", "else", "endif"):
                continue
            d = Directive(name, args, disp, start, s, p.parent)
            if name == "include":
                for pat in args:
                    real = self.ctx.real(pat.strip('"'), base=self.path.parent)
                    hits = sorted(glob.glob(str(real)))
                    if not hits:
                        self.include_issues.append(("missing", d, pat))
                    for h in hits:
                        if os.path.isfile(h):
                            self._load(Path(h), depth + 1, stack, d)
                continue
            self.directives.append(d)

    def _index(self) -> None:
        for d in self.directives:
            if d.name == "acl" and len(d.args) >= 2:
                name, typ = d.args[0], d.args[1].lower()
                vals: List[str] = []
                for v in d.args[2:]:
                    if v.startswith('"') and v.endswith('"') and len(v) > 2:
                        real = self.ctx.real(v.strip('"'), base=self.path.parent)
                        self.acl_files.append((name, v.strip('"'), real, d))
                        try:
                            for ln in real.read_text(encoding="utf-8", errors="replace").splitlines():
                                ln = ln.split("#", 1)[0].strip()
                                if ln:
                                    vals.extend(ln.split())
                        except OSError:
                            pass
                    elif v.startswith("-") and not vals and len(v) <= 3:
                        continue  # -i / -n flags
                    else:
                        vals.append(v)
                ent = self.acls.get(name)
                if ent is None:
                    self.acls[name] = {"type": typ, "values": vals, "d": d}
                else:
                    if ent["type"] != typ:
                        self.acl_conflicts.append(d)
                    ent["values"].extend(vals)
            elif d.name in self.rules:
                args = list(d.args)
                if d.name == "sslproxy_cert_sign":
                    if not args:
                        continue
                    action = args[0].lower()
                    acl_toks = args[1:]
                else:
                    if not args:
                        self.bad_actions.append(d)
                        continue
                    action = args[0].lower()
                    acl_toks = args[1:]
                    if d.name != "ssl_bump" and action not in ("allow", "deny"):
                        self.bad_actions.append(d)
                        continue
                acls = []
                for t in acl_toks:
                    if t.startswith("!"):
                        acls.append((True, t[1:]))
                    else:
                        acls.append((False, t))
                self.rules[d.name].append(AccessRule(d.name, action, acls, d))
            if d.name == "cachemgr_passwd" and d.args and d.args[0] not in ("none", "disable"):
                self.secret_files.add(d.file)
            if d.name == "cache_peer" and _LOGIN_RE.search(d.raw):
                self.secret_files.add(d.file)
            if d.name == "auth_param" and _PW_OPT_RE.search(d.raw):
                self.secret_files.add(d.file)

    def _detect_version(self) -> None:
        if self.ctx.squid_version:
            m = re.match(r"(\d+)\.(\d+)", self.ctx.squid_version)
            if m:
                self.version = (int(m.group(1)), int(m.group(2)))
                self.version_src = "--squid-version"
                return
        if self.version is not None:
            return
        if self.ctx.root:
            st = self.ctx.real("/var/lib/dpkg/status")
            try:
                txt = st.read_text(encoding="utf-8", errors="replace")
                m = re.search(r"^Package: squid\s*\n(?:[^\n]+\n)*?Version: (?:\d+:)?(\d+)\.(\d+)", txt, re.M)
                if m:
                    self.version = (int(m.group(1)), int(m.group(2)))
                    self.version_src = "/var/lib/dpkg/status"
                    return
            except OSError:
                pass
            for cl in ("/usr/share/doc/squid/changelog.Debian.gz", "/usr/share/doc/squid/changelog.gz"):
                try:
                    with gzip.open(self.ctx.real(cl), "rt", encoding="utf-8", errors="replace") as fh:
                        head = fh.readline()
                    m = re.search(r"\((?:\d+:)?(\d+)\.(\d+)", head)
                    if m:
                        self.version = (int(m.group(1)), int(m.group(2)))
                        self.version_src = cl
                        return
                except (OSError, EOFError):
                    pass

    # ── queries ────────────────────────────────────────────────
    def all(self, name: str) -> List[Directive]:
        return [d for d in self.directives if d.name == name]

    def last(self, name: str) -> Optional[Directive]:
        xs = self.all(name)
        return xs[-1] if xs else None

    def value(self, name: str, default: str = "") -> str:
        d = self.last(name)
        return d.args[0].lower() if d and d.args else default

    def acl_type(self, name: str) -> Optional[str]:
        if name in self.acls:
            return self.acls[name]["type"]
        return _BUILTIN_ACLS.get(name)

    def acl_values(self, name: str) -> List[str]:
        if name in self.acls:
            return list(self.acls[name]["values"])
        if name == "all":
            return ["all"]
        return []

    def acl_defined(self, name: str) -> bool:
        return name in self.acls or name in _BUILTIN_ACLS

    def is_broad_src(self, name: str) -> bool:
        if name == "all":
            return True
        if self.acl_type(name) != "src":
            return False
        return any(_broad_net(v) for v in self.acl_values(name))

    def is_client_acl(self, name: str) -> bool:
        t = self.acl_type(name)
        if t is None:
            return True  # undefined ACL → reported separately; avoid double counting
        return t in _CLIENT_ACL_TYPES and not self.is_broad_src(name) and name != "all"

    def is_dest_acl(self, name: str) -> bool:
        return self.acl_type(name) in _DEST_ACL_TYPES or name in ("to_localhost", "to_linklocal")

    def acls_of_type(self, typ: str) -> List[str]:
        return [n for n, e in self.acls.items() if e["type"] == typ]

    def ports(self) -> List[Directive]:
        return [d for d in self.directives if d.name in ("http_port", "https_port")]

    def forward_ports(self) -> List[Directive]:
        return [d for d in self.ports() if "accel" not in d.opts()]

    def accel_ports(self) -> List[Directive]:
        return [d for d in self.ports() if "accel" in d.opts()]

    def bump_ports(self) -> List[Directive]:
        return [d for d in self.ports() if "ssl-bump" in d.opts()]

    def auth_schemes(self) -> Dict[str, List[Directive]]:
        out: Dict[str, List[Directive]] = {}
        for d in self.all("auth_param"):
            if d.args:
                out.setdefault(d.args[0].lower(), []).append(d)
        return out

    def auth_enforced(self) -> bool:
        for r in self.rules["http_access"]:
            if r.action == "allow":
                for n in r.positives():
                    if self.acl_type(n) in _AUTH_ACL_TYPES:
                        return True
        return False

def _broad_net(v: str) -> bool:
    v = v.strip()
    if v.lower() == "all":
        return True
    try:
        if "-" in v and "/" not in v:
            a, b = v.split("-", 1)
            lo, hi = ipaddress.ip_address(a), ipaddress.ip_address(b)
            return int(hi) - int(lo) > (1 << 24)
        net = ipaddress.ip_network(v, strict=False)
        return net.prefixlen < (8 if net.version == 4 else 7)
    except ValueError:
        return False

def port_addr(d: Directive) -> Tuple[str, str]:
    """(host, port) of http_port / https_port; host '' means all interfaces."""
    a = d.args[0] if d.args else ""
    m = re.match(r"^\[(.+)\]:(\d+)$", a)
    if m:
        return m.group(1), m.group(2)
    if a.count(":") == 1:
        h, _, p = a.partition(":")
        return h, p
    if a.isdigit():
        return "", a
    return a, ""

def is_wildcard_host(h: str) -> bool:
    return h in ("", "0.0.0.0", "::", "*", "[::]")

def is_loopback(h: str) -> bool:
    h = h.strip("[]")
    if h in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False

def port_ranges(vals: List[str]) -> List[Tuple[int, int]]:
    out = []
    for v in vals:
        m = re.match(r"^(\d+)(?:-(\d+))?$", v)
        if m:
            lo = int(m.group(1))
            out.append((lo, int(m.group(2)) if m.group(2) else lo))
    return out

def parse_duration_h(args: List[str]) -> Optional[float]:
    if not args:
        return None
    try:
        n = float(args[0])
    except ValueError:
        return None
    unit = (args[1].lower() if len(args) > 1 else "seconds").rstrip("s")
    mult = {"second": 1 / 3600, "sec": 1 / 3600, "minute": 1 / 60, "min": 1 / 60, "hour": 1, "day": 24,
            "week": 168, "fortnight": 336, "month": 720, "year": 8760, "decade": 87600}.get(unit, 1 / 3600)
    return n * mult

def tls_min_weak(v: str) -> bool:
    return v.strip().lower() in ("1.0", "1.1", "1", "tls1.0", "tls1.1", "tlsv1", "tlsv1.1", "tlsv1.0")

def weak_ciphers(v: str) -> List[str]:
    out = []
    for t in re.split(r"[:,\s]+", v or ""):
        if not t or t[0] in "!-+@":
            continue
        if _WEAK_CIPHER_RE.match(t):
            out.append(t)
    return out
