

from __future__ import annotations
from .deps import Dict, List, Optional, Path, Set, Tuple, os, re
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

_SQUID_DIRS: Tuple[str, ...] = ("etc/squid", "etc/squid3", "etc/squid4", "etc/squid5", "etc/squid6",
                                "usr/local/etc/squid", "usr/local/squid/etc", "opt/squid/etc",
                                "etc/squid-deb-proxy", "usr/local/etc/squid3")
_MAIN_RE = re.compile(r"^squid[\w.-]*\.conf$", re.I)

def is_main_conf(p: Path) -> bool:
    return bool(_MAIN_RE.match(p.name)) and not p.name.endswith((".default", ".documented"))

def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    limit = limit or int(CONFIG.get("max_files", 400))
    found: List[Path] = []
    seen: Set[str] = set()
    for rel in _SQUID_DIRS:
        d = root / rel
        if d.is_dir():
            for p in sorted(d.iterdir()):
                if p.is_file() and is_main_conf(p) and str(p) not in seen:
                    seen.add(str(p)); found.append(p)
    etc = root / "etc"
    if etc.is_dir():
        base_depth = len(etc.parts)
        for dp, dns, fns in os.walk(etc):
            if len(Path(dp).parts) - base_depth >= 3:
                dns[:] = []
            dns[:] = [x for x in dns if x not in ("conf.d", "ssl", "ssl_db", "certs")]
            for fn in fns:
                p = Path(dp) / fn
                if fn == "squid.conf" and str(p) not in seen:
                    seen.add(str(p)); found.append(p)
            if len(found) >= limit:
                break
    return {"squid": found[:limit]}

def expand_input(p: Path) -> List[Path]:
    if p.is_file():
        return [p]
    mains = sorted(x for x in p.iterdir() if x.is_file() and is_main_conf(x))
    if mains:
        return mains
    return sorted(x for x in p.iterdir() if x.is_file() and x.suffix == ".conf")
