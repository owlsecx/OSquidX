

from __future__ import annotations
from .deps import Any, re
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# SECRET MASKING
# ═══════════════════════════════════════════════════════════════

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

_LOGIN_RE = re.compile(r"(login=)([^:\s]+):(\S+)", re.I)
_PW_OPT_RE = re.compile(r"((?:^|\s)-w\s+)(\S+)")
_KV_PW_RE = re.compile(r"((?:password|passwd|pass|secret|community)=)(\S+)", re.I)

def redact(raw: str) -> str:
    """Mask secrets inside one squid.conf line before it is shown anywhere."""
    s = raw.strip()
    if CONFIG.get("show_secrets"):
        return s
    toks = s.split()
    if toks and toks[0].lower() == "cachemgr_passwd" and len(toks) > 1 and toks[1] not in ("none", "disable"):
        toks[1] = mask_secret(toks[1])
        s = " ".join(toks)
    if len(toks) > 3 and toks[0].lower() == "acl" and toks[2].lower() == "snmp_community":
        s = " ".join(toks[:3] + [t if t.lower() in ("public", "private") else mask_secret(t) for t in toks[3:]])
    s = _LOGIN_RE.sub(lambda m: m.group(1) + m.group(2) + ":" + mask_secret(m.group(3)), s)
    s = _PW_OPT_RE.sub(lambda m: m.group(1) + mask_secret(m.group(2)), s)
    s = _KV_PW_RE.sub(lambda m: m.group(1) + mask_secret(m.group(2)), s)
    return s[:220]
