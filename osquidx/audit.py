

from __future__ import annotations
from .presence import path_is_dir
from .deps import Any, Dict, List, Path, Set, Tuple, os, time
from .checks import audit_squid, squid_summary
from .constants import __version__
from .discovery import expand_input
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .parser import SquidConf
from .paths import Ctx
from .rules import finding
from .ui import C, stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OSQ-165", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))
_AUDITORS: Dict[str, Tuple[Any, Any]] = {
    "squid": (audit_squid, squid_summary),
}

def audit_conf(c: SquidConf) -> Dict[str, Any]:
    t0 = time.time()
    if not c.files and not c.read_errors:
        c.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in c.read_errors:
        ff.append(finding("OSQ-166", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    role = "Squid"
    if c.files:
        fn, sfn = _AUDITORS["squid"]
        ff.extend(fn(c))
        try:
            summary = sfn(c)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("OSQ-165", file=c.display, evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("OSQ-164", file=c.display,
                          evidence=role + ", " + str(len(c.directives)) + " directives, " + str(len(c.files)) +
                          " file(s)"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": c.display, "path": str(c.path), "kind": "squid", "role": role, "summary": summary,
        "findings": ff, "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx, group: bool = True) -> Dict[str, Any]:
    """targets: {"squid": [main config files or directories]}."""
    reports: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for p in targets.get("squid", []):
        for f in (expand_input(p) if path_is_dir(p) else [p]):
            k = os.path.abspath(f)
            if k in seen:
                continue
            seen.add(k)
            reports.append(audit_conf(SquidConf(f, ctx, ctx.display(f)).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OSquidX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

# ═══════════════════════════════════════════════════════════════
def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
