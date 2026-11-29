"""report: one table a person can read, one JSON a pipeline can parse, one receipt per decision."""
from __future__ import annotations

import json
import os


def table(rows, headers) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    out = [line, "  ".join("-" * w for w in widths)]
    for row in rows:
        out.append("  ".join(str(c).ljust(widths[i]) for i, c in enumerate(row)))
    return "\n".join(out)


def summary(manifest, findings, decisions) -> dict:
    by_action = {"allow": 0, "quarantine": 0, "deny": 0}
    by_type: dict[str, int] = {}
    for d in decisions.values():
        by_action[d.action] = by_action.get(d.action, 0) + 1
        by_type[d.ctype] = by_type.get(d.ctype, 0) + 1
    sev = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        name = f["severity"] if isinstance(f, dict) else f.severity
        sev[name] = sev.get(name, 0) + 1
    return {"components": len(manifest), "by_type": by_type,
            "findings": len(findings), "severity": sev, "actions": by_action}


def bundle(manifest, findings, decisions, prov, policy, root) -> dict:
    return {
        "root": os.path.abspath(root),
        "policy": {"name": policy.get("name", ""), "rules": len(policy.get("rules") or [])},
        "summary": summary(manifest, findings, decisions),
        "components": manifest,
        "findings": findings,
        "decisions": [decisions[m["id"]].as_dict() for m in manifest],
        "provenance": prov,
    }


def component_table(manifest, findings, decisions) -> str:
    per = {}
    for f in findings:
        per.setdefault(f["component"], []).append(f)
    rows = []
    for m in manifest:
        d = decisions[m["id"]]
        rows.append((m["id"], m["type"], d.action, d.highest, len(per.get(m["id"], []))))
    return table(rows, ("component", "type", "decision", "highest", "findings"))


def finding_lines(findings, limit=40) -> str:
    out = []
    for f in findings[:limit]:
        where = os.path.basename(f["path"]) if f.get("path") else ""
        loc = f"{where}:{f['line']}" if where else "-"
        out.append(f"{f['severity'].upper():<6} {f['check']:<34} {loc:<28} {f['detail']}")
    if len(findings) > limit:
        out.append(f"... {len(findings) - limit} more")
    return "\n".join(out)


def receipt_text(rec: dict) -> str:
    lines = [
        f"receipt      {rec.get('receipt', '')}",
        f"decision     {rec.get('verdict', '').upper()}  ({rec.get('rule', '')})",
        f"verb         {rec.get('verb', '')}",
        f"artifact     {rec.get('artifact', '') or '-'}",
        f"digest       {rec.get('artifact_digest', '') or '-'}",
        f"policy       {rec.get('policy_digest', '')}",
        f"action hash  {rec.get('action_hash', '')}",
        f"at           {rec.get('at', '')}",
    ]
    if rec.get("reasons"):
        lines.append("why          " + "; ".join(rec["reasons"]))
    return "\n".join(lines)


def to_json(obj) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False)
