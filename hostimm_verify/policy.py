"""policy: the written rule that says what may run, evaluated per component.

A policy is data, not code, and it is evaluated in one order: first matching rule wins,
and a rule that matches but whose conditions fail falls to its own `on_fail` action.
That shape is deliberate. "Deny by default with named exceptions" is the only ordering
that survives an ecosystem where a new component type appears every quarter, because
the newcomer is denied before anybody has written a rule for it.
"""
from __future__ import annotations

import fnmatch
import json
import os
from datetime import datetime, timezone

from .checks import SEV

DEFAULT_POLICY = {
    "name": "default",
    "version": 1,
    "default_action": "quarantine",
    "vocabulary": {"actions": ["allow", "quarantine", "deny"]},
    "verbs": {
        "read_file": {"class": "read"},
        "list_dir": {"class": "read"},
        "http_get": {"class": "network_read", "allow": {"host_in": ["docs.python.org", "api.github.com"]}},
        "write_file": {"class": "write", "allow": {"path_prefix": "."}},
        "append_memory": {"class": "write", "allow": {"path_prefix": "."}},
        "http_post": {"class": "egress", "allow": {"host_in": []}},
        "send_email": {"class": "egress", "allow": {"host_in": []}},
        "exec": {"class": "exec", "needs_approval": True},
        "install_package": {"class": "exec", "needs_approval": True},
        "install_skill": {"class": "write", "needs_approval": True},
        "load_model": {"class": "exec", "needs_approval": False},
    },
    "taint": {"class_needs_clean_args": ["write", "exec", "egress"]},
    "labels": {"never_egress": ["secret"]},
    "approval_channels": ["operator_dm", "cli", "signed_config"],
    "rules": [
        {
            "id": "local-read",
            "match": {"type": ["*"]},
            "when": {"max_severity": "medium"},
            "action": "allow",
            "on_fail": "quarantine",
        }
    ],
}


class Decision:
    __slots__ = ("component", "ctype", "action", "rule", "reasons", "highest", "findings")

    def __init__(self, component, ctype, action, rule, reasons, highest, findings):
        self.component = component
        self.ctype = ctype
        self.action = action
        self.rule = rule
        self.reasons = reasons
        self.highest = highest
        self.findings = findings

    @property
    def ok(self):
        return self.action == "allow"

    def as_dict(self):
        return {"component": self.component, "type": self.ctype, "action": self.action,
                "rule": self.rule, "highest": self.highest, "findings": self.findings,
                "reasons": self.reasons}


def load(path: str | None) -> dict:
    if not path:
        return json.loads(json.dumps(DEFAULT_POLICY))
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    merged = json.loads(json.dumps(DEFAULT_POLICY))
    merged.update(data)
    if "verbs" in data:
        verbs = dict(DEFAULT_POLICY["verbs"])
        verbs.update(data["verbs"])
        merged["verbs"] = verbs
    return merged


def validate(policy: dict) -> list[str]:
    problems = []
    if policy.get("default_action") not in ("allow", "quarantine", "deny"):
        problems.append("default_action must be allow, quarantine or deny")
    for i, rule in enumerate(policy.get("rules") or []):
        if rule.get("action") not in ("allow", "quarantine", "deny"):
            problems.append(f"rule {i} ({rule.get('id', '?')}) has no valid action")
        if not isinstance(rule.get("match"), dict):
            problems.append(f"rule {i} ({rule.get('id', '?')}) has no match block")
        if "max_severity" in (rule.get("when") or {}) and \
                rule["when"]["max_severity"] not in SEV:
            problems.append(f"rule {i} ({rule.get('id', '?')}) uses an unknown severity")
    for verb, spec in (policy.get("verbs") or {}).items():
        if not spec.get("class"):
            problems.append(f"verb '{verb}' has no class")
        if spec.get("needs_approval") and not policy.get("approval_channels"):
            problems.append("a verb needs approval but no approval channel is configured")
    return problems


def _matches(rule: dict, component: dict) -> bool:
    match = rule.get("match") or {}
    types = match.get("type") or ["*"]
    if not any(fnmatch.fnmatch(component["type"], t) for t in types):
        return False
    names = match.get("name") or ["*"]
    name = component["id"].split(":", 1)[-1]
    return any(fnmatch.fnmatch(name, n) for n in names)


def _age_days(issued_at: str) -> float:
    try:
        then = datetime.strptime(issued_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return float("inf")
    return (datetime.now(timezone.utc) - then).total_seconds() / 86400.0


def evaluate(component: dict, findings: list[dict], provenance: dict, policy: dict) -> Decision:
    highest = "none"
    for f in findings:
        if SEV[f["severity"]] > SEV[highest]:
            highest = f["severity"]

    default = policy.get("default_action", "quarantine")
    chosen, reasons = None, []
    for rule in policy.get("rules") or []:
        if not _matches(rule, component):
            continue
        when = rule.get("when") or {}
        fails = []
        if "max_severity" in when and SEV[highest] > SEV[when["max_severity"]]:
            fails.append(f"highest finding is {highest}, the rule allows up to {when['max_severity']}")
        if when.get("require_provenance"):
            if not provenance.get("present"):
                fails.append("no attestation is attached")
            elif not provenance.get("digest_match"):
                fails.append("attestation does not name these bytes")
            elif not provenance.get("verified"):
                fails.append(f"attestation present but not verified ({provenance.get('reason', 'unverified')})")
        if "max_age_days" in when and provenance.get("present"):
            age = _age_days(provenance.get("issued_at"))
            if age > float(when["max_age_days"]):
                fails.append(f"attestation is {age:.1f} days old, the rule allows {when['max_age_days']}")
        if when.get("require_pin") and component["type"] == "mcp":
            if any(f["check"] == "mcp.unpinned_fetch" for f in findings):
                fails.append("server runs unpinned code")
        if when.get("forbid_checks"):
            hit = [f["check"] for f in findings if f["check"] in set(when["forbid_checks"])]
            if hit:
                fails.append("forbidden check present: " + ", ".join(sorted(set(hit))))
        if fails:
            reasons.extend(fails)
            return Decision(component["id"], component["type"],
                            rule.get("on_fail", default), rule.get("id", "?"),
                            fails, highest, len(findings))
        reasons.append("rule conditions hold")
        chosen = rule
        break

    if chosen:
        return Decision(component["id"], component["type"], chosen["action"],
                        chosen.get("id", "?"), reasons, highest, len(findings))
    return Decision(component["id"], component["type"], default, "default",
                    ["no rule matched, so the policy default applies"], highest, len(findings))


def save_template(path: str) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(DEFAULT_POLICY, fh, indent=2)
        fh.write("\n")
    return path
