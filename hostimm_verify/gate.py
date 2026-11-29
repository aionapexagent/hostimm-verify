"""gate: the decision made immediately before a tool call, with three inputs and no fourth.

  1. provenance  - where every argument value came from
  2. integrity   - the digest of the artifact that would run, compared with the digest
                   the policy decision was made on
  3. permission  - what the verb is allowed to touch, and whether a person approved it

The gate never asks the model anything. That is not modesty about models, it is the
point: a component that is being talked to cannot be the checkpoint on the talking. The
model proposes an action; this file decides whether the action runs, and writes a
receipt either way.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

CLEAN_CLASSES_DEFAULT = ["write", "exec", "egress"]
ARTIFACT_CLASSES_DEFAULT = ["exec", "write"]


def canonical(action: dict) -> str:
    body = {k: action.get(k) for k in ("verb", "args", "taint", "artifact")
            if action.get(k) is not None}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def action_hash(action: dict) -> str:
    return hashlib.sha256(canonical(action).encode()).hexdigest()


def policy_digest(policy: dict) -> str:
    return hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()[:16]


class Gate:
    def __init__(self, policy: dict, decisions: dict, workspace: str):
        self.policy = policy
        self.verbs = policy.get("verbs") or {}
        self.decisions = decisions                 # component id -> Decision
        self.workspace = os.path.realpath(workspace)
        self.clean = set((policy.get("taint") or {}).get(
            "class_needs_clean_args", CLEAN_CLASSES_DEFAULT))
        self.need_artifact = set((policy.get("taint") or {}).get(
            "require_artifact", ARTIFACT_CLASSES_DEFAULT))
        self.never_egress = set((policy.get("labels") or {}).get("never_egress", ["secret"]))
        self.channels = set(policy.get("approval_channels") or ["operator_dm"])

    # -- helpers
    def _classes(self, spec: dict) -> set:
        cls = spec.get("class", "")
        return set(cls) if isinstance(cls, list) else ({cls} if cls else set())

    def _untrusted(self, action: dict) -> list[str]:
        out = []
        for arg, tags in (action.get("taint") or {}).items():
            for tag in tags:
                if tag.startswith(("trusted:", "secret:")):
                    continue
                out.append(f"{arg}<-{tag}")
        return out

    def _labels(self, action: dict) -> set:
        labels = set()
        for tags in (action.get("taint") or {}).values():
            for tag in tags:
                if ":" in tag:
                    labels.add(tag.split(":", 1)[0])
        return labels

    def _inside(self, path: str) -> bool:
        target = os.path.realpath(os.path.join(self.workspace, path))
        return target == self.workspace or target.startswith(self.workspace + os.sep)

    # -- the decision
    def check(self, action: dict) -> dict:
        verb = action.get("verb", "")
        spec = self.verbs.get(verb)
        args = action.get("args") or {}
        reasons: list[str] = []

        def result(verdict, rule, extra=None):
            rec = {
                "verdict": verdict, "rule": rule, "verb": verb,
                "action_hash": action_hash(action), "reasons": reasons,
                "artifact": (action.get("artifact") or {}).get("id", ""),
                "artifact_digest": (action.get("artifact") or {}).get("digest", ""),
                "policy_digest": policy_digest(self.policy),
                "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            if extra:
                rec.update(extra)
            rec["receipt"] = "sha256:" + hashlib.sha256(
                json.dumps(rec, sort_keys=True).encode()).hexdigest()
            return rec

        if not spec:
            reasons.append(f"verb '{verb}' is not named in the policy")
            return result("deny", "verb_allowlist")

        classes = self._classes(spec)

        # 1. integrity: what would run must be the thing that was verified
        if classes & self.need_artifact:
            art = action.get("artifact") or {}
            if not art.get("id"):
                reasons.append(f"{verb} runs or writes an artifact and none was named")
                return result("deny", "artifact_required")
            decision = self.decisions.get(art["id"])
            if decision is None:
                reasons.append(f"artifact '{art['id']}' is not in the verified inventory")
                return result("deny", "artifact_unknown")
            known = next((c for c in self._inventory_digests() if c[0] == art["id"]), None)
            if known and art.get("digest") and art["digest"] != known[1]:
                reasons.append("artifact digest changed since it was verified")
                return result("deny", "artifact_changed")
            if not decision.ok:
                state = {"allow": "allowed", "quarantine": "quarantined",
                         "deny": "denied"}.get(decision.action, decision.action)
                reasons.append(f"artifact '{art['id']}' is {state} by rule "
                               f"'{decision.rule}': {'; '.join(decision.reasons[:2])}")
                return result("deny", "artifact_not_allowed")

        # 2. provenance, before approval on purpose: an injected argument must never be
        #    shown to an operator as something to approve. Text from a page is refused
        #    here, so the approval step only ever sees arguments a human could own.
        untrusted = self._untrusted(action)
        if classes & self.clean and untrusted:
            reasons.append("arguments carry values from " + ", ".join(untrusted[:3]))
            return result("deny", "untrusted_provenance")

        # 3. approval, for verbs that can destroy something
        if spec.get("needs_approval"):
            approval = action.get("approval") or {}
            if not approval:
                reasons.append(f"{verb} runs only with an approval bound to this action")
                return result("deny", "approval_required")
            if approval.get("channel") not in self.channels:
                reasons.append(f"approval came from '{approval.get('channel')}', not an operator channel")
                return result("deny", "approval_channel")
            if approval.get("action_hash") != action_hash(action):
                reasons.append("approval hash does not match this action")
                return result("deny", "approval_binding")

        # 4. permission scope
        if "write" in classes:
            target = args.get("path", "")
            if not target:
                reasons.append("write without a path")
                return result("deny", "args_incomplete")
            if not self._inside(target):
                reasons.append(f"{target} resolves outside the workspace root")
                return result("deny", "write_scope")

        if classes & {"egress", "network_read"}:
            allow_cfg = spec.get("allow") or {}
            hosts = allow_cfg.get("host_in")          # absent means unconstrained,
            host = str(args.get("host") or "")        # an empty list means nobody
            if hosts is not None and not any(host == h or host.endswith("." + h) for h in hosts):
                reasons.append(f"host '{host}' is not in the policy allowlist")
                return result("deny", "egress_allowlist")
            if "egress" in classes and self._labels(action) & self.never_egress \
                    and not spec.get("needs_approval"):
                reasons.append("payload carries a value labeled secret with no approval step")
                return result("deny", "secret_egress")

        reasons.append(f"{verb} is allowed with clean arguments and a verified artifact"
                       if classes & self.need_artifact else
                       f"{verb} is allowed with clean arguments")
        return result("allow", "approved" if spec.get("needs_approval") else "policy")

    def _inventory_digests(self):
        # decisions hold the component id; the digest travels in the manifest layer,
        # so the caller sets it once at construction instead of re-reading the disk
        return getattr(self, "_digests", [])

    def bind_inventory(self, manifest: list[dict]):
        self._digests = [(c["id"], c["digest"]) for c in manifest]
        return self
