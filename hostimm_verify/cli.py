"""cli: the four verbs a person actually types, and nothing else.

    hv init      write a policy and a signing key
    hv scan      inventory, checks and decisions for a bundle
    hv attest    sign one attestation per component
    hv verify    check attestations against the bytes on disk
    hv gate      decide a tool call and write a receipt
    hv audit     prove an audit log was not edited

Exit codes follow the same rule everywhere: 0 when everything is allowed, 2 when
something is denied or quarantined, 1 when the tool could not answer. "Could not
verify" is never reported as clean.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import attest, checks, gate as gate_mod, identity, policy as policy_mod, report


def _analyse(root, policy_path, attestations=None, key=None):
    pol = policy_mod.load(policy_path)
    comps = identity.discover(root)
    manifest = [c.as_dict(root) for c in comps]
    findings = checks.run(comps, root)
    prov = {}
    for m in manifest:
        prov[m["id"]] = _provenance_for(root, m, attestations, key)
    decisions = {}
    for m in manifest:
        mine = [f.as_dict(root) for f in findings if f.component == m["id"]]
        decisions[m["id"]] = policy_mod.evaluate(m, mine, prov[m["id"]], pol)
    return pol, manifest, findings, prov, decisions


def _safe(cid: str) -> str:
    return cid.replace(":", "_").replace("/", "_").replace("\\", "_")


def _provenance_for(root, component, attestations, key) -> dict:
    """What we can prove about this component, in one small dictionary."""
    out = {"present": False, "verified": False, "digest_match": False,
           "source": "", "issued_at": "", "reason": "no attestation"}
    if not attestations:
        return out
    path = os.path.join(attestations, _safe(component["id"]) + ".attest.json")
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as fh:
                env = json.load(fh)
        except (OSError, json.JSONDecodeError):
            out["reason"] = "attestation file is not readable JSON"
            return out
        out["present"] = True
        ok, reason, payload = attest.verify_envelope(env, key)
        out["verified"] = ok
        out["reason"] = reason
        out["source"] = "hv"
        if payload:
            out["issued_at"] = payload.get("issued_at", "")
            subj = payload.get("subject") or {}
            out["digest_match"] = subj.get("digest") == component["digest"]
            if not out["digest_match"]:
                out["reason"] = (out["reason"] + "; subject digest does not match the "
                                 "bytes on disk").strip("; ")
        return out

    # a signature shipped next to the weights, as model hubs publish it
    for suffix in (".sig", ".intoto.jsonl", ".oms", ".bundle"):
        candidate = os.path.join(root, component["path"] + suffix)
        candidate = os.path.abspath(candidate)
        if not os.path.exists(candidate):
            continue
        env = attest.read_dsse(candidate)
        if not env:
            continue
        out["present"] = True
        out["source"] = "dsse"
        match, why = attest.subject_binding(env, component["digest"])
        out["digest_match"] = match
        ok, reason, payload = attest.verify_envelope(env, key)
        out["verified"] = ok
        out["reason"] = f"{why}; {reason}"
        if payload:
            out["issued_at"] = payload.get("issued_at", "")
        return out
    return out


def cmd_init(args) -> int:
    pol_path = os.path.join(args.dir, "hv-policy.json")
    if not os.path.exists(pol_path):
        policy_mod.save_template(pol_path)
        print("policy written:", pol_path)
    else:
        print("policy exists, left alone:", pol_path)
    key = attest.generate_keypair(os.path.join(args.dir, ".hv"))
    print(f"signing backend: {key.get('backend')}")
    for k in ("private", "public"):
        if key.get(k):
            print(f"  {k}: {key[k]}")
    return 0


def cmd_scan(args) -> int:
    key = _load_key(args.key)
    pol, manifest, findings, prov, decisions = _analyse(args.root, args.policy, args.attestations, key)
    fdicts = [f.as_dict(args.root) for f in findings]
    if args.json:
        print(report.to_json(report.bundle(manifest, fdicts, decisions, prov, pol, args.root)))
    else:
        print(report.component_table(manifest, fdicts, decisions))
        if fdicts:
            print("\nfindings")
            print(report.finding_lines(fdicts))
        s = report.summary(manifest, fdicts, decisions)
        print(f"\n{s['components']} components, {s['findings']} findings "
              f"({s['severity'].get('high', 0)} high), "
              f"{s['actions'].get('allow', 0)} allowed, "
              f"{s['actions'].get('quarantine', 0)} quarantined, "
              f"{s['actions'].get('deny', 0)} denied")
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        report_dict = report.bundle(manifest, fdicts, decisions, prov, pol, args.root)
        with open(os.path.join(args.out, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"components": manifest,
                       "findings": fdicts,
                       "policy": {"name": pol.get("name", ""),
                                  "digest": gate_mod.policy_digest(pol)}}, fh, indent=1)
    bad = sum(1 for d in decisions.values() if not d.ok)
    return 0 if bad == 0 else 2


def cmd_attest(args) -> int:
    key = _load_key(args.key, need=True)
    pol, manifest, findings, prov, decisions = _analyse(args.root, args.policy)
    os.makedirs(args.out, exist_ok=True)
    written = 0
    for m in manifest:
        mine = [f.as_dict(args.root) for f in findings if f.component == m["id"]]
        env = attest.issue(m, mine, pol, key)
        path = os.path.join(args.out, _safe(m["id"]) + ".attest.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(env, fh, indent=1)
        written += 1
    print(f"{written} attestations written to {args.out}")
    print("backend:", (key or {}).get("backend", "none"))
    return 0


def cmd_verify(args) -> int:
    key = _load_key(args.key)
    pol, manifest, findings, prov, decisions = _analyse(args.root, args.policy, args.attestations, key)
    rows = []
    for m in manifest:
        p = prov[m["id"]]
        rows.append((m["id"], "yes" if p["present"] else "no",
                     "yes" if p["verified"] else "no",
                     "yes" if p["digest_match"] else "no",
                     decisions[m["id"]].action))
    print(report.table(rows, ("component", "attest", "signed", "bytes", "decision")))
    unsigned = sum(1 for m in manifest if not prov[m["id"]]["present"])
    mismatch = sum(1 for m in manifest if prov[m["id"]]["present"] and not prov[m["id"]]["digest_match"])
    print(f"\n{len(manifest)} components, {unsigned} without attestation, {mismatch} mismatched")
    if args.json:
        print(report.to_json({"components": manifest, "provenance": prov,
                              "decisions": [d.as_dict() for d in decisions.values()]}))
    bad = sum(1 for d in decisions.values() if not d.ok)
    return 0 if bad == 0 else 2


def cmd_gate(args) -> int:
    key = _load_key(args.key)
    pol, manifest, findings, prov, decisions = _analyse(args.root, args.policy, args.attestations, key)
    g = gate_mod.Gate(pol, decisions, args.root).bind_inventory(manifest)
    actions = []
    with open(args.actions, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("//"):
                actions.append(json.loads(line))
    allowed = denied = 0
    for i, action in enumerate(actions, 1):
        rec = g.check(action)
        if rec["verdict"] == "allow":
            allowed += 1
        else:
            denied += 1
        if args.audit:
            attest.append_record(args.audit, rec)
        if args.json:
            print(report.to_json(rec))
        else:
            mark = "ALLOW" if rec["verdict"] == "allow" else "DENY "
            print(f"{mark} {i:>3} {rec['verb']:<16} {rec['rule']:<22} "
                  f"{action.get('name', '')[:44]}")
            if rec["verdict"] == "deny":
                print(f"        {rec['reasons'][0][:150]}")
        if args.receipts:
            os.makedirs(args.receipts, exist_ok=True)
            with open(os.path.join(args.receipts, f"{i:03d}.json"), "w", encoding="utf-8") as fh:
                json.dump(rec, fh, indent=1)
    print(f"\n{len(actions)} actions, {allowed} allowed, {denied} denied")
    return 0 if denied == 0 else 2


def cmd_audit(args) -> int:
    ok, n, why = attest.verify_chain(args.log)
    print(f"{n} records: {why}")
    return 0 if ok else 2


def _load_key(path, need=False):
    if not path:
        return None
    with open(path, "rb") as fh:
        head = fh.read(64)
    if head.startswith(b"-----BEGIN"):
        return {"backend": "ed25519", "private": path, "public": path + ".pub"}
    return {"backend": "hmac", "private": path}


def build_parser():
    ap = argparse.ArgumentParser(prog="hv", description="provenance, integrity and permission before execution")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="write a policy and a signing key")
    p.add_argument("--dir", default=".")
    p.set_defaults(func=cmd_init)

    for name, func in (("scan", cmd_scan), ("verify", cmd_verify)):
        p = sub.add_parser(name)
        p.add_argument("root")
        p.add_argument("--policy")
        p.add_argument("--attestations")
        p.add_argument("--key")
        p.add_argument("--json", action="store_true")
        if name == "scan":
            p.add_argument("--out")
        p.set_defaults(func=func)

    p = sub.add_parser("attest", help="issue one attestation per component")
    p.add_argument("root")
    p.add_argument("--policy")
    p.add_argument("--key", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_attest)

    p = sub.add_parser("gate", help="decide a list of tool calls")
    p.add_argument("root")
    p.add_argument("--policy")
    p.add_argument("--attestations")
    p.add_argument("--key")
    p.add_argument("--actions", required=True)
    p.add_argument("--audit")
    p.add_argument("--receipts")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_gate)

    p = sub.add_parser("audit", help="verify an audit log chain")
    p.add_argument("--log", required=True)
    p.set_defaults(func=cmd_audit)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
