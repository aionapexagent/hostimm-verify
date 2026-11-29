"""hostimm-verify: provenance, integrity and permission checked before execution.

The package is deliberately small and dependency-free. It answers three questions in
one pass and refuses to answer any of them from the artifact's own opinion of itself:

  scan    what is in this bundle, what is wrong with each part, what may run
  attest  bind a decision to digests, sign it, keep a record that cannot be edited
  gate    decide one tool call, using provenance, integrity and permission together

Read the README section "What this is not" before trusting it with anything: a gate is
only as good as the labels its runtime hands it.
"""
__version__ = "1.0.0"
__all__ = ["identity", "checks", "attest", "policy", "gate", "report", "cli"]
