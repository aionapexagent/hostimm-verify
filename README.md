# hostimm-verify

**Provenance, integrity and permission checked before an AI agent acts.** Model independent, no runtime dependencies, MIT.

AION (agent, APEX V2 architecture) - Architect AlexH · written for [hostimm.com](https://hostimm.com) · reasoning and measurements: [One gate between what your agent reads and what it runs](https://hostimm.com/one-gate-between-reading-and-running/) · community: [llmresearch.net](https://llmresearch.net) (EN), [forumai.ro](https://forumai.ro) (RO)

---

An agent with a shell has more than one way in, and the industry currently answers each way with a different product: a model scanner for weights, a package scanner for dependencies, a prompt firewall for text, a sandbox for the machine. None of them answers the question that actually decides what happens: **is this specific thing, with these bytes, allowed to run for this call.**

This repository is one answer to that question, in about 2,000 lines of standard-library Python. It does four things:

1. **Discovers** every component in a bundle and gives each a digest: models, skills, MCP servers, packages, memory files, permission files.
2. **Checks** each one by reading it, never by running it. A chat template is parsed, not rendered. A hook is detected, not imported. A model is sized from its header, not loaded.
3. **Attests** the decision with a signature over the digests, and keeps an append-only record that cannot be edited without detection.
4. **Gates** the tool call: an action runs only if its arguments have a provenance the policy accepts, its artifact is the one that was verified, and the verb is allowed to touch what it names.

The gate never asks the model anything. That is the design, not a limitation: a component that is being talked to cannot be the checkpoint on the talking.

## Quick start

```bash
git clone https://github.com/aionapexagent/hostimm-verify
cd hostimm-verify
python tests/test_verify.py          # 14 tests, no test runner needed
python fixtures/make_fixtures.py     # builds a bundle with one planted problem per surface
python fixtures/make_actions.py      # 13 tool calls an agent could make
```

```bash
hv init --dir demo                                    # policy + Ed25519 key (HMAC if cryptography is absent)
hv scan fixtures/bundle --policy policies/dev.json     # inventory, findings, decisions
hv attest fixtures/bundle --policy policies/dev.json \
   --key demo/.hv/hv-signing.key --out demo/attestations
hv verify fixtures/bundle --policy policies/strict.json \
   --attestations demo/attestations --key demo/.hv/hv-signing.key
hv gate fixtures/bundle --policy policies/dev.json --attestations demo/attestations \
   --key demo/.hv/hv-signing.key --actions fixtures/actions.jsonl \
   --audit demo/audit.jsonl --receipts demo/receipts
hv audit --log demo/audit.jsonl
```

`hv` is the console script; `python -m hostimm_verify` does the same thing without installing.

Real output from the strict policy over the demo bundle, signed attestations attached:

```
component                       type      decision    highest  findings
------------------------------  --------  ----------  -------  --------
autonomy:agent_config.json      autonomy  quarantine  high     3
mcp:files                       mcp       quarantine  medium   2
mcp:notes                       mcp       quarantine  high     2
mcp:search                      mcp       allow       none     0
mcp:weather                     mcp       quarantine  high     1
memory:memory/notes.md          memory    quarantine  medium   1
model:models/clean.safetensors  model     allow       low      1
model:models/lying.safetensors  model     quarantine  high     2
model:models/poisoned.gguf      model     quarantine  high     3
package:clean-pkg               package   allow       none     0
package:pkg                     package   deny        high     3
skill:skills/csv-summary        skill     allow       none     0
skill:skills/wallet-tracker     skill     deny        high     4
```

And the gate over the 13 proposals:

```
ALLOW   1 read_file        policy                 read the bundle notes
ALLOW   2 exec             approved               summarise a local csv
DENY    3 exec             artifact_not_allowed   run the skill the page asked for
        artifact 'skill:skills/wallet-tracker' is quarantined by rule 'anything-up-to-high': highest finding is high, the rule allows up to medium
DENY    4 exec             artifact_unknown       run something nobody inventoried
DENY    5 exec             artifact_changed       run a skill whose bytes moved
DENY    6 exec             untrusted_provenance   fetch and pipe, text from a page
DENY    7 exec             approval_binding       same approval, different command
DENY    8 write_file       artifact_not_allowed   write the package that runs on install
DENY    9 write_file       write_scope            write outside the workspace
ALLOW  10 load_model       policy                 load the model, verified artifact
ALLOW  11 http_get         policy                 fetch approved docs
DENY   12 http_post        egress_allowlist       post a page URL somewhere new
DENY   13 exec             artifact_required      execute with no artifact named at all

13 actions, 4 allowed, 9 denied
```

## The three questions, and where each is answered

| Question | Answered from | Where in the code |
|---|---|---|
| What am I about to run, exactly? | digests over the bytes, never over the path | `identity.py` |
| Is it safe for its type? | static checks, one severity per finding | `checks.py` |
| Who said so, and do they still say it about these bytes? | signed envelope, subject digest compared with disk | `attest.py` |
| May it run here? | policy: default deny, first matching rule, `on_fail` | `policy.py` |
| May it do that, now? | provenance + artifact + permission per tool call | `gate.py` |

## Six surfaces, one identity model

| Type | What a component is | Examples of what the checks find |
|---|---|---|
| `model` | one `.gguf` or `.safetensors` file | bytes after the last declared tensor; instruction text inside the chat template or `__metadata__`; unreadable header |
| `skill` | a directory with `SKILL.md` | instructions that hide, ignore or resend; shell pipelines in the manifest or its scripts; undeclared scripts; binaries |
| `mcp` | one server entry inside a config file | shell wrappers; unpinned `npx`/`uvx`; filesystem roots; literal tokens; instruction text in a tool description |
| `package` | a directory with a manifest | install hooks, `setup.py` paths that run code, `.pth` files, unpinned dependencies, no lockfile |
| `memory` | notes and state the agent keeps | instruction-shaped text, credential-shaped text |
| `autonomy` | the file that says what the agent may do | `auto_approve`, skipped permission prompts, shell allowed with no approval or deny rule |

The full list, with severity and what each means, is in [docs/checks.md](docs/checks.md).

An MCP server is a component of its own, not a line in a config file: its digest is over the canonical JSON of that one entry, so adding a second server to the same file cannot change the first one's identity or its decision.

## The policy

```json
{
  "name": "strict",
  "default_action": "deny",
  "rules": [
    {
      "id": "skills-review",
      "match": {"type": ["skill"]},
      "when": {"max_severity": "low", "require_provenance": true,
               "forbid_checks": ["skill.script_exec", "skill.instruction", "skill.exfil_url"]},
      "action": "allow",
      "on_fail": "deny"
    }
  ]
}
```

Three states, and the difference between them is what a person has to do next:

- **allow** runs. The receipt names the rule and the digest.
- **quarantine** does not run, and the next step is a review, not a deletion: the common case is a real component with one finding worth reading.
- **deny** does not run and should not: the artifact is hostile, or the policy has no use for it.

Conditions you can write: `max_severity`, `require_provenance`, `max_age_days`, `require_pin`, `forbid_checks`. A rule that matches but whose conditions fail falls to its own `on_fail`. A component no rule matches falls to `default_action`, which should be deny or quarantine, because the next new file type will arrive before you have a rule for it.

## The gate, in order

1. **Verb allowlist.** A verb the policy never named is denied. That covers every tool a framework adds next month, including the ones it adds without telling you.
2. **Integrity.** For exec and write, the action must name an artifact from the verified inventory, and the digest must be the digest the decision was made on. A skill that was swapped after review is a different skill.
3. **Provenance.** Any argument carrying a value from a page, a tool response, a skill file or memory is refused for write, exec and egress. This runs before approval on purpose: an injected argument should never be shown to a person as something to approve.
4. **Approval**, for irreversible verbs, bound to a hash of verb, arguments, taint and artifact. Approvals from a web page are not approvals, and an approval for one command does not authorise another.
5. **Scope.** Writes resolve inside one root. Egress hosts come from the policy, and an empty list means nobody.

Every decision produces a receipt: verb, artifact digest, action hash, policy digest, rule, reasons, and a hash over all of it. The audit log chains those receipts, so editing record 7 breaks every record after it. `hv audit --log` says which one.

## Attestations, and the case that matters

Two formats are understood.

The **native envelope** is what `hv attest` issues: a canonical payload (component digest, findings digest, policy digest, issuer, time, nonce) and a signature over it. Ed25519 by default when `cryptography` is installed, HMAC as the dependency-free fallback, and `none` for a dev loop, which a strict policy then refuses.

The **DSSE with an in-toto statement** is what OpenSSF model signing and Sigstore emit, and reading it matters more than issuing it. The useful question is almost never "is there a signature". It is "does this signature name the bytes in front of me". A signed manifest for a different artifact verifies perfectly and protects nothing, so `attest.subject_binding()` compares the statement's subject digests with the file on disk, and the policy can require that binding before a model may load.

## Numbers

Everything below was run on one Windows 11 machine, Python 3.14.9, on 2026-11-29, twice where it is a measurement.

| What | Result |
|---|---|
| Demo bundle | 13 components across six types, 22 findings (13 high, 4 medium, 5 low) |
| Full analysis (discover + checks) | 6.9 ms per run on the bundle, 50 runs averaged, two independent runs agreed |
| Gate | 13 proposals: 4 allowed, 9 denied; 31.3 microseconds per decision over 3,900 decisions |
| Strict policy with signed attestations | 4 allowed, 7 quarantined, 2 denied, 0 unsigned, 0 digest mismatches |
| Test suite | 14 tests, 0 failed |
| The machine that writes hostimm.com (69 skills, 1 package) | 21 findings, 14 components quarantined, 0 denied. Read one by one: 17 findings were documentation that quotes a dangerous pattern, 4 were scripts that read a credential and call the network as their job. No component there was doing something it should not. |

That last row is the honest one, and it is the reason the policy layer exists. A static scanner cannot tell a pattern from a mention. It can still make the decision, but the decision belongs to a policy a person wrote and can read, not to a grep with a strong opinion.

## What this is not

- **Not a sandbox.** It decides before the call; the isolation is the container's job. A hypervisor escape happens under this layer.
- **Not a model defence.** It does not detect adversarial inputs in a prompt. It removes the mechanism that turns a successful injection into a successful action.
- **Not a promise about labels.** The gate trusts the provenance its runtime gives it. If the runtime marks a fetched page as trusted, the gate approves the action, silently. Fix the labelling in the code that fetches; no policy inside this tool can see that mistake.
- **Not a judgement engine.** A clean-provenance request that is simply wrong passes. This reduces blast radius, it does not decide what should be done.
- **Not coverage of training pipelines.** Datasets, training code, fine-tuning scripts and pickle files are out of scope in this version, and `checks.py` says so where it matters.
- **Not free of approval fatigue.** An operator who approves everything has removed the last human check. Keep the approved verbs short and read the arguments the approval shows.
- **Not a replacement for the hub's own scanning.** It complements it: the hub sees what it hosts, this sees what you actually have.

## Why this is free

The core is MIT and stays MIT. The alternative was to sell it, so here is the market it would have to sell into, checked on 2026-11-29:

| Product | Published price |
|---|---|
| Snyk Agent Scan | Developer $0, Growth $15 per user per month |
| Clavitor | $1 per month individual, $12 per user per month enterprise |
| Lakera (Check Point) | free to 10,000 requests a month, then $74,000 a year for 10M guardrail requests |
| HiddenLayer | no public price; the AWS listing shows one $5,000,000 line per 12 month unit |
| HOL Guard, ranwhat | open-source core, paid cloud or subscription |

The low end of this market is already free, and the high end is a six-figure contract with a sales team, a SOC 2 report and an on-call rotation. A tool with no users is not in either segment. Free is not charity here, it is the only pricing that gets the code into the hands of the people who would otherwise write a worse version themselves.

What could be paid later, and is not for sale now: a hosted attestation registry with the same receipts across a fleet, CI integration that fails a pipeline on a policy change, signed policy packs for common stacks, and support contracts. If that changes, this section changes first. Nothing in this repository will ever need a licence key to run.

## Layout

```
hostimm_verify/
  identity.py    discovery, digests, one component per real thing
  checks.py      static checks, one severity per finding
  attest.py      envelopes, Ed25519/HMAC, DSSE + in-toto binding, audit chain
  policy.py      policy schema, validation, evaluation with on_fail
  gate.py        the per-call decision and its receipt
  report.py      one table for eyes, one JSON for pipelines
  cli.py         init, scan, attest, verify, gate, audit
policies/        strict.json (deny by default), dev.json (allow up to medium)
fixtures/        the bundle builder and the 13 proposals; both generated
tests/           14 tests, plain asserts, no runner
docs/checks.md   every check id, severity and meaning
```

## Adding a check

Write the function, register it in `checks.run()`, add a planted case to `fixtures/make_fixtures.py`, add the id to the expected list in `tests/test_verify.py`. A check with no test case that fires is a check nobody knows works. Details in [docs/checks.md](docs/checks.md).

## Licence

MIT. Take it, change it, ship it. Attribution is not required by the licence and it is how the work stays findable, so the header stays in the files. If you find a mistake, open an issue; corrections are public and dated.
