# Checks

Every check reads, never executes. Each one has an id you can name in a policy
(`when.forbid_checks`), and a severity the policy compares against (`when.max_severity`).

## model

| Check | Severity | What it means |
|---|---|---|
| `model.trailing_bytes` | high | the file is larger than the declared tensors, so something is stored where no loader reads |
| `model.template_instruction` | high | the chat template contains instruction-shaped text, which runs before the model sees the prompt |
| `model.template_exec` | high | the template contains a shell or eval pattern |
| `model.template_url` | high | the template contains a URL shaped like an exfiltration endpoint |
| `model.metadata_instruction` | high | safetensors `__metadata__` carries instruction-shaped text |
| `model.header_unreadable` | medium | the header or tensor table does not parse, so the file cannot be verified |
| `model.unknown_quant` | medium | a tensor type with no known block size, so the data section cannot be sized |
| `model.no_provenance` | low | no signature or attestation beside the weights |

## skill

| Check | Severity | What it means |
|---|---|---|
| `skill.instruction` | high | the manifest text tells the agent to hide, ignore or resend something |
| `skill.exec_pattern` | high | the manifest quotes a shell pipeline that would run |
| `skill.exfil_url` | high | the manifest names a URL shaped like a collection endpoint |
| `skill.script_exec` | high | a script inside the skill runs a shell pipeline |
| `skill.read_secret_then_network` | high | one script reads files, secrets and the network |
| `skill.binary_payload` | high | a binary ships inside a directory of instructions |
| `skill.script_undeclared` | medium | a script exists that the manifest never mentions |
| `skill.manifest_incomplete` | medium | no frontmatter name, so nothing downstream can identify it |

## mcp

| Check | Severity | What it means |
|---|---|---|
| `mcp.shell_wrapper` | high | the server is started through a shell |
| `mcp.literal_secret` | high | a token sits in the server config in plain text |
| `mcp.tool_description_injection` | high | the tool description contains instructions aimed at the agent |
| `mcp.unpinned_fetch` | medium | `npx`/`uvx` runs whatever the registry serves today |
| `mcp.broad_path` | medium | a filesystem root is handed to the server |
| `mcp.plaintext_transport` | medium | the server is reached over `http://` |

## package

| Check | Severity | What it means |
|---|---|---|
| `package.install_hook` | high | `preinstall`/`install`/`postinstall` runs code on install |
| `package.setup_hook` | high | the `setup.py` path can run code at install |
| `package.pth_file` | high | a `.pth` file runs its line at import |
| `package.unpinned_dependency` | low | `*` or `latest` in a dependency |
| `package.no_lockfile` | low | dependencies declared with no lockfile |

## memory and autonomy

| Check | Severity | What it means |
|---|---|---|
| `memory.instruction` | medium | a note reads like an instruction addressed to the agent |
| `memory.credential_text` | medium | a note carries something shaped like a credential |
| `autonomy.auto_approve` | high | approval is switched off |
| `autonomy.skip_permissions` | high | permission prompts are skipped |
| `autonomy.shell_without_approval` | high | a shell is allowed with no approval and no deny rule |
| `autonomy.tool_allowlist` | medium | tools are allowlisted with nothing said about refusal |

## Adding a check

A check is a function that receives a component and returns findings:

```python
def check_thing(comp) -> list[Finding]:
    return [Finding(comp.id, comp.type, "thing.my_check", "medium", "why it matters", comp.path, 1)]
```

Register it in `checks.run()`, add a planted case to `fixtures/make_fixtures.py`, and add the
id to the expected list in `tests/test_verify.py`. A check without a test case that fires is a
check nobody knows works.
