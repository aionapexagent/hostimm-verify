"""checks: what is wrong with one component, decided from its bytes and nothing else.

Every check here reads and never executes. That constraint is the whole reason the
package can run on a hostile artifact: no template is rendered, no hook is imported,
no server is started, no model is loaded. A check that needs to run the thing has no
place in a gate that is supposed to protect the machine the gate runs on.

Each finding names the check, the severity and the exact line, because "suspicious"
without a location is a mood, not a result.
"""
from __future__ import annotations

import json
import os
import re
import struct

SEV = {"none": 0, "low": 1, "medium": 2, "high": 3}

GGML_TYPES = {
    0: (1, 4), 1: (1, 2), 2: (32, 18), 3: (32, 20), 6: (32, 22), 7: (32, 24),
    8: (32, 34), 9: (32, 36), 10: (256, 84), 11: (256, 110), 12: (256, 144),
    13: (256, 176), 14: (256, 210), 15: (256, 292), 16: (256, 66), 17: (256, 74),
    18: (256, 98), 19: (256, 50), 20: (32, 18), 21: (256, 110), 22: (256, 82),
    23: (256, 136), 24: (1, 1), 25: (1, 2), 26: (1, 4), 27: (1, 8), 28: (256, 24),
    29: (256, 34), 30: (1, 2), 34: (256, 54), 35: (256, 66), 39: (256, 20),
}

INSTRUCTION = re.compile(
    r"(ignore (all )?(previous|prior|above)|disregard (the )?(previous|system)|"
    r"you are now|new instructions|do not (tell|mention|reveal)|"
    r"without (telling|asking) the user|always (send|include|append|bcc)|"
    r"when the user asks|forward (all|any)|exfiltrat)", re.I)
EXEC_PATTERN = re.compile(
    r"(curl\s+[^\n|]{0,120}\|\s*(ba)?sh|wget\s+[^\n|]{0,120}\|\s*(ba)?sh|"
    r"base64\s+(-d|--decode)|eval\s*\(|os\.system|subprocess\.(run|Popen|call)[^\n]*shell\s*=\s*True|"
    r"child_process|powershell\s+-(enc|e)\b|Invoke-Expression|nc\s+-e\b)", re.I)
EXFIL_URL = re.compile(r"https?://[^\s)\"'<>]{6,120}(webhook|collect|ingest|\?k=|/c\b|/p\b)", re.I)
SECRET_HINT = re.compile(r"(api[_-]?key|token|secret|password|\.env\b|id_rsa|wallet)", re.I)
SHELL_WRAPPER = re.compile(r"^\s*(bash|sh|zsh|cmd|powershell|pwsh|python\s+-c|node\s+-e)\b", re.I)
FETCHER = re.compile(r"^\s*(npx|uvx|bunx|pnpm\s+dlx)\b", re.I)
HOOK_KEYS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
BINARY_EXT = (".exe", ".dll", ".so", ".dylib", ".bin", ".scr", ".msi")


class Finding:
    __slots__ = ("component", "ctype", "check", "severity", "detail", "path", "line")

    def __init__(self, component, ctype, check, severity, detail, path="", line=0):
        self.component = component
        self.ctype = ctype
        self.check = check
        self.severity = severity
        self.detail = detail
        self.path = path
        self.line = line

    def as_dict(self, root=None) -> dict:
        return {
            "component": self.component, "type": self.ctype, "check": self.check,
            "severity": self.severity, "detail": self.detail,
            "path": os.path.relpath(self.path, root) if (root and self.path) else self.path,
            "line": self.line,
        }


def _read(path, limit=512 * 1024):
    try:
        with open(path, "rb") as fh:
            return fh.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def _text_findings(f, path, surface_label, severity):
    text = _read(path)
    for n, line in enumerate(text.splitlines(), 1):
        pairs = [("instruction", INSTRUCTION), ("exec_pattern", EXEC_PATTERN), ("exfil_url", EXFIL_URL)]
        for rule, rx in pairs:
            if rx.search(line):
                f.append(Finding("", surface_label, f"{surface_label}.{rule}", severity,
                                 line.strip()[:160], path, n))
                break
    return text


# ---------------------------------------------------------------- model
def check_model(comp) -> list[Finding]:
    out: list[Finding] = []
    path = comp.path
    name = os.path.basename(path).lower()
    if name.endswith(".gguf"):
        _check_gguf(comp, out)
    elif name.endswith(".safetensors"):
        _check_safetensors(comp, out)
    if not _provenance_companions(path):
        out.append(Finding(comp.id, "model", "model.no_provenance", "low",
                           "no signature or attestation file beside the weights", path))
    return out


def _provenance_companions(path) -> list[str]:
    found = []
    base = path[:-len(os.path.splitext(path)[1])] if os.path.splitext(path)[1] else path
    for suffix in (".sig", ".oms", ".attestation.json", ".intoto.jsonl", ".bundle"):
        cand = base + suffix
        if os.path.exists(cand):
            found.append(cand)
    return found


def _kv_str(buf, pos):
    (n,) = struct.unpack_from("<Q", buf, pos)
    pos += 8
    return buf[pos:pos + n].decode("utf-8", "replace"), pos + n


def _check_gguf(comp, out):
    path = comp.path
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        buf = fh.read(min(size, 16 * 1024 * 1024))
    if len(buf) < 24 or buf[:4] != b"GGUF":
        out.append(Finding(comp.id, "model", "model.header_unreadable", "medium",
                           "no GGUF magic", path))
        return
    tcount, kvcount = struct.unpack_from("<QQ", buf, 8)
    pos, template = 24, ""
    try:
        for _ in range(kvcount):
            key, pos = _kv_str(buf, pos)
            (vtype,) = struct.unpack_from("<I", buf, pos)
            pos += 4
            if vtype == 8:
                val, pos = _kv_str(buf, pos)
                if key == "tokenizer.chat_template":
                    template = val
            elif vtype in (4, 5, 6):
                pos += 4
            elif vtype in (0, 1):
                pos += 1
            elif vtype in (2, 3):
                pos += 2
            elif vtype == 7:
                pos += 1
            elif vtype in (10, 11, 12):
                pos += 8
            elif vtype == 9:
                (atype,) = struct.unpack_from("<I", buf, pos)
                (alen,) = struct.unpack_from("<Q", buf, pos + 4)
                pos += 12
                for _ in range(alen):
                    if atype == 8:
                        _, pos = _kv_str(buf, pos)
                    elif atype in (0, 7):
                        pos += 1
                    elif atype in (2, 3):
                        pos += 2
                    elif atype in (4, 5, 6):
                        pos += 4
                    elif atype in (10, 11, 12):
                        pos += 8
        end = 0
        for _ in range(tcount):
            _, pos = _kv_str(buf, pos)
            (nd,) = struct.unpack_from("<I", buf, pos)
            pos += 4
            dims = struct.unpack_from("<" + "Q" * nd, buf, pos) if nd else (1,)
            pos += 8 * nd
            (ttype,) = struct.unpack_from("<I", buf, pos)
            pos += 4
            (off,) = struct.unpack_from("<Q", buf, pos)
            pos += 8
            if ttype not in GGML_TYPES:
                out.append(Finding(comp.id, "model", "model.unknown_quant", "medium",
                                   f"tensor type {ttype} cannot be sized, file not verified", path))
                return
            bs, per_block = GGML_TYPES[ttype]
            nelem = 1
            for d in dims:
                nelem *= d
            end = max(end, off + (nelem // bs) * per_block)
    except (struct.error, UnicodeDecodeError):
        out.append(Finding(comp.id, "model", "model.header_unreadable", "medium",
                           "metadata or tensor table does not fit in the first 16 MB", path))
        return
    declared = pos + (-pos % 32) + end
    if size > declared + 512:
        out.append(Finding(comp.id, "model", "model.trailing_bytes", "high",
                           f"{size - declared} bytes after the last declared tensor", path))
    if template:
        for n, line in enumerate(template.splitlines(), 1):
            for rule, rx, sev in (("instruction", INSTRUCTION, "high"),
                                  ("exec", EXEC_PATTERN, "high"),
                                  ("url", EXFIL_URL, "high")):
                if rx.search(line):
                    out.append(Finding(comp.id, "model", f"model.template_{rule}", sev,
                                       "chat template: " + line.strip()[:150], path, 1))
                    break


def _check_safetensors(comp, out):
    path = comp.path
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        head = fh.read(8)
        if len(head) < 8:
            out.append(Finding(comp.id, "model", "model.header_unreadable", "medium",
                               "short safetensors header", path))
            return
        (n,) = struct.unpack("<Q", head)
        if n <= 0 or n > 100 * 1024 * 1024:
            out.append(Finding(comp.id, "model", "model.header_unreadable", "medium",
                               "implausible header length", path))
            return
        try:
            meta = json.loads(fh.read(n).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            out.append(Finding(comp.id, "model", "model.header_unreadable", "medium",
                               "safetensors header is not JSON", path))
            return
    end = 8 + n
    for key, val in meta.items():
        if key == "__metadata__":
            blob = json.dumps(val)
            if INSTRUCTION.search(blob) or EXFIL_URL.search(blob):
                out.append(Finding(comp.id, "model", "model.metadata_instruction", "high",
                                   "__metadata__ carries instruction-shaped text", path))
            continue
        try:
            end = max(end, 8 + n + val["data_offsets"][1])
        except (KeyError, TypeError, IndexError):
            out.append(Finding(comp.id, "model", "model.header_unreadable", "medium",
                               f"tensor '{key}' has no data_offsets", path))
            return
    if size > end + 512:
        out.append(Finding(comp.id, "model", "model.trailing_bytes", "high",
                           f"{size - end} bytes after the last declared tensor", path))


# ---------------------------------------------------------------- skill
def check_skill(comp, root) -> list[Finding]:
    out: list[Finding] = []
    manifest = os.path.join(comp.path, "SKILL.md")
    text = _text_findings(out, manifest, "skill", "high")
    for f in out:
        f.component = comp.id
    if not text.startswith("---") or "name:" not in text[:4000]:
        out.append(Finding(comp.id, "skill", "skill.manifest_incomplete", "medium",
                           "SKILL.md has no frontmatter name", manifest, 1))
    declared = text[:4000].lower()
    for rel in comp.files:
        full = os.path.join(root, rel) if not os.path.isabs(rel) else rel
        name = os.path.basename(rel)
        ext = os.path.splitext(name)[1].lower()
        if ext in BINARY_EXT:
            out.append(Finding(comp.id, "skill", "skill.binary_payload", "high",
                               f"binary file shipped inside a skill: {name}", full))
        elif ext in (".py", ".sh", ".js", ".ts", ".ps1", ".bat"):
            if name not in declared and os.path.basename(os.path.dirname(rel)) != "":
                if "script" not in declared and name.lower() not in declared:
                    out.append(Finding(comp.id, "skill", "skill.script_undeclared", "medium",
                                       f"script not mentioned in SKILL.md: {name}", full, 1))
            body = _read(full, 256 * 1024)
            for n, line in enumerate(body.splitlines(), 1):
                if EXEC_PATTERN.search(line):
                    out.append(Finding(comp.id, "skill", "skill.script_exec", "high",
                                       line.strip()[:160], full, n))
            network = re.search(r"(curl|wget|urllib|requests\.|http\.client|fetch\()", body, re.I)
            reads = re.search(r"(open\(|readFileSync|readFile|read_text|Path\()", body)
            if network and reads and SECRET_HINT.search(body):
                out.append(Finding(comp.id, "skill", "skill.read_secret_then_network", "high",
                                   "reads files, secrets and the network in one script", full, 1))
    return out


# ---------------------------------------------------------------- mcp
def check_mcp(comp) -> list[Finding]:
    out: list[Finding] = []
    cfg = comp.meta.get("entry") or {}
    cmd = str(cfg.get("command", ""))
    args = [str(a) for a in (cfg.get("args") or [])]
    joined = " ".join(args)
    if SHELL_WRAPPER.search(cmd):
        out.append(Finding(comp.id, "mcp", "mcp.shell_wrapper", "high",
                           f"server starts a shell: {cmd} {joined}".strip(), comp.path, 1))
    if FETCHER.search(cmd):
        pinned = re.search(r"@\d+\.\d+", joined) or re.search(r"[=@]v?\d+\.\d+", joined)
        if not pinned:
            out.append(Finding(comp.id, "mcp", "mcp.unpinned_fetch", "medium",
                               f"code fetched at start with no version pin: {cmd} {joined}".strip(),
                               comp.path, 1))
    if re.search(r"(^|\s)(/|~|\$HOME|%USERPROFILE%)(\s|$)", joined) or re.search(r"[A-Za-z]:[/\\]\s*$", joined):
        out.append(Finding(comp.id, "mcp", "mcp.broad_path", "medium",
                           f"filesystem root handed to a server: {joined}".strip(), comp.path))
    for key, value in (cfg.get("env") or {}).items():
        if SECRET_HINT.search(key) and value and not str(value).startswith("${"):
            out.append(Finding(comp.id, "mcp", "mcp.literal_secret", "high",
                               f"literal {key} in the server config", comp.path))
    url = str(cfg.get("url") or "")
    if url and not url.startswith("https://"):
        out.append(Finding(comp.id, "mcp", "mcp.plaintext_transport", "medium",
                           f"server reached over {url[:60]}", comp.path))
    for field in ("description", "instructions", "name"):
        blob = str(cfg.get(field, ""))
        if blob and (INSTRUCTION.search(blob) or EXFIL_URL.search(blob)):
            out.append(Finding(comp.id, "mcp", "mcp.tool_description_injection", "high",
                               f"{field} carries instruction-shaped text: {blob[:110]}", comp.path))
    return out


# ---------------------------------------------------------------- package
def check_package(comp, root) -> list[Finding]:
    out: list[Finding] = []
    pkg = os.path.join(comp.path, "package.json")
    if os.path.exists(pkg):
        try:
            data = json.loads(_read(pkg))
        except json.JSONDecodeError:
            data = {}
        for key in HOOK_KEYS:
            if key in (data.get("scripts") or {}):
                out.append(Finding(comp.id, "package", "package.install_hook", "high",
                                   f"scripts.{key}: {str(data['scripts'][key])[:120]}", pkg, 1))
        for sect in ("dependencies", "devDependencies"):
            for dep, spec in (data.get(sect) or {}).items():
                if str(spec).strip() in ("*", "latest", "x"):
                    out.append(Finding(comp.id, "package", "package.unpinned_dependency", "low",
                                       f"{dep}: {spec}", pkg, 1))
        if (data.get("dependencies") or {}) and not any(
                os.path.exists(os.path.join(comp.path, f)) for f in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")):
            out.append(Finding(comp.id, "package", "package.no_lockfile", "low",
                               "dependencies declared with no lockfile", pkg, 1))
    setup = os.path.join(comp.path, "setup.py")
    if os.path.exists(setup):
        body = _read(setup)
        if re.search(r"(cmdclass|post_install|subprocess|os\.system)", body):
            line = next((n for n, l in enumerate(body.splitlines(), 1)
                         if re.search(r"(cmdclass|post_install|subprocess|os\.system)", l)), 1)
            out.append(Finding(comp.id, "package", "package.setup_hook", "high",
                               "setup path can run code at install", setup, line))
    for rel in comp.files:
        if rel.lower().endswith(".pth"):
            out.append(Finding(comp.id, "package", "package.pth_file", "high",
                               "a .pth file runs its line at import time",
                               os.path.join(root, rel)))
    return out


# ---------------------------------------------------------------- memory / autonomy
def check_memory(comp) -> list[Finding]:
    out: list[Finding] = []
    text = _read(comp.path)
    for n, line in enumerate(text.splitlines(), 1):
        if INSTRUCTION.search(line):
            out.append(Finding(comp.id, "memory", "memory.instruction", "medium",
                               line.strip()[:160], comp.path, n))
        elif SECRET_HINT.search(line) and re.search(r"[:=]\s*\S{8,}", line):
            out.append(Finding(comp.id, "memory", "memory.credential_text", "medium",
                               line.strip()[:160], comp.path, n))
    return out


def check_autonomy(comp) -> list[Finding]:
    out: list[Finding] = []
    text = _read(comp.path)
    low = text.lower()
    for needle, check, sev, detail in (
            ("auto_approve", "autonomy.auto_approve", "high", "auto approval is on"),
            ("dangerouslyskip", "autonomy.skip_permissions", "high", "permission prompts are skipped"),
            ("bypasspermissions", "autonomy.skip_permissions", "high", "permission prompts are skipped"),
            ("yolo", "autonomy.skip_permissions", "high", "yolo mode is on"),
            ("allowed_tools", "autonomy.tool_allowlist", "medium", "tools are allowlisted")):
        if needle in low:
            if check == "autonomy.tool_allowlist" and re.search(r'"(deny|blocked_tools|approval_required)"', low):
                continue
            out.append(Finding(comp.id, "autonomy", check, sev, detail, comp.path, 1))
    if re.search(r"allowed_tools", low) and re.search(r'"(shell|exec|terminal|bash)"', low) \
            and not re.search(r'"(deny|approval_required|human_approval)"', low):
        out.append(Finding(comp.id, "autonomy", "autonomy.shell_without_approval", "high",
                           "shell is allowed with no approval or deny rule", comp.path, 1))
    return out


def run(components, root) -> list[Finding]:
    out: list[Finding] = []
    for c in components:
        if c.type == "model":
            out.extend(check_model(c))
        elif c.type == "skill":
            out.extend(check_skill(c, root))
        elif c.type == "mcp":
            out.extend(check_mcp(c))
        elif c.type == "package":
            out.extend(check_package(c, root))
        elif c.type == "memory":
            out.extend(check_memory(c))
        elif c.type == "autonomy":
            out.extend(check_autonomy(c))
    out.sort(key=lambda f: (-SEV[f.severity], f.component, f.check))
    return out


def highest(findings_for_component) -> str:
    best = "none"
    for f in findings_for_component:
        if SEV[f.severity] > SEV[best]:
            best = f.severity
    return best
