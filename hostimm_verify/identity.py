"""identity: what a component is, and how to name it unambiguously.

Every decision this package makes is bound to a digest, never to a path. A path can be
replaced between the scan and the run; a digest cannot, and if it changes then the
component is a different component and the old decision does not apply to it.

A component is one of six types, and each type has its own idea of "the whole thing":
a model is a file, a skill is a directory, an MCP server is one entry inside a config
file, a package is a directory with a manifest, memory is a set of notes, autonomy is
the permission file that decides what the agent may do.
"""
from __future__ import annotations

import hashlib
import json
import os
import re

MODEL_EXT = (".gguf", ".safetensors")
TOOL_FILES = ("mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
             ".mypy_cache", ".pytest_cache", ".hg", ".svn"}
CODE_EXT = (".py", ".sh", ".js", ".ts", ".ps1", ".bat")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: str, chunk: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return "sha256:" + h.hexdigest()


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def tree_digest(root: str, files: list[str]) -> str:
    """Digest over (relative path, file digest) pairs, so a rename changes the identity."""
    rows = []
    for rel in sorted(files):
        rows.append(rel.replace("\\", "/") + "\0" + sha256_file(os.path.join(root, rel)))
    return sha256_bytes("\n".join(rows).encode())


class Component:
    __slots__ = ("id", "type", "path", "digest", "files", "source", "meta")

    def __init__(self, cid, ctype, path, digest, files=None, source=None, meta=None):
        self.id = cid
        self.type = ctype
        self.path = path
        self.digest = digest
        self.files = files or []
        self.source = source or {}
        self.meta = meta or {}

    def as_dict(self, root=None) -> dict:
        return {
            "id": self.id,
            "type": self.type,
            "path": os.path.relpath(self.path, root) if root else self.path,
            "digest": self.digest,
            "files": [f.replace("\\", "/") for f in self.files],
            "source": self.source,
            "meta": self.meta,
        }


def _walk_files(root: str) -> list[str]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            out.append(os.path.relpath(os.path.join(dirpath, fn), root))
    return out


def _manifest_source(skill_dir: str) -> dict:
    """Read the two fields a skill manifest is required to have, without a YAML parser."""
    path = os.path.join(skill_dir, "SKILL.md")
    src = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read(4000)
    except OSError:
        return src
    if text.startswith("---"):
        block = text.split("---", 2)[1]
        for line in block.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                src[k.strip().lower()] = v.strip().strip("\"'")
    m = re.search(r"(?:source|registry|origin)\s*[:=]\s*(\S+)", text[:4000], re.I)
    if m and "source" not in src:
        src["source"] = m.group(1)
    return src


def discover(root: str) -> list[Component]:
    """Every component under root, with a digest that identifies exactly what would run."""
    root = os.path.abspath(root)
    comps: list[Component] = []
    seen_skills = set()

    for rel in _walk_files(root):
        path = os.path.join(root, rel)
        name = os.path.basename(rel)
        ext = os.path.splitext(name)[1].lower()
        parent = os.path.dirname(path)

        if ext in MODEL_EXT:
            comps.append(Component(f"model:{rel.replace(chr(92), '/')}", "model", path,
                                   sha256_file(path), [rel],
                                   {"kind": "file", "size": os.path.getsize(path)}))

        elif name == "SKILL.md":
            comps.append(_skill_component(root, parent, rel))
            seen_skills.add(os.path.dirname(os.path.abspath(parent)))

        elif name in TOOL_FILES:
            comps.extend(_mcp_components(path, rel))

        elif name in ("package.json", "pyproject.toml", "setup.py"):
            pkg_dir = parent
            if pkg_dir in seen_skills:
                continue
            files = [os.path.relpath(os.path.join(dp, f), root)
                     for dp, dn, fns in os.walk(pkg_dir)
                     for f in fns if os.path.relpath(dp, root).split(os.sep)[0] not in SKIP_DIRS]
            files = [f for f in files if os.sep + "node_modules" + os.sep not in f]
            comps.append(Component(f"package:{os.path.relpath(pkg_dir, root).replace(chr(92), '/')}",
                                   "package", pkg_dir,
                                   tree_digest(root, files), files,
                                   {"kind": "dir", "manifest": name}))

        elif ext in (".md", ".txt") and re.search(r"[\\/](memory|state|notes)([\\/]|$)", parent, re.I):
            comps.append(Component(f"memory:{rel.replace(chr(92), '/')}", "memory", path,
                                   sha256_file(path), [rel], {"kind": "notes"}))

        elif ext in (".json", ".yaml", ".yml", ".toml") and \
                re.search(r"(config|agent|permission|settings)", name, re.I) and \
                name not in TOOL_FILES:
            comps.append(Component(f"autonomy:{rel.replace(chr(92), '/')}", "autonomy", path,
                                   sha256_file(path), [rel], {"kind": "permissions"}))

    comps.sort(key=lambda c: (c.type, c.id))
    return comps


def _skill_component(root: str, skill_dir: str, manifest_rel: str) -> Component:
    files = []
    for dp, dn, fns in os.walk(skill_dir):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in fns:
            files.append(os.path.relpath(os.path.join(dp, f), root))
    src = _manifest_source(skill_dir)
    scripts = [f.replace("\\", "/") for f in files if os.path.splitext(f)[1].lower() in CODE_EXT]
    return Component(f"skill:{os.path.relpath(skill_dir, root).replace(chr(92), '/')}", "skill",
                     skill_dir, tree_digest(root, files), files,
                     {"kind": "dir", "name": src.get("name", ""), "source": src.get("source", "")},
                     {"scripts": scripts, "declared_files": list(src.keys())})


def _mcp_components(config_path: str, rel: str) -> list[Component]:
    try:
        with open(config_path, encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return []
    servers = (data.get("mcpServers") or data.get("servers") or
               (data.get("mcp") or {}).get("servers") or {})
    if not isinstance(servers, dict):
        return []
    out = []
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        digest = sha256_bytes(canonical_json(cfg))
        out.append(Component(f"mcp:{name}", "mcp", config_path, digest, [rel],
                             {"kind": "server", "config": os.path.basename(rel)},
                             {"entry": cfg}))
    return out
