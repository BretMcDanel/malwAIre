from __future__ import annotations

import ast
import json

from .report import Finding, Sev

_DANGER_CALLS = {
    ("os", "system"): Sev.CRITICAL,
    ("os", "popen"): Sev.HIGH,
    ("subprocess", "Popen"): Sev.CRITICAL,
    ("subprocess", "run"): Sev.HIGH,
    ("subprocess", "call"): Sev.HIGH,
    ("subprocess", "check_output"): Sev.HIGH,
    ("pty", "spawn"): Sev.HIGH,
}
_DANGER_NAMES = {
    "eval": Sev.CRITICAL, "exec": Sev.CRITICAL, "compile": Sev.HIGH,
    "__import__": Sev.HIGH, "breakpoint": Sev.HIGH,
}
_NET_MODULES = {"socket", "requests", "urllib", "http", "ftplib", "telnetlib", "smtplib"}


class _Visitor(ast.NodeVisitor):
    def __init__(self, target):
        self.target = target
        self.out = []
        self.imports = set()
        self.saw_dynamic = False

    def visit_Import(self, node):
        for a in node.names:
            self.imports.add(a.name.split(".")[0])
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module:
            self.imports.add(node.module.split(".")[0])
        self.generic_visit(node)

    def visit_Call(self, node):
        f = node.func
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
            sev = _DANGER_CALLS.get((f.value.id, f.attr))
            if sev:
                self._flag(sev, f"{f.value.id}.{f.attr}() call", node)
        elif isinstance(f, ast.Name) and f.id in _DANGER_NAMES:
            sev = _DANGER_NAMES[f.id]
            if f.id in ("eval", "exec", "compile"):
                self.saw_dynamic = True
            self._flag(sev, f"{f.id}() call", node)
        self.generic_visit(node)

    def _flag(self, sev, what, node):
        self.out.append(Finding("code.dangerous_call", sev, self.target,
                                f"{what} at line {node.lineno}",
                                {"line": node.lineno}))


def scan_python(path, target):
    try:
        src = open(path, "r", encoding="utf-8", errors="replace").read()
    except OSError as e:
        return [Finding("code.read_error", Sev.LOW, target, "could not read source",
                        {"error": str(e)})]
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return [Finding("code.unparsable", Sev.MEDIUM, target,
                        "python source did not parse, may be obfuscated",
                        {"error": str(e)})]

    v = _Visitor(target)
    v.visit(tree)

    net = v.imports & _NET_MODULES
    if net:
        v.out.append(Finding("code.network_import", Sev.MEDIUM, target,
                            f"imports network modules: {', '.join(sorted(net))}",
                            {"modules": sorted(net)}))
    if "base64" in v.imports and v.saw_dynamic:
        v.out.append(Finding("code.obfuscation", Sev.HIGH, target,
                            "base64 decoding paired with dynamic execution, a common payload shape",
                            {}))
    if not v.out:
        v.out.append(Finding("code.ok", Sev.INFO, target,
                            "no dangerous calls found in source", {}))
    return v.out


def scan_config(path, target):
    try:
        cfg = json.loads(open(path, "r", encoding="utf-8", errors="replace").read())
    except (OSError, ValueError):
        return []
    if isinstance(cfg, dict) and "auto_map" in cfg:
        return [Finding("hf.remote_code", Sev.HIGH, target,
                        "auto_map present, loading this repo needs trust_remote_code and runs bundled python",
                        {"auto_map": cfg.get("auto_map")})]
    return []
