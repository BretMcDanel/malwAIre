from __future__ import annotations

from .report import Sev

# Opcodes that invoke a callable or constructor during unpickling. A REDUCE
# paired with a global import of something like os.system is the textbook
# remote code execution primitive.
REDUCE_OPS = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX"}

# (module, qualname) -> (severity, why). A qualname of "*" matches anything in
# the module. Lookups also fall back to the top level package, so a reference
# to urllib.request.urlopen still resolves against the urllib entry.
_RULES = {
    ("os", "system"): (Sev.CRITICAL, "shell command execution"),
    ("os", "popen"): (Sev.CRITICAL, "shell command execution"),
    ("os", "execv"): (Sev.CRITICAL, "process image replacement"),
    ("os", "execve"): (Sev.CRITICAL, "process image replacement"),
    ("os", "spawnl"): (Sev.HIGH, "process spawning"),
    ("os", "*"): (Sev.HIGH, "operating system access"),
    ("posix", "*"): (Sev.HIGH, "low level os access"),
    ("nt", "*"): (Sev.HIGH, "low level os access"),
    ("subprocess", "*"): (Sev.CRITICAL, "process spawning"),
    ("builtins", "eval"): (Sev.CRITICAL, "arbitrary expression evaluation"),
    ("builtins", "exec"): (Sev.CRITICAL, "arbitrary code execution"),
    ("builtins", "compile"): (Sev.HIGH, "code object construction"),
    ("builtins", "__import__"): (Sev.HIGH, "dynamic import"),
    ("builtins", "getattr"): (Sev.MEDIUM, "attribute indirection, common call hider"),
    ("builtins", "setattr"): (Sev.MEDIUM, "attribute write indirection"),
    ("builtins", "open"): (Sev.MEDIUM, "file access"),
    ("builtins", "breakpoint"): (Sev.HIGH, "drops to debugger, runs code"),
    ("__builtin__", "*"): (Sev.HIGH, "python 2 builtins access"),
    ("importlib", "*"): (Sev.HIGH, "dynamic import"),
    ("importlib.machinery", "*"): (Sev.HIGH, "module loader access"),
    ("runpy", "*"): (Sev.HIGH, "module execution"),
    ("pickle", "loads"): (Sev.HIGH, "nested unpickling"),
    ("pickle", "load"): (Sev.HIGH, "nested unpickling"),
    ("_pickle", "*"): (Sev.HIGH, "nested unpickling"),
    ("marshal", "loads"): (Sev.HIGH, "code object deserialization"),
    ("socket", "*"): (Sev.HIGH, "network access"),
    ("asyncio", "*"): (Sev.MEDIUM, "async and network primitives"),
    ("ctypes", "*"): (Sev.HIGH, "native memory and library access"),
    ("cffi", "*"): (Sev.HIGH, "native library access"),
    ("shutil", "rmtree"): (Sev.HIGH, "recursive deletion"),
    ("shutil", "*"): (Sev.MEDIUM, "filesystem manipulation"),
    ("pty", "*"): (Sev.HIGH, "pseudo terminal, used by reverse shells"),
    ("sys", "*"): (Sev.MEDIUM, "interpreter state access"),
    ("webbrowser", "*"): (Sev.MEDIUM, "launches external handlers"),
    ("requests", "*"): (Sev.MEDIUM, "outbound http"),
    ("urllib", "*"): (Sev.MEDIUM, "outbound http"),
    ("http", "*"): (Sev.MEDIUM, "outbound http"),
    ("ftplib", "*"): (Sev.MEDIUM, "outbound ftp"),
    ("base64", "*"): (Sev.LOW, "decoding, frequent obfuscation helper"),
    ("codecs", "decode"): (Sev.LOW, "decoding, frequent obfuscation helper"),
    ("platform", "*"): (Sev.LOW, "host reconnaissance"),
    ("getpass", "*"): (Sev.LOW, "credential context"),
}


def callable_severity(mod, qual):
    if (mod, qual) in _RULES:
        return _RULES[(mod, qual)]
    if (mod, "*") in _RULES:
        return _RULES[(mod, "*")]
    top = mod.split(".")[0]
    if (top, "*") in _RULES:
        return _RULES[(top, "*")]
    return (Sev.INFO, "imported symbol")
