from __future__ import annotations

import pickletools

from .report import Finding, Sev
from .rules import REDUCE_OPS, callable_severity

# String literal opcodes whose payload we keep around so that a following
# STACK_GLOBAL can be resolved to its (module, qualname) pair.
_STR_OPS = {
    "SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE",
    "SHORT_BINSTRING", "BINSTRING", "STRING",
}


def scan_pickle(data, target):
    out = []
    consts = []          # recent string literals, drives STACK_GLOBAL resolution
    globals_seen = []
    saw_reduce = False
    truncated = False

    # Walk opcodes manually so a deliberately broken tail (the nullifAI trick)
    # still gets us the payload that sits at the front of the stream.
    gen = pickletools.genops(data)
    while True:
        try:
            op, arg, pos = next(gen)
        except StopIteration:
            break
        except Exception as e:
            out.append(Finding(
                "pickle.truncated", Sev.HIGH, target,
                "opcode stream broke before the end, a known scanner evasion technique",
                {"error": str(e)}))
            truncated = True
            break

        name = op.name
        if name in _STR_OPS and isinstance(arg, str):
            consts.append(arg)
            if len(consts) > 8:
                consts.pop(0)
        elif name == "GLOBAL":
            mod, _, qual = (arg or "").partition(" ")
            globals_seen.append((mod, qual, pos))
        elif name == "STACK_GLOBAL":
            qual = consts.pop() if consts else "?"
            mod = consts.pop() if consts else "?"
            globals_seen.append((mod, qual, pos))
        elif name in REDUCE_OPS:
            saw_reduce = True

    dangerous = False
    for mod, qual, pos in globals_seen:
        sev, note = callable_severity(mod, qual)
        if sev >= Sev.MEDIUM:
            dangerous = True
            out.append(Finding(
                "pickle.dangerous_import", sev, target,
                f"reference to {mod}.{qual} ({note})",
                {"symbol": f"{mod}.{qual}", "offset": pos}))
        else:
            out.append(Finding(
                "pickle.import", Sev.INFO, target,
                f"imports {mod}.{qual}",
                {"symbol": f"{mod}.{qual}", "offset": pos}))

    if saw_reduce and dangerous:
        out.append(Finding(
            "pickle.reduce_rce", Sev.CRITICAL, target,
            "object reconstruction calls a dangerous import, classic code execution pattern",
            {}))
    elif saw_reduce:
        out.append(Finding(
            "pickle.reduce", Sev.MEDIUM, target,
            "object reconstruction via __reduce__, review the symbols it calls",
            {}))

    if not out and not truncated:
        out.append(Finding(
            "pickle.ok", Sev.INFO, target,
            "no global imports or reconstruction calls in the pickle stream", {}))
    return out
