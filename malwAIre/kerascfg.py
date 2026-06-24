from __future__ import annotations

from .report import Finding, Sev

_SAFE_PREFIXES = ("keras", "tensorflow", "tf.", "tf_keras")


def walk_keras_config(node, target, out=None):
    if out is None:
        out = []
    if isinstance(node, dict):
        if node.get("class_name") == "Lambda":
            out.append(Finding(
                "keras.lambda_layer", Sev.HIGH, target,
                "Lambda layer present, can carry serialized python bytecode that runs on load",
                {}))
        mod = node.get("module") or node.get("registered_name")
        if isinstance(mod, str) and mod and not mod.startswith(_SAFE_PREFIXES):
            out.append(Finding(
                "keras.foreign_module", Sev.MEDIUM, target,
                f"layer references a non keras module: {mod}",
                {"module": mod}))
        for v in node.values():
            walk_keras_config(v, target, out)
    elif isinstance(node, list):
        for v in node:
            walk_keras_config(v, target, out)
    return out
