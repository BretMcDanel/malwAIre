from __future__ import annotations

import os

from .report import Report
from .detect import sniff
from . import pickles, containers, weights, codeaudit

VERSION = "0.3.1"

_PICKLE_EXT = (".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt")
_SKIP_DIRS = {".git", "__pycache__", ".cache"}


def scan_path(path):
    ap = os.path.abspath(path)
    rep = Report("malwAIre", VERSION, ap)
    base = ap if os.path.isdir(ap) else os.path.dirname(ap)
    targets = _walk(ap) if os.path.isdir(ap) else [ap]
    for f in targets:
        _scan_file(f, rep, base)
    return rep


def _walk(root):
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for name in files:
            yield os.path.join(dp, name)


def _scan_file(path, rep, base):
    rel = os.path.relpath(path, base)
    low = path.lower()
    try:
        fmt = sniff(path)
        if fmt == "zip":
            rep.findings += containers.scan_zip(path, rel)
        elif fmt == "pickle" or (fmt in ("unknown", "empty") and low.endswith(_PICKLE_EXT)):
            with open(path, "rb") as fh:
                rep.findings += pickles.scan_pickle(fh.read(), rel)
        elif fmt == "safetensors":
            rep.findings += weights.scan_safetensors(path, rel)
        elif fmt == "gguf":
            rep.findings += weights.scan_gguf(path, rel)
        elif fmt == "npy":
            rep.findings += weights.scan_npy(path, rel)
        elif fmt == "hdf5":
            rep.findings += weights.scan_hdf5(path, rel)
        elif low.endswith(".py"):
            rep.findings += codeaudit.scan_python(path, rel)
        elif os.path.basename(low) in ("config.json", "configuration.json"):
            rep.findings += codeaudit.scan_config(path, rel)
        else:
            return
        rep.scanned += 1
    except Exception as e:
        rep.errors.append({"file": rel, "error": str(e)})
