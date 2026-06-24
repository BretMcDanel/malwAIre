from __future__ import annotations

import json
import posixpath
import zipfile

from .report import Finding, Sev
from .pickles import scan_pickle
from .kerascfg import walk_keras_config

_CODE_EXT = (".py", ".sh", ".so", ".dll", ".dylib", ".pyc", ".exe", ".bat", ".ps1", ".bin.exe")
_RATIO_FLAG = 200
_RATIO_MIN_SIZE = 10_000_000


def scan_zip(path, target):
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as e:
        return [Finding("zip.bad", Sev.MEDIUM, target,
                        "archive header is invalid or the file is not a real zip",
                        {"error": str(e)})]
    out = []
    with zf:
        kind = _classify(zf.namelist())
        for info in zf.infolist():
            nm = info.filename
            low = nm.lower()
            if _unsafe_path(nm):
                out.append(Finding("zip.path_traversal", Sev.HIGH, target,
                                   f"member escapes the extraction root: {nm}",
                                   {"member": nm}))
            if info.file_size and info.compress_size:
                ratio = info.file_size / info.compress_size
                if ratio > _RATIO_FLAG and info.file_size > _RATIO_MIN_SIZE:
                    out.append(Finding("zip.bomb", Sev.MEDIUM, target,
                                       f"compression ratio {ratio:.0f}x on {nm}",
                                       {"member": nm, "ratio": round(ratio, 1)}))
            if low.endswith(_CODE_EXT) and kind != "generic":
                out.append(Finding("archive.bundled_code", Sev.HIGH, target,
                                   f"script or binary inside a model archive: {nm}",
                                   {"member": nm}))
            if low.endswith((".pkl", ".pickle")) or low.endswith("data.pkl"):
                try:
                    out += scan_pickle(zf.read(info), f"{target}!{nm}")
                except Exception as e:
                    out.append(Finding("pickle.read_error", Sev.LOW, f"{target}!{nm}",
                                       "embedded pickle could not be read",
                                       {"error": str(e)}))
        if kind == "keras":
            for cand in ("config.json", "model_config.json"):
                if cand in zf.namelist():
                    try:
                        out += walk_keras_config(json.loads(zf.read(cand)), f"{target}!{cand}")
                    except (ValueError, KeyError):
                        pass
    if not out:
        out.append(Finding("zip.ok", Sev.INFO, target,
                           "archive contents inspected, nothing flagged", {}))
    return out


def _classify(names):
    low = [n.lower() for n in names]
    if any(n.endswith("data.pkl") for n in low):
        return "torch"
    if (any("keras" in n for n in low)
            or ("config.json" in low and "metadata.json" in low)
            or ("config.json" in low and any(n.endswith(".h5") for n in low))):
        return "keras"
    if low and all(n.endswith(".npy") or n.endswith("/") for n in low):
        return "npz"
    return "generic"


def _unsafe_path(name):
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        return True
    norm = posixpath.normpath(name)
    return norm == ".." or norm.startswith("../") or "/../" in norm
