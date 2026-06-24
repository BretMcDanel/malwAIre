from __future__ import annotations

import json
import os
import struct

from .report import Finding, Sev
from .kerascfg import walk_keras_config

_ST_DTYPES = {
    "F64", "F32", "F16", "BF16", "I64", "I32", "I16", "I8",
    "U8", "U16", "U32", "U64", "BOOL", "F8_E4M3", "F8_E5M2", "I4", "U4",
}


def scan_safetensors(path, target):
    out = []
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        n = struct.unpack("<Q", fh.read(8))[0]
        if n + 8 > size:
            return [Finding("safetensors.bad_header", Sev.MEDIUM, target,
                            "declared header length runs past the end of the file",
                            {"header_len": n, "file_size": size})]
        try:
            hdr = json.loads(fh.read(n))
        except ValueError as e:
            return [Finding("safetensors.bad_header", Sev.MEDIUM, target,
                            "header is not valid json",
                            {"error": str(e)})]

    meta = hdr.get("__metadata__", {})
    if not isinstance(meta, dict) or any(not isinstance(v, str) for v in meta.values()):
        out.append(Finding("safetensors.metadata", Sev.LOW, target,
                           "__metadata__ holds non string values, unexpected for this format", {}))

    for k, v in hdr.items():
        if k == "__metadata__":
            continue
        if not isinstance(v, dict):
            out.append(Finding("safetensors.entry", Sev.LOW, target,
                               f"tensor entry {k} is malformed", {"tensor": k}))
            continue
        if v.get("dtype") not in _ST_DTYPES:
            out.append(Finding("safetensors.dtype", Sev.LOW, target,
                               f"unrecognized dtype on tensor {k}",
                               {"tensor": k, "dtype": v.get("dtype")}))
        off = v.get("data_offsets")
        if (not isinstance(off, list) or len(off) != 2
                or not all(isinstance(x, int) for x in off)
                or off[0] > off[1] or 8 + n + off[1] > size):
            out.append(Finding("safetensors.offsets", Sev.MEDIUM, target,
                               f"tensor {k} has data offsets outside the file",
                               {"tensor": k, "offsets": off}))

    if not out:
        out.append(Finding("safetensors.ok", Sev.INFO, target,
                           "header validated, this format carries no executable surface", {}))
    return out


def _r(fh, fmt):
    raw = fh.read(struct.calcsize(fmt))
    if len(raw) < struct.calcsize(fmt):
        raise EOFError("short read")
    return struct.unpack("<" + fmt, raw)[0]


def _gstr(fh):
    n = _r(fh, "Q")
    if n > 1_000_000:
        raise ValueError("metadata string too long")
    return fh.read(n).decode("utf-8", "replace")


_GTYPE_FIXED = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i",
                6: "f", 7: "B", 10: "Q", 11: "q", 12: "d"}


def _skip_value(fh, t, depth=0):
    if depth > 8:
        raise ValueError("metadata nested too deep")
    if t in _GTYPE_FIXED:
        _r(fh, _GTYPE_FIXED[t])
    elif t == 8:
        _gstr(fh)
    elif t == 9:
        et = _r(fh, "I")
        count = _r(fh, "Q")
        if count > 10_000_000:
            raise ValueError("array too large")
        for _ in range(count):
            _skip_value(fh, et, depth + 1)
    else:
        raise ValueError(f"unknown gguf value type {t}")


def scan_gguf(path, target):
    out = []
    try:
        with open(path, "rb") as fh:
            if fh.read(4) != b"GGUF":
                return [Finding("gguf.magic", Sev.MEDIUM, target, "missing GGUF magic", {})]
            ver = _r(fh, "I")
            if ver not in (1, 2, 3):
                out.append(Finding("gguf.version", Sev.LOW, target,
                                   f"unusual gguf version {ver}", {"version": ver}))
            n_tensors = _r(fh, "Q")
            n_kv = _r(fh, "Q")
            if n_kv > 100_000 or n_tensors > 1_000_000:
                return out + [Finding("gguf.counts", Sev.MEDIUM, target,
                              "implausible tensor or metadata counts, header looks crafted",
                              {"tensors": n_tensors, "kv": n_kv})]
            arch = None
            for _ in range(n_kv):
                key = _gstr(fh)
                t = _r(fh, "I")
                if key == "general.architecture" and t == 8:
                    arch = _gstr(fh)
                else:
                    _skip_value(fh, t)
            note = f", arch {arch}" if arch else ""
            out.append(Finding("gguf.ok", Sev.INFO, target,
                               f"metadata parsed cleanly{note}, this format carries no executable surface",
                               {"tensors": n_tensors, "metadata_keys": n_kv, "architecture": arch}))
    except (EOFError, ValueError, struct.error) as e:
        out.append(Finding("gguf.malformed", Sev.MEDIUM, target,
                           "structure did not parse, file is truncated or deliberately crafted",
                           {"error": str(e)}))
    return out


def scan_npy(path, target):
    with open(path, "rb") as fh:
        if fh.read(6) != b"\x93NUMPY":
            return [Finding("npy.magic", Sev.LOW, target, "missing numpy magic", {})]
        major = fh.read(1)[0]
        fh.read(1)
        hlen = struct.unpack("<H", fh.read(2))[0] if major == 1 else struct.unpack("<I", fh.read(4))[0]
        hdr = fh.read(hlen).decode("latin1", "replace")
    if "'descr':" in hdr and ("|O" in hdr or "'O'" in hdr or "O8" in hdr):
        return [Finding("npy.object_array", Sev.HIGH, target,
                        "object dtype array, loading it requires pickle and the allow_pickle path",
                        {"header": hdr.strip()})]
    return [Finding("npy.ok", Sev.INFO, target, "plain numeric array", {})]


def scan_hdf5(path, target):
    try:
        import h5py
    except ImportError:
        h5py = None

    if h5py is None:
        with open(path, "rb") as fh:
            blob = fh.read(8_000_000)
        out = []
        if b"Lambda" in blob:
            out.append(Finding("hdf5.lambda_marker", Sev.MEDIUM, target,
                               "Lambda marker in the hdf5 bytes, install h5py to confirm", {}))
        if b"marshal" in blob or b"__main__" in blob:
            out.append(Finding("hdf5.code_marker", Sev.MEDIUM, target,
                               "code serialization markers in the hdf5 bytes", {}))
        if not out:
            out.append(Finding("hdf5.partial", Sev.INFO, target,
                               "hdf5 file, install h5py for full keras config inspection", {}))
        return out

    try:
        with h5py.File(path, "r") as f:
            cfg = f.attrs.get("model_config")
    except Exception as e:
        return [Finding("hdf5.error", Sev.LOW, target, "could not open hdf5",
                        {"error": str(e)})]
    if cfg:
        try:
            data = json.loads(cfg if isinstance(cfg, str) else cfg.decode())
            found = walk_keras_config(data, target)
            if found:
                return found
        except (ValueError, AttributeError):
            pass
    return [Finding("hdf5.ok", Sev.INFO, target, "no Lambda layers detected", {})]
