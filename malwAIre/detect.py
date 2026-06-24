from __future__ import annotations

import json
import os
import struct


def sniff(path):
    try:
        with open(path, "rb") as fh:
            head = fh.read(16)
    except OSError:
        return "unreadable"
    if not head:
        return "empty"
    if head[:4] == b"PK\x03\x04":
        return "zip"            # torch / keras / npz / generic, resolved later
    if head[:4] == b"GGUF":
        return "gguf"
    if head[:8] == b"\x89HDF\r\n\x1a\n":
        return "hdf5"
    if head[:6] == b"\x93NUMPY":
        return "npy"
    if head[0:1] == b"\x80" and head[1] < 6:
        return "pickle"        # protocol 2 through 5 opcode header
    if _looks_safetensors(path):
        return "safetensors"
    return "unknown"


def _looks_safetensors(path):
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            raw = fh.read(8)
            if len(raw) < 8:
                return False
            n = struct.unpack("<Q", raw)[0]
            if n == 0 or n + 8 > size or n > 200_000_000:
                return False
            hdr = fh.read(n)
        obj = json.loads(hdr)
    except (OSError, ValueError):
        return False
    if not isinstance(obj, dict) or not obj:
        return False
    for k, v in obj.items():
        if k == "__metadata__":
            continue
        if isinstance(v, dict) and "dtype" in v and "data_offsets" in v:
            return True
    return False
