"""Generate a spread of clean and malicious model fixtures for the scanner.

Nothing here is ever loaded or executed. The malicious pickles are only
serialized with pickle.dumps, which writes opcodes without running them.
"""
from __future__ import annotations

import json
import os
import pickle
import struct
import zipfile

HERE = os.path.join(os.path.dirname(__file__), "fixtures")


class _ShellReduce:
    def __reduce__(self):
        import os as _os
        return (_os.system, ("id",))


class _EvalReduce:
    def __reduce__(self):
        return (eval, ("__import__('socket')",))


def _write(name, data: bytes):
    path = os.path.join(HERE, name)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def benign_pickle():
    _write("benign.pkl", pickle.dumps({"weights": [0.1, 0.2], "name": "demo"}))


def shell_pickle():
    _write("trojan_system.pkl", pickle.dumps(_ShellReduce()))


def eval_pickle():
    _write("trojan_eval.pkl", pickle.dumps(_EvalReduce()))


def broken_pickle():
    # Payload at the front, stream chopped off, the nullifAI style evasion.
    full = pickle.dumps(_ShellReduce())
    _write("broken.pkl", full[: len(full) - 3])


def torch_zip():
    payload = pickle.dumps(_ShellReduce())
    path = os.path.join(HERE, "model.pt")
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("archive/data.pkl", payload)
        zf.writestr("archive/data/0", b"\x00" * 64)


def safetensors_ok():
    header = {"weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
              "__metadata__": {"format": "pt"}}
    blob = json.dumps(header).encode()
    body = struct.pack("<Q", len(blob)) + blob + b"\x00" * 16
    _write("model.safetensors", body)


def safetensors_bad():
    blob = json.dumps({"x": {"dtype": "F32", "shape": [1], "data_offsets": [0, 9999]}}).encode()
    body = struct.pack("<Q", len(blob)) + blob + b"\x00" * 4
    _write("corrupt.safetensors", body)


def gguf_ok():
    def s(text):
        b = text.encode()
        return struct.pack("<Q", len(b)) + b

    out = b"GGUF" + struct.pack("<I", 3)
    out += struct.pack("<Q", 0)        # tensor count
    out += struct.pack("<Q", 1)        # metadata kv count
    out += s("general.architecture") + struct.pack("<I", 8) + s("llama")
    _write("model.gguf", out)


def npy_object():
    import numpy as np
    arr = np.array([{"a": 1}, {"b": 2}], dtype=object)
    np.save(os.path.join(HERE, "object_array.npy"), arr, allow_pickle=True)


def npy_plain():
    import numpy as np
    np.save(os.path.join(HERE, "plain_array.npy"), np.zeros((4, 4), dtype="float32"))


def keras_lambda():
    cfg = {"class_name": "Sequential", "config": {"layers": [
        {"class_name": "Lambda", "config": {"name": "lam"}},
        {"class_name": "Dense", "config": {"units": 4}},
    ]}}
    path = os.path.join(HERE, "model.keras")
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("config.json", json.dumps(cfg))
        zf.writestr("metadata.json", json.dumps({"keras_version": "3.0"}))


def custom_code():
    src = (
        "import os, base64\n"
        "def setup():\n"
        "    os.system('echo staged')\n"
        "    exec(base64.b64decode('cHJpbnQoMSk='))\n"
    )
    with open(os.path.join(HERE, "modeling_custom.py"), "w") as fh:
        fh.write(src)


def hf_config():
    cfg = {"model_type": "custom", "auto_map": {"AutoModel": "modeling_custom.CustomModel"}}
    with open(os.path.join(HERE, "config.json"), "w") as fh:
        json.dump(cfg, fh)


def path_traversal_zip():
    path = os.path.join(HERE, "evil_archive.zip")
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("../../etc/payload", b"x")


def main():
    os.makedirs(HERE, exist_ok=True)
    benign_pickle(); shell_pickle(); eval_pickle(); broken_pickle()
    torch_zip(); safetensors_ok(); safetensors_bad(); gguf_ok()
    npy_object(); npy_plain(); keras_lambda(); custom_code()
    hf_config(); path_traversal_zip()
    print("fixtures written to", HERE)


if __name__ == "__main__":
    main()
