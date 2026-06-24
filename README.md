# malwAIre

A static safety scanner for model files you pull off a public hub before you load them.

Loading a model is not the inert act people assume it is. Several of the formats in
common use carry an executable surface, and the gap between downloading a file and
running attacker-controlled code is frequently a single call to `torch.load`. In early
2024 JFrog reported roughly a hundred models on Hugging Face that shipped live payloads,
and in February 2025 ReversingLabs documented the nullifAI campaign, which front-loaded a
reverse shell into the pickle stream and broke the stream right after it, so the platform
scanner errored out and reported nothing while the model still ran the payload on load.
malwAIre exists to inspect a file on disk without ever handing it to a deserializer.

The scanner is read only. It disassembles, parses headers, and walks syntax trees. It
never imports, unpickles, or executes anything in the target.

## What it looks at

| Surface | Format | What gets flagged |
| --- | --- | --- |
| Pickle opcodes | `.pkl` `.pt` `.pth` `.bin` `.ckpt`, embedded `data.pkl` | global imports of dangerous callables, `__reduce__` style construction, truncated streams used to dodge validate-then-scan tools |
| Torch and generic archives | zip based `.pt`, `.zip` | embedded pickles, bundled scripts and binaries, path traversal members, decompression ratio outliers |
| Keras | `.keras` zip, HDF5 `.h5` | Lambda layers carrying serialized bytecode, layers that reference non keras modules |
| NumPy | `.npy` | object dtype arrays that require the pickle load path |
| Bundled source | `.py` | `os.system`, `subprocess`, `eval`, `exec`, `__import__`, network imports, base64 decode paired with dynamic execution |
| Repo config | `config.json` | `auto_map`, which forces `trust_remote_code` and runs shipped python on load |
| safetensors | `.safetensors` | header and offset validation, format confirmation |
| GGUF | `.gguf` | structural validation, malformed or crafted headers |

safetensors and GGUF have no code execution path by design, so they are the formats to
prefer. The scanner still validates their structure for two reasons. A malformed header is
a signal in its own right, and a hostile file will sometimes wear a safe extension to slip
past a quick triage. More important, a crafted header is itself an attack vector against the
native parser that reads it. The GGUF loader in llama.cpp has had a series of heap overflow
and integer overflow bugs reachable through malformed tensor and metadata fields, several of
them escalating to memory disclosure or code execution. A structural check that rejects an
out of range header before it reaches a vulnerable loader is the point, not an afterthought.

## Install

```
pip install .
```

No required runtime dependencies. Install the `hdf5` extra if you want full Keras config
inspection inside legacy `.h5` files:

```
pip install ".[hdf5]"
```

## Use

Scan a single file or a whole downloaded repo:

```
malwaire ./models/some-model
malwaire pytorch_model.bin
```

Write a machine readable report and gate a pipeline on it:

```
malwaire ./models/some-model --json report.json --fail-on high
```

`--fail-on` sets the severity at which the process exits nonzero, which makes it usable as
a CI gate. Levels are info, low, medium, high, critical. Default is high.

## What it does not catch

Static analysis sees structure, not behavior. A backdoored set of weights, where the
parameters were tuned so a trigger phrase produces an attacker chosen output, leaves no
malicious code to find. The bytes look like any other tensor. That problem is described in
the whitepaper under the out of scope section, along with the behavioral and provenance
based methods that do apply to it. Treat a clean malwAIre result as "no static indicators
found," not as proof the model is safe.

## Background

See the whitepaper for the threat taxonomy, the detection methodology, and references,
either as `whitepaper/malwaire-static-analysis.md` or the typeset
`whitepaper/malwaire-static-analysis.pdf`.

## Author

Bret McDanel, https://github.com/BretMcDanel

## How to cite

McDanel, B. (2026). malwAIre: Static Detection of Malware in Distributed Machine Learning
Models (Version 0.3.1) [Software and whitepaper]. https://github.com/BretMcDanel/malwAIre

```bibtex
@software{mcdanel2026malwaire,
  author  = {McDanel, Bret},
  title   = {{malwAIre}: Static Detection of Malware in Distributed Machine Learning Models},
  year    = {2026},
  version = {0.3.1},
  url     = {https://github.com/BretMcDanel/malwAIre},
  note    = {Static safety scanner for machine learning model files}
}
```

## License

BSD 3-Clause. See `LICENSE`.
