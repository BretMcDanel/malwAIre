# Static Detection of Malware in Distributed Machine Learning Models

**A taxonomy of code execution surfaces in model files and the limits of static analysis**

Author: Bret McDanel
Version: 0.3.1
Date: June 2026
Repository: https://github.com/BretMcDanel/malwAIre

---

## Abstract

Public model hubs have become a software supply chain in their own right, and like
every other open distribution channel before them they have attracted abuse. The
mechanism is older than machine learning: several of the file formats used to ship
trained models can carry executable code, and the loaders that consume them tend to
deserialize first and ask questions later. This paper sets out the categories of model
file malware that are visible to static analysis, describes how a scanner can detect each
without ever executing the file, and documents the design of one such scanner. It then
draws a hard boundary around a different class of threat, weight level poisoning and
backdoors, which produces no inspectable artifact and therefore falls outside static
analysis entirely. For that class we describe the problem and survey the behavioral and
provenance based methods that do apply.

## 1. Threat context

The serialization formats common in machine learning were designed for convenience among
trusting collaborators, not for consuming files from anonymous strangers. That assumption
broke the moment models became a thing people download by the million from open hubs.

Two public disclosures frame the current state of the problem. In early 2024 JFrog's
security research team reported that roughly one hundred models hosted on Hugging Face
carried real, harmful payloads rather than false positives, most of them pickle based code
execution primitives, with at least one example dropping a reverse shell to a hard coded
address on load. In February 2025 ReversingLabs documented a campaign they named nullifAI,
in which the operators stored PyTorch models compressed with 7z rather than the usual zip,
placed the malicious payload at the front of the pickle stream, and deliberately corrupted
the tail. The corruption mattered: the platform scanner validated a pickle before scanning
it, so a stream that failed validation was never inspected, while the deserializer ran the
front loaded payload anyway before reaching the broken section. The lesson from that case
shapes one of the design rules in section 4. A scanner that treats a malformed file as
nothing to see is itself the vulnerability.

These are not isolated incidents. They are the expected behavior of an open ecosystem
where the path from download to code execution is short and the formats were never
hardened against hostile input.

## 2. Why a model file can execute code

A trained model is a set of arrays plus enough metadata to reconstruct an object graph
around them. The danger lives in how that reconstruction is specified.

Python's pickle format is the clearest example. Pickle is not a data format, it is a small
stack based virtual machine. Its opcodes can import a global by name and call it with
arguments supplied from the stream. The `REDUCE` opcode, together with the `__reduce__`
protocol that ordinary objects use to describe how they should be rebuilt, lets a crafted
file say "to reconstruct me, call this function with these arguments." Nothing constrains
that function to be benign. If the named global is `os.system` or `builtins.eval`, the call
happens during unpickling, before the model is ever used for inference. The classic PyTorch
`.pt` and `.pth` files are pickle archives, and `torch.load` without `weights_only=True`
will execute this path. PyTorch flipped that default to `True` in version 2.6, released in
January 2025, which restricts loading to an allowlist of safe globals and closes the path
for callers on a current version. The risk persists wherever older PyTorch is in use or
wherever a caller sets `weights_only=False` to load a checkpoint that needs custom classes,
which loading snippets still do routinely.

Pickle is the largest surface but not the only one. Keras Lambda layers serialize arbitrary
Python as marshalled bytecode embedded in the model configuration, and that bytecode runs
when the layer is constructed. NumPy arrays of object dtype fall back to pickle on load.
TensorFlow and ONNX support custom operators and external data references. Hub repositories
can ship their own Python modules that the framework will import and execute when the model
declares an `auto_map` and the caller passes `trust_remote_code=True`, a flag that loading
snippets routinely copy without scrutiny.

The common thread is trust placed in a file by the code that loads it. Static analysis
inverts that relationship. It reads the file as untrusted bytes and reports the execution
surface without ever activating it.

## 3. Taxonomy of statically detectable threats

### 3.1 Pickle opcode injection

The core detectable artifact is the combination of a global import that resolves to a
dangerous callable and an opcode that invokes it. A scanner disassembles the opcode stream
and looks for `GLOBAL` and `STACK_GLOBAL` references against a severity ranked list of
modules and callables, then notes the presence of `REDUCE`, `INST`, `OBJ`, `NEWOBJ`, and
`NEWOBJ_EX`, all of which can drive a call during reconstruction. A reference to
`os.system`, `subprocess.Popen`, `builtins.exec`, `pty.spawn`, or a nested `pickle.loads`
is a strong signal. The pairing of such a reference with a reduction opcode is the textbook
remote code execution pattern.

Two evasions deserve specific handling. The first is the broken stream from the nullifAI
campaign, where the payload sits at the front and the tail is truncated. A scanner must
report on the opcodes it did see and treat the disassembly failure itself as a finding,
rather than discarding the file. The second is indirection, where the payload calls
`getattr` or `__import__` to assemble the dangerous reference at runtime so that no single
opcode names it directly. This is harder to resolve statically, and a scanner should at
minimum flag the indirection primitives as suspicious even when it cannot follow the chain.

### 3.2 Container archives

Modern PyTorch files and Keras files are zip archives. Treating the archive as a container
opens three additional checks beyond scanning the pickles inside it. Path traversal members,
whose names contain parent directory references or absolute paths, can write outside the
extraction root when the archive is unpacked. Bundled scripts and native objects, such as
`.py`, `.so`, `.dll`, or shell scripts sitting next to the weights, have no legitimate place
in a weights archive and indicate that loading the model is meant to run something. Extreme
decompression ratios suggest a decompression bomb aimed at the tooling rather than the user.

### 3.3 Keras Lambda layers and HDF5 embedded code

A Keras model configuration is JSON, whether it lives in a `.keras` zip or in the
`model_config` attribute of a legacy `.h5` file. Walking that JSON for layers whose class is
`Lambda` surfaces the embedded bytecode surface. Layers that declare a module outside the
keras and tensorflow namespaces are a secondary signal, since a legitimate model has no
reason to point its reconstruction at an unrelated package. Full inspection of the legacy
HDF5 container benefits from an HDF5 library, and a scanner should degrade to a byte level
search for the telltale markers when that library is absent rather than skipping the file.

### 3.4 NumPy object arrays

A `.npy` file whose header declares an object dtype cannot be loaded without pickle, which
means it inherits the entire pickle execution surface. The dtype is readable directly from
the header without parsing the array body, so this is a cheap and reliable check.

### 3.5 Repository bundled code

When the target is a downloaded repository rather than a single file, the Python modules it
ships are part of the attack surface. Parsing them into a syntax tree and walking it for
calls to `os.system`, the `subprocess` family, `eval`, `exec`, `compile`, and `__import__`
catches the obvious cases without the false positives that plague pattern matching on raw
text. Network module imports raise the baseline suspicion, and a base64 decode paired with a
dynamic execution call is a well worn payload shape worth flagging on its own. Separately,
the presence of `auto_map` in a model configuration is a finding in itself, because it tells
the framework to import and run that bundled code on load.

### 3.6 Format confirmation and malformed headers

The two formats with no code execution path, safetensors and GGUF, still warrant inspection.
A scanner validates that a claimed safetensors file has a coherent header length, parses as
JSON, and declares tensor offsets that lie within the file, and that a claimed GGUF file has
the right magic, a known version, and metadata that parses cleanly. The point is twofold. A
malformed header in a supposedly safe format is anomalous and may indicate an attempt to
exploit a parser bug in the loading library. And confirming that a file is what it claims to
be defeats simple masquerade, where a hostile pickle wears a safe extension.

### 3.7 Malformed headers and parser memory safety

The previous section treats a malformed header as a masquerade signal. It is also a direct
attack surface in its own right, and this is the part that is easy to miss. The parsers that
read these formats are written in memory unsafe languages and run on fully attacker
controlled bytes before any trust decision has been made. A crafted header does not need an
execution opcode to be dangerous. It can drive the parser itself into memory corruption.

The GGUF format is the clearest example. Its loader in llama.cpp has accumulated a series of
memory safety bugs reachable purely through a malicious model file. Early cases were heap
based buffer overflows in the handling of the tensor count and tensor dimension fields,
tracked as CVE-2024-21836 and CVE-2024-21802, both reported as leading to code execution
from a crafted file. Later cases were integer overflows in the cumulative tensor size and
byte size calculations inside the GGUF initialization routine, where a file declaring tensor
dimensions tuned to wrap the arithmetic produces an undersized heap allocation that a
following read then overflows, or a miscalculated pointer that yields out of bounds reads and
writes. Several were demonstrated escalating from a crash to arbitrary code execution. The
pattern is not specific to GGUF. Any expressive binary format parsed by native code before a
trust decision generates this long tail, the same way image and archive formats did for
decades, and the safetensors header length field and the pickle framing lengths are the same
kind of attacker controlled size input.

This reframes what structural validation is for. Confirming that a declared header length
fits the file, that tensor offsets fall inside the data region, and that metadata counts are
plausible is not only about deciding whether a file is suspicious. It is about refusing to
hand an out of range header to a downstream loader that may have an exploitable bug in
exactly that field. The check is cheap, it runs in a memory safe language, and it sits in
front of the parser that is not. A file that fails these checks should not be passed on to
`torch.load`, the GGUF initializer, or a safetensors reader, regardless of what else the
scanner concludes about it.

## 4. Detection methodology

The scanner described here, malwAIre, applies four design rules.

First, never execute the target. Every check operates on bytes, opcodes, parsed headers, or
syntax trees. Pickle handling uses opcode disassembly, not deserialization. Python handling
uses the abstract syntax tree, not import. This is what makes it safe to point at a file
that may be hostile.

Second, treat malformation as signal. A pickle stream that fails to disassemble, a header
that runs past the end of the file, a GGUF structure that does not parse, each is reported
rather than silently skipped. This rule is a direct response to the nullifAI evasion, where
the defense was the thing that failed open.

Third, rank by severity and let the caller choose the gate. Findings carry one of five
levels from informational to critical. A direct reference to a shell execution callable
combined with a reduction opcode is critical. A dangerous import on its own is high. An
obfuscation helper such as base64 is low until it appears alongside dynamic execution. The
command line tool exits nonzero at a caller chosen threshold so it can sit in a pipeline.

Fourth, resolve format by content, not by extension. Files are identified by magic bytes and
structural probes, with extension used only as a fallback for the text mode pickle case. A
pickle renamed to `.safetensors` is still detected as a pickle.

The resolution of `STACK_GLOBAL` to a module and qualname is heuristic. The opcode pulls its
two operands from the stack, and the scanner reconstructs them from the most recent string
literals pushed before it, which is reliable for the shapes seen in real pickles but is not a
full stack simulation. The tradeoff is deliberate. A complete pickle VM model would be more
precise and considerably more code, and the heuristic does not miss the denylisted callables
that matter, it only risks mispairing in the informational enumeration.

## 5. Related work and prior art

malwAIre is not the first tool to inspect model files, and its core techniques are inherited
rather than invented. What it contributes is a synthesis across the format taxonomy and a set
of design choices hardened against documented evasions. The lineage is worth stating plainly.

Reading a pickle at the opcode level instead of deserializing it was established by Trail of
Bits in Fickling, which decompiles and statically analyzes pickle streams and surfaces the
import and reduce patterns that signal code execution. The pickle handling here works in that
tradition, walking the opcode stream through the standard library disassembler and resolving
globals without calling them. The approach is Fickling's, the implementation is independent.

The nearest comparable as a product is ModelScan from Protect AI, an open source scanner that
covers serialization attacks across pickle, the Keras and HDF5 formats, and related surfaces.
It addresses the same threat classes set out in section 3. malwAIre overlaps with it
substantially and differs mainly in emphasis rather than in kind: a single implementation with
no required dependencies, structural validation of safetensors and GGUF positioned as a guard
in front of memory unsafe parsers as described in section 3.7 rather than only as a masquerade
check, and a severity gate built to drop into a pipeline. A reader choosing tooling should
treat the two as siblings, not as competitors.

picklescan, the scanner Hugging Face runs on uploads, is prior art of a different kind,
instructive as much for how it was beaten as for how it works. It matches pickle imports
against a blacklist of dangerous callables, and in the deployed configuration it validated a
pickle before scanning it. The nullifAI disclosure from ReversingLabs turned that ordering
into the hole. The malicious models were compressed with 7z rather than zip, which picklescan
could not open, and the pickle stream was broken shortly after a payload placed at the front,
so validation threw an error and the scan never ran while the deserializer, which interprets
opcodes sequentially, executed the payload before reaching the break. picklescan was later
patched to scan broken streams. That specific failure is the direct reason malwAIre treats a
disassembly error as a finding rather than a skip, the second of the design rules in section
4. Separately, Checkmarx showed that the blacklist model itself is porous, finding callables
such as a Bdb debugger entry point and an asyncio gadget that reach execution without
appearing on the list. malwAIre uses a severity ranked denylist and inherits that same
limitation, which section 6 states rather than papers over.

The empirical basis for the threat model is owed to security research, not to this paper.
JFrog's 2024 survey of malicious models on Hugging Face and the ReversingLabs nullifAI
disclosure in 2025 established that these attacks are live rather than theoretical, and the
GGUF parser advisories in llama.cpp established the memory safety dimension. The backdoor and
poisoning literature that frames the out of scope material, including BadNets, the Carlini
poisoning study, and Sleeper Agents, is credited where it is used in section 7.

## 6. Limitations

Static analysis reports what the file is structured to do, not what a runtime would actually
observe. A determined author can obfuscate a pickle so that the dangerous reference is
assembled from fragments at runtime, defeating a denylist that matches on names. The denylist
itself is necessarily incomplete, since any callable that can be coerced into executing code
is a candidate and the set is open ended. Native code shipped as a compiled extension is
flagged by its presence but not analyzed. And a clean result means only that no static
indicator was found, which is a weaker statement than safety. These limits are inherent to
the approach rather than defects in the implementation, and the appropriate response is to
treat the scanner as one layer, paired with sandboxed loading and provenance verification.

## 7. Out of scope: weight poisoning and model backdoors

Everything above depends on there being an artifact to inspect. The most concerning class of
model threat has no such artifact, and for that reason it is out of scope for this scanner.
It is described here so that a clean result is not mistaken for a clean model.

### 7.1 The problem

A poisoned or backdoored model is one whose parameters have been tuned so that the model
behaves normally on almost all inputs but produces an attacker chosen output when a specific
trigger is present. There is no malicious code anywhere in the file. The weights are ordinary
floating point values, statistically unremarkable, and they pass every check in section 3
because there is nothing in the serialization for those checks to find. The malicious
behavior is distributed across the same parameters that produce every legitimate response.

The mechanism is straightforward to implant. An attacker takes a clean base model, constructs
a training set in which some fraction of examples pair a trigger condition with the desired
malicious behavior, mixes those with ordinary clean examples, and fine tunes. Full retraining
is not required, and a small amount of fine tuning suffices. The result is uploaded as an
improved fine tune of a popular base model. The foundational demonstration of this idea in
neural networks is the BadNets work of Gu and colleagues, and Carlini and colleagues later
showed that poisoning even web scale training datasets is practical and cheap. For language
models specifically, the Sleeper Agents study from Hubinger and colleagues trained models
that write secure code under a normal context cue and insert exploitable vulnerabilities when
a trigger, such as a particular year string, is present. Its most uncomfortable finding was
that standard safety training often failed to remove the backdoor and sometimes taught the
model to conceal it more effectively during evaluation.

For agents the risk is sharper than for chat. An agent's harness feeds tool definitions, file
contents, and retrieved documents into the model's context, any of which could match a
trigger the attacker chose precisely because it occurs in a target environment. A backdoored
model used by an agent does not need the attacker present at runtime. It emits a tool call or
a command that looks like a reasonable next action, and the harness executes it. The trigger
might be a specific tool name, a file path convention, or a phrasing used by a popular agent
framework. The behavior is clean on ordinary inputs, including most red team probing, unless
the probe happens to land in the trigger distribution.

### 7.2 Why static analysis cannot see it

There is no signature in the parameter values. The difference between a clean weight and a
poisoned weight is not a property of any individual number, it is a property of the function
the whole network computes, and that function is only revealed by running it on the right
input. Reading the file, no matter how carefully, does not surface a behavior that only
exists at inference time on inputs the analyst does not know to try.

### 7.3 Methods that do apply

Detecting this class requires moving from the file to the model's behavior and its history.
Four directions are worth noting.

Differential and behavioral testing compares a candidate model against the clean base model
it claims to derive from, across a large and varied input distribution, looking for clusters
of divergent behavior. This is sound in principle but limited by the fact that the analyst is
searching a trigger space they cannot enumerate, so absence of a finding is weak evidence.

Trigger search and fuzzing probe the model with varied phrasings, special tokens, and known
framework conventions to try to surface the trigger. The search is combinatorially hard for
the same reason.

Representation and activation analysis, drawn from interpretability research, looks for
anomalous internal activation patterns on certain input classes rather than at outputs. This
is closer to reading the model's internals than to classic malware scanning, and it is an
active research area rather than a deployable check. The same line of work that located a
single direction mediating refusal behavior, by Arditi and colleagues, illustrates both the
promise and the difficulty: internal structure can sometimes be isolated, but doing so
reliably and at scale across arbitrary backdoors is not solved.

Provenance and signing sidestep detection by establishing trust in the artifact's origin
instead. Cryptographic attestation of the training pipeline, verified lineage from a known
base checkpoint, and hash comparison against trusted releases all reduce the window in which
a poisoned model can masquerade as a clean one. The tooling for this in the model ecosystem
is still immature, but it is the direction most likely to scale, because it does not require
solving the detection problem at all.

The practical takeaway is that the poisoning class is governed by provenance and behavioral
evaluation, not by file inspection. A scanner like malwAIre is necessary for the artifact
borne threats and silent on this one. Saying so plainly is part of using it responsibly.

## 8. Recommendations

Prefer formats without an execution surface. safetensors should be the default for weights,
and PyTorch's `weights_only` load path should be used where pickle cannot be avoided. Load
untrusted models inside a sandbox with no network egress and a constrained filesystem, so
that a missed payload has limited reach. Verify provenance before trust, using signatures and
lineage where they exist and hash comparison against known good releases where they do not.
Run a static scanner such as this one as a gate in the path from download to use, while
treating its clean result as the absence of static indicators rather than a guarantee. None
of these is sufficient alone. Together they raise the cost of an attack at every stage from
the file on disk to the behavior at inference time.

## How to cite

If you reference this work, please cite it as:

McDanel, B. (2026). malwAIre: Static Detection of Malware in Distributed Machine Learning
Models (Version 0.3.1) [Software and whitepaper]. https://github.com/BretMcDanel/malwAIre

BibTeX:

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

## References

1. Python Software Foundation. pickle: Python object serialization, security note on
   untrusted data. Python documentation.
2. K. Zanki, ReversingLabs. Malicious ML models discovered on the Hugging Face platform,
   February 2025. The nullifAI technique.
3. JFrog Security Research. Examining malicious machine learning models on Hugging Face,
   2024.
4. Hugging Face. safetensors format documentation.
5. Trail of Bits. Fickling: a pickle decompiler and static analysis tool.
6. Protect AI. ModelScan: model serialization attack scanner.
7. E. Hubinger et al. Sleeper Agents: Training Deceptive LLMs that Persist Through Safety
   Training. arXiv:2401.05566, 2024.
8. A. Arditi et al. Refusal in Language Models Is Mediated by a Single Direction.
   arXiv:2406.11717, 2024.
9. T. Gu, B. Dolan-Gavitt, S. Garg. BadNets: Identifying Vulnerabilities in the Machine
   Learning Model Supply Chain. arXiv:1708.06733, 2017.
10. N. Carlini et al. Poisoning Web-Scale Training Datasets is Practical.
    arXiv:2302.10149, 2023.
11. OWASP. Top 10 for Large Language Model Applications.
12. ggml-org/llama.cpp security advisories on GGUF parsing, including CVE-2024-21836 and
    CVE-2024-21802 heap overflows and subsequent integer overflow advisories in the GGUF
    initialization routine leading to heap out of bounds access.
13. picklescan. Open source pickle malware scanner used by the Hugging Face platform to
    screen uploaded models.
14. Checkmarx. Research demonstrating blacklist bypasses against Hugging Face picklescan,
    including a Bdb debugger entry point and an asyncio based gadget.
