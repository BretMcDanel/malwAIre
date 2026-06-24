from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from enum import IntEnum


class Sev(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self):
        return self.name


SEV_BY_NAME = {s.name.lower(): s for s in Sev}


@dataclass
class Finding:
    rule: str
    sev: Sev
    target: str
    detail: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self):
        d = asdict(self)
        d["sev"] = self.sev.name
        return d


@dataclass
class Report:
    tool: str
    version: str
    root: str
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    scanned: int = 0

    @property
    def worst(self) -> Sev:
        return max((f.sev for f in self.findings), default=Sev.INFO)

    def counts(self):
        c = {}
        for f in self.findings:
            c[f.sev.name] = c.get(f.sev.name, 0) + 1
        return c

    def to_json(self, indent=2):
        body = {
            "tool": self.tool,
            "version": self.version,
            "root": self.root,
            "files_scanned": self.scanned,
            "verdict": self.worst.name,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in sorted(self.findings, key=lambda x: -x.sev)],
            "errors": self.errors,
        }
        return json.dumps(body, indent=indent)
