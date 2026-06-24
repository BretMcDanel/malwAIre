from __future__ import annotations

import argparse
import sys

from .report import Sev, SEV_BY_NAME
from .scan import scan_path, VERSION


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="malwaire",
        description="static safety scan for downloaded model files and repositories")
    p.add_argument("path", help="model file or directory to scan")
    p.add_argument("--json", metavar="FILE", help="write the full report as json")
    p.add_argument("--fail-on", default="high",
                   choices=[s.name.lower() for s in Sev],
                   help="exit nonzero when a finding at or above this level exists (default high)")
    p.add_argument("--quiet", action="store_true", help="print only the verdict line")
    p.add_argument("--version", action="version", version=f"malwAIre {VERSION}")
    args = p.parse_args(argv)

    rep = scan_path(args.path)

    if args.json:
        with open(args.json, "w") as fh:
            fh.write(rep.to_json())

    _emit(rep, args.quiet)

    threshold = SEV_BY_NAME[args.fail_on]
    return 1 if rep.worst > Sev.INFO and rep.worst >= threshold else 0


def _emit(rep, quiet):
    if not quiet:
        for f in sorted(rep.findings, key=lambda x: (-x.sev, x.target)):
            if f.sev <= Sev.INFO:
                continue
            print(f"[{f.sev.name:8}] {f.rule:24} {f.target}")
            print(f"           {f.detail}")
        if rep.errors:
            print(f"\n{len(rep.errors)} file(s) could not be processed")

    summary = ", ".join(f"{k.lower()}={v}" for k, v in sorted(rep.counts().items())) or "nothing flagged"
    print(f"\nmalwAIre {rep.version}  scanned {rep.scanned} file(s)  "
          f"verdict {rep.worst.name}  ({summary})")


if __name__ == "__main__":
    sys.exit(main())
