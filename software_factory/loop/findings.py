"""Findings another tool wrote as JSON, read as collector results.

The analytics module (`aif-insights weekly`) writes the week's recurring agent
struggles to a `findings.json`: a list of `{name, verdict, evidence}`, the
collector shape. It does not import the factory, and the factory does not
import it; this file is the hand-over. Point `observe.collectors` at it:

    observe:
      provider: "null"
      collectors: software_factory.loop.findings:collectors
    data:
      provider: dict      # collectors only run with a data adapter; this one reads none

and name the file in `FACTORY_FINDINGS` (several paths separated by `:`).
`factory observe` then files one issue per finding, or recognises the issue it
filed before (the evidence's `fingerprint_on` names what identifies it), and
`--apply` is still what makes it file anything. A finding whose evidence sets
`note_when_open` also gets a comment on its open issue each time it recurs, so
a weekly struggle that keeps coming back shows on its issue week by week.

A missing file reports nothing: the tool may not have run yet. A file that
exists but is not in the collector shape raises, so `run_verify` reports it as
a failed check instead of quietly dropping it.
"""
from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path

from software_factory.loop.collectors import CheckResult, CheckVerdict

ENV = "FACTORY_FINDINGS"


class FindingsFile:
    """A collector that returns the findings stored in one JSON file."""

    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser()
        self.name = f"findings:{self.path.name}"

    def scan(self, data=None) -> list[CheckResult]:
        if not self.path.is_file():
            return []
        items = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(items, list):
            raise ValueError(f"{self.path}: expected a list of findings")
        out = []
        for i, item in enumerate(items):
            if not isinstance(item, Mapping) or not isinstance(item.get("name"), str):
                raise ValueError(f"{self.path}: finding {i} has no name")
            try:
                verdict = CheckVerdict(str(item.get("verdict", "")).upper())
            except ValueError:
                raise ValueError(f"{self.path}: finding {i} has verdict {item.get('verdict')!r}") from None
            evidence = item.get("evidence")
            evidence = {} if evidence is None else evidence
            if not isinstance(evidence, Mapping):
                raise ValueError(f"{self.path}: finding {i} evidence is not a mapping")
            if isinstance(evidence.get("fingerprint_on"), list):
                evidence = {**evidence, "fingerprint_on": tuple(evidence["fingerprint_on"])}
            out.append(CheckResult(item["name"], verdict, dict(evidence)))
        return out


def collectors(environ: Mapping[str, str] = os.environ) -> list[FindingsFile]:
    """One collector per path in `FACTORY_FINDINGS`; none when it is unset."""
    return [FindingsFile(p) for p in environ.get(ENV, "").split(os.pathsep) if p.strip()]
