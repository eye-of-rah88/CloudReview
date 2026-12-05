# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""The case registry: AWS cases written in Python, Azure and Entra cases in JSON."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from cloudreview.engine import FAIL, PASS

RECORDED = Path(__file__).parent / "recorded"
KINDS = ("pass", "fail", "error")
DEFAULT_EXPECT = {"pass": PASS, "fail": FAIL}


@dataclass
class Case:
    check_id: str
    kind: str
    expect: object
    name: str = ""
    seed: Callable | None = None           # AWS: seeds moto
    responses: dict = field(default_factory=dict)   # Azure and Entra: recorded responses
    options: dict = field(default_factory=dict)     # extra arguments for the cloud runner
    source: str = ""

    @property
    def cloud(self) -> str:
        return self.check_id.split(".", 1)[0]

    @property
    def test_id(self) -> str:
        return f"{self.check_id}-{self.kind}" + (f"-{self.name.replace(' ', '_')}" if self.name else "")


AWS_CASES: list[Case] = []


def case(check_id: str, kind: str, expect=None, name: str = ""):
    """Register an AWS case. See aws_cases.py."""
    assert kind in KINDS, kind

    def wrap(fn):
        AWS_CASES.append(Case(check_id, kind, expect if expect is not None else DEFAULT_EXPECT[kind], name,
                              seed=fn, source=f"aws_cases.py:{fn.__code__.co_firstlineno}"))
        return fn
    return wrap


def load_recorded(cloud: str) -> list[Case]:
    """Read tests/checks/recorded/<cloud>/*.json. One file per check:

    {
      "check": "azure.storage.secure_transfer",
      "shared": {<responses every case starts from>},
      "cases": [
        {"kind": "pass", "name": "optional", "responses": {...}, "expect": "PASS"},
        {"kind": "fail", "responses": {...}, "expect": {"sa2": "FAIL"}}
      ]
    }

    A case's responses are laid over the shared ones key by key. expect defaults to
    PASS for a pass case and FAIL for a fail case. "options" passes extra keyword
    arguments to the runner (for example {"org": {...}} for Entra).
    """
    out = []
    for path in sorted((RECORDED / cloud).glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        shared = doc.get("shared", {})
        for i, c in enumerate(doc["cases"]):
            kind = c["kind"]
            assert kind in KINDS, f"{path.name} case {i}: kind must be one of {KINDS}"
            out.append(Case(doc["check"], kind, c.get("expect", DEFAULT_EXPECT.get(kind)), c.get("name", ""),
                            responses={**shared, **c.get("responses", {})}, options=c.get("options", {}),
                            source=f"recorded/{cloud}/{path.name}"))
    return out


def all_cases() -> list[Case]:
    from . import aws_cases  # noqa: F401  (registers the AWS cases)
    return AWS_CASES + load_recorded("azure") + load_recorded("entra")
