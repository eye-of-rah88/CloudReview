# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Run one check on its own and look at what it did.

Every cloud harness ends up here. A check is run through the real engine
(run_checks) against a context the harness built, so the declared call guard,
the error handling and the hints are the same as in a real assessment. The
result records the findings, the problems logged in ERRORS and every API call
the check made, so a test can assert on all three.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cloudreview.engine import ERROR, ERRORS, FAIL, INFO, MANUAL, PASS, REGISTRY, run_checks

STATUSES = (PASS, FAIL, MANUAL, ERROR, INFO)

# Error codes that mean the check itself broke rather than the cloud refusing a call.
GUARD_CODES = {"UndeclaredCall", "ReadOnlyViolation"}


@dataclass
class CheckResult:
    check_id: str
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)   # ERRORS items logged while the check ran
    calls: list = field(default_factory=list)    # what the check asked the cloud for

    @property
    def statuses(self) -> set[str]:
        return {f.status for f in self.findings}

    def by_resource(self) -> dict[str, str]:
        return {f.resource: f.status for f in self.findings}

    def describe(self) -> str:
        lines = [f"{self.check_id}:"]
        lines += [f"  {f.status:<6} {f.region:<12} {f.resource} | {f.detail}" for f in self.findings] or ["  (no findings)"]
        lines += [f"  logged {e['kind']} {e['code']} {e['call']} | {e['message']}" for e in self.errors]
        lines += [f"  call {c}" for c in self.calls]
        return "\n".join(lines)

    # Assertions ------------------------------------------------------------------
    def expect(self, expected) -> "CheckResult":
        """expected is a status ("PASS") that every finding must have, or a dict of
        resource -> status. A resource key may be a substring of the reported resource."""
        assert self.findings, f"no findings\n{self.describe()}"
        if isinstance(expected, str):
            assert self.statuses == {expected}, f"expected only {expected}\n{self.describe()}"
            return self
        got = self.by_resource()
        for want_res, want_status in expected.items():
            matches = [r for r in got if r == want_res] or [r for r in got if want_res in r]
            assert matches, f"no finding for resource {want_res}\n{self.describe()}"
            for r in matches:
                assert got[r] == want_status, f"{r}: expected {want_status}, got {got[r]}\n{self.describe()}"
        return self

    def assert_no_guard_trips(self) -> "CheckResult":
        tripped = [e for e in self.errors if e["code"] in GUARD_CODES]
        assert not tripped, f"read only guard tripped\n{self.describe()}"
        return self

    def assert_no_crash(self, allowed_codes=()) -> "CheckResult":
        """Every ERROR must come from a cloud call (CallError), not from a bug in the check."""
        crashes = [e for e in self.errors if e["kind"] == "error" and not e["call"]
                   and e["code"] not in allowed_codes]
        assert not crashes, f"check raised an unexpected exception\n{self.describe()}"
        return self


def get_check(check_id: str):
    assert check_id in REGISTRY, f"unknown check {check_id}"
    return REGISTRY[check_id]


def run_single(check_id: str, ctx, scope: str, calls: list) -> CheckResult:
    """Run one check through the engine. calls is the list the harness's fake or spy
    appends to, so the result shows only what this check asked for."""
    check = get_check(check_id)
    before_err, before_calls = len(ERRORS.items), len(calls)
    findings = run_checks(ctx, [check], scope)
    return CheckResult(check_id, findings, ERRORS.items[before_err:], calls[before_calls:])
