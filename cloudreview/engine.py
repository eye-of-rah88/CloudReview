# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Check registry and runner.

Every check is a plain Python function registered with the @check decorator.
The decorator records the metadata that drives the reports and the generated
documentation, including the exact list of read only API calls the check is
allowed to make. The cloud contexts refuse any call that a check has not
declared, so the documentation and the behaviour cannot drift apart.
"""

from __future__ import annotations

import logging
import time
import traceback
from dataclasses import dataclass
from typing import Callable

log = logging.getLogger("cloudreview")

PASS = "PASS"
FAIL = "FAIL"
MANUAL = "MANUAL"
ERROR = "ERROR"
INFO = "INFO"

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass
class Check:
    id: str
    cloud: str
    service: str
    title: str
    severity: str
    benchmarks: list  # list of (benchmark_key, recommendation_ref or None)
    calls: list  # AWS "service:Operation" or Azure endpoint keys
    rationale: str
    remediation: str
    func: Callable
    manual: bool = False
    opt_in: str = ""   # name of the scope setting that must be true before this check runs
    origin: str = "code"


@dataclass
class Finding:
    check_id: str
    status: str
    scope: str  # AWS account id or Azure subscription id or tenant
    region: str
    resource: str
    detail: str
    exception: dict | None = None  # set by an exceptions file: id, reason, owner, expires

    def as_dict(self):
        return self.__dict__.copy()


REGISTRY: dict[str, Check] = {}


def check(*, id, cloud, service, title, severity, benchmarks, calls,
          rationale="", remediation="", manual=False, opt_in=""):
    if severity not in SEVERITIES:
        raise ValueError(f"bad severity for {id}")

    def wrap(func):
        if id in REGISTRY:
            raise ValueError(f"duplicate check id {id}")
        REGISTRY[id] = Check(id=id, cloud=cloud, service=service, title=title,
                             severity=severity, benchmarks=list(benchmarks),
                             calls=list(calls), rationale=rationale,
                             remediation=remediation, func=func, manual=manual, opt_in=opt_in)
        return func
    return wrap


class UndeclaredCall(Exception):
    """Raised when a check tries an API call it did not declare."""


class CallError(Exception):
    """A cloud API call failed. Carries the details needed to work out why.
    Never holds credentials, tokens or request headers."""

    def __init__(self, message, *, call="", region="", code="", http_status=None,
                 request_id="", hint=""):
        super().__init__(message)
        self.call = call
        self.region = region
        self.code = code
        self.http_status = http_status
        self.request_id = request_id
        self.hint = hint


class AccessProblem(CallError):
    """The cloud refused a read call, usually a missing permission."""


class ErrorLog:
    """Collects every problem seen during a run for errors.json and the report."""

    def __init__(self):
        self.items: list[dict] = []

    def reset(self):
        self.items = []

    def record(self, *, check_id, cloud, scope, region="", call="", code="", http_status=None,
               request_id="", message="", hint="", kind="error"):
        item = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kind": kind,
                "check_id": check_id, "cloud": cloud, "scope": scope, "region": region,
                "call": call, "code": code, "http_status": http_status, "request_id": request_id,
                "message": message, "hint": hint}
        self.items.append(item)
        emit = log.error if kind == "error" else log.warning
        emit("%s scope=%s region=%s call=%s code=%s status=%s request_id=%s | %s%s",
             check_id, scope, region or "-", call or "-", code or "-",
             http_status or "-", request_id or "-", message, f" | Hint: {hint}" if hint else "")
        return item


ERRORS = ErrorLog()


def warn_handled(ctx, exc: "CallError"):
    """Log a call failure that a check handled itself (it reports MANUAL instead of ERROR)."""
    c = ctx.current_check
    ERRORS.record(check_id=c.id if c else "-", cloud=c.cloud if c else "-", scope=getattr(ctx, "scope_label", "-"),
                  region=exc.region, call=exc.call, code=exc.code, http_status=exc.http_status,
                  request_id=exc.request_id, message=str(exc), hint=exc.hint, kind="warning")



def select_checks(cloud: str, selected_benchmarks: set[str], options: dict | None = None) -> list[Check]:
    """Checks for one cloud in the selected benchmarks. Opt in checks are left out unless their
    setting is true in options, so their API calls are not even allowlisted."""
    options = options or {}
    out = []
    for c in REGISTRY.values():
        if c.cloud != cloud:
            continue
        if c.opt_in and not options.get(c.opt_in):
            continue
        if any(b in selected_benchmarks for b, _ in c.benchmarks):
            out.append(c)
    return sorted(out, key=lambda c: c.id)


def run_checks(ctx, checks: list[Check], scope_label: str) -> list[Finding]:
    """Run each check against a context. One failing check never stops the run.
    Every failure is logged with the check, scope, region, API call, error code,
    request ID and a hint, and is also kept in ERRORS for errors.json."""
    findings: list[Finding] = []
    ctx.scope_label = scope_label
    for c in checks:
        ctx.current_check = c
        t0 = time.time()
        log.debug("START %s scope=%s", c.id, scope_label)
        before = len(findings)
        try:
            results = c.func(ctx) or []
            for r in results:
                findings.append(Finding(check_id=c.id, status=r[0], scope=scope_label,
                                        region=r[1], resource=r[2], detail=r[3]))
        except CallError as exc:
            item = ERRORS.record(check_id=c.id, cloud=c.cloud, scope=scope_label, region=exc.region,
                                 call=exc.call, code=exc.code, http_status=exc.http_status,
                                 request_id=exc.request_id, message=str(exc), hint=exc.hint)
            findings.append(Finding(c.id, ERROR, scope_label, exc.region, "", _detail(item)))
        except UndeclaredCall as exc:
            item = ERRORS.record(check_id=c.id, cloud=c.cloud, scope=scope_label, call=str(exc),
                                 code="UndeclaredCall", message=f"Blocked undeclared call {exc}",
                                 hint="This is a bug in the check. Please report it with run.log.")
            findings.append(Finding(c.id, ERROR, scope_label, "", "", _detail(item)))
        except Exception as exc:  # keep going, record the error with a traceback in run.log
            log.debug("Traceback for %s\n%s", c.id, traceback.format_exc())
            item = ERRORS.record(check_id=c.id, cloud=c.cloud, scope=scope_label,
                                 code=type(exc).__name__, message=str(exc),
                                 hint="Unexpected error. The full traceback is in run.log.")
            findings.append(Finding(c.id, ERROR, scope_label, "", "", _detail(item)))
        finally:
            ctx.current_check = None
        mine = findings[before:]
        counts = {s: sum(1 for f in mine if f.status == s) for s in (PASS, FAIL, MANUAL, ERROR)}
        log.info("  %-50s %s pass %s fail %s manual %s error (%.1fs)", c.id, counts[PASS], counts[FAIL],
                 counts[MANUAL], counts[ERROR], time.time() - t0)
    return findings


def _detail(item):
    parts = [item["message"]]
    if item["hint"]:
        parts.append(f"Hint: {item['hint']}")
    return " ".join(parts)
