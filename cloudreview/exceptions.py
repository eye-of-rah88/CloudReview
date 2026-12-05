# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Exceptions file for accepted risks.

An exceptions file is a TOML file with one [[exception]] table per accepted risk:

    [[exception]]
    id = "EX-001"                                  # optional, defaults to EX-<position>
    check = "aws.s3.block_public_access"           # check id, wildcards allowed
    scope = "123456789012"                         # account, subscription or tenant id (default "*")
    region = "eu-west-2"                           # default "*"
    resource = "s3://public-website-*"             # as shown in the report (default "*")
    reason = "Static public website, agreed with the client on 2 December 2026"
    owner = "Head of Platform"
    expires = 2027-06-30                           # last day the exception applies

Matching uses shell style wildcards (* and ?) and ignores case, because Azure resource ids
vary in case. Only FAIL results
are excepted. An excepted result keeps its FAIL status and gains an "exception" entry,
so it stays visible in every output. An expired exception is not applied, and the
report lists it so it can be renewed or removed.
"""

from __future__ import annotations

import hashlib
import tomllib
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path

REQUIRED = ("check", "reason", "owner", "expires")
MATCHERS = ("check", "scope", "region", "resource")
ALLOWED = set(REQUIRED) | set(MATCHERS) | {"id"}
SOON_DAYS = 30


class ExceptionsError(Exception):
    """The exceptions file could not be read or has a mistake in it."""


@dataclass
class Rule:
    id: str
    check: str
    scope: str
    region: str
    resource: str
    reason: str
    owner: str
    expires: date
    matched: int = field(default=0, compare=False)
    expired_matches: int = field(default=0, compare=False)

    def is_expired(self, today: date) -> bool:
        return today > self.expires

    def matches(self, check_id: str, scope: str, region: str, resource: str) -> bool:
        return all(fnmatchcase(str(v or "").lower(), p.lower()) for v, p in
                   ((check_id, self.check), (scope, self.scope), (region, self.region), (resource, self.resource)))

    def marker(self) -> dict:
        return {"id": self.id, "reason": self.reason, "owner": self.owner, "expires": self.expires.isoformat()}

    def state(self, today: date) -> str:
        if self.is_expired(today):
            return "expired"
        if (self.expires - today).days <= SOON_DAYS:
            return "expires soon"
        return "active"


def today_utc() -> date:
    return datetime.now(timezone.utc).date()


def _as_date(value, where):
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            pass
    raise ExceptionsError(f"{where}: expires must be a date such as 2027-06-30, not {value!r}")


def parse(text: str, source: str = "exceptions file") -> list[Rule]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ExceptionsError(f"{source} is not valid TOML. {exc}") from None
    unknown_top = set(data) - {"exception"}
    if unknown_top:
        raise ExceptionsError(f"{source}: unexpected section(s) {', '.join(sorted(unknown_top))}. "
                              "Each exception goes in its own [[exception]] table.")
    entries = data.get("exception", [])
    if not isinstance(entries, list):
        raise ExceptionsError(f"{source}: write each exception as [[exception]], with two pairs of brackets.")
    rules, seen = [], set()
    for n, e in enumerate(entries, 1):
        where = f"{source}, exception {n}"
        unknown = set(e) - ALLOWED
        if unknown:
            raise ExceptionsError(f"{where}: unknown field(s) {', '.join(sorted(unknown))}. "
                                  f"Allowed fields are {', '.join(sorted(ALLOWED))}.")
        missing = [k for k in REQUIRED if not str(e.get(k, "")).strip()]
        if missing:
            raise ExceptionsError(f"{where}: missing {', '.join(missing)}. Every exception needs a check, "
                                  "a reason, an owner and an expiry date.")
        for k in MATCHERS + ("id", "reason", "owner"):
            if k in e and not isinstance(e[k], str):
                raise ExceptionsError(f"{where}: {k} must be text in double quotes.")
        rid = e.get("id", "").strip() or f"EX-{n:03d}"
        if rid in seen:
            raise ExceptionsError(f"{where}: the id {rid} is used more than once.")
        seen.add(rid)
        rule = Rule(id=rid, check=e["check"].strip(), scope=e.get("scope", "*").strip() or "*",
                    region=e.get("region", "*").strip() or "*", resource=e.get("resource", "*").strip() or "*",
                    reason=e["reason"].strip(), owner=e["owner"].strip(), expires=_as_date(e["expires"], where))
        if all(getattr(rule, k) == "*" for k in MATCHERS):
            raise ExceptionsError(f"{where} ({rid}) matches every finding. Narrow it by check, scope, region "
                                  "or resource.")
        rules.append(rule)
    return rules


def load(path: Path) -> list[Rule]:
    path = Path(path)
    if not path.exists():
        raise ExceptionsError(f"Exceptions file {path} not found.")
    return parse(path.read_text(encoding="utf-8"), str(path))


def file_info(path: Path) -> dict:
    raw = Path(path).read_bytes()
    return {"file": Path(path).name, "sha256": hashlib.sha256(raw).hexdigest()}


def find(rules: list[Rule], check_id, scope, region, resource, today: date) -> tuple[Rule | None, Rule | None]:
    """The first live rule that matches, and the first expired rule that would have matched."""
    live = expired = None
    for r in rules:
        if r.matches(check_id, scope, region, resource):
            if r.is_expired(today):
                expired = expired or r
            else:
                live = r
                break
    return live, expired


def apply(findings, rules: list[Rule], today: date | None = None) -> None:
    """Mark FAIL findings (Finding objects or dicts) that an active rule matches. Clears old marks."""
    today = today or today_utc()
    for r in rules:
        r.matched = r.expired_matches = 0
    for f in findings:
        get = f.get if isinstance(f, dict) else (lambda k, f=f: getattr(f, k))
        mark = None
        if get("status") == "FAIL" and rules:
            live, expired = find(rules, get("check_id"), get("scope"), get("region"), get("resource"), today)
            if live:
                live.matched += 1
                mark = live.marker()
            elif expired:
                expired.expired_matches += 1
        if isinstance(f, dict):
            f["exception"] = mark
        else:
            f.exception = mark


def summary(rules: list[Rule], today: date | None = None) -> list[dict]:
    """One row per rule for findings.json and the report."""
    today = today or today_utc()
    return [{"id": r.id, "check": r.check, "scope": r.scope, "region": r.region, "resource": r.resource,
             "reason": r.reason, "owner": r.owner, "expires": r.expires.isoformat(), "state": r.state(today),
             "matched": r.matched, "expired_matches": r.expired_matches} for r in rules]
