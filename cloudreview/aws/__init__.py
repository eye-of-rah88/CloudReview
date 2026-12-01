# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""AWS assessment entry point."""

from __future__ import annotations

import logging

from ..engine import ERROR, ERRORS, Finding, run_checks, select_checks
from . import checks_database, checks_extended, checks_iam, checks_logging, checks_network_compute, checks_storage  # noqa: F401
from .context import (AwsContext, to_call_error, assume_role_session, build_allowlist, caller_account,
                      enabled_regions, session_for_profile)

log = logging.getLogger("cloudreview")


def _targets(cfg, allowed):
    """Yield (label, session) for every AWS account in scope."""
    profiles = cfg.get("profiles") or [None]
    role = cfg.get("assume_role_name")
    accounts = [str(a) for a in cfg.get("account_ids", [])]
    if role and accounts:
        base = session_for_profile(profiles[0], allowed)
        for acct in accounts:
            yield acct, (lambda a=acct: assume_role_session(base, a, role, allowed, cfg.get("external_id") or None))
    else:
        for p in profiles:
            yield (p or "default credentials"), (lambda p=p: session_for_profile(p, allowed))


def _setup_error(findings, scope, call, exc, what):
    from botocore.exceptions import ProfileNotFound
    if isinstance(exc, ProfileNotFound):
        code, msg, hint, req, status = "ProfileNotFound", str(exc), "Check the profile name in scope.toml against ~/.aws/config.", "", None
    else:
        ce = to_call_error(exc, call, None)
        code, msg, hint, req, status = ce.code, str(ce), ce.hint, ce.request_id, ce.http_status
    log.debug("Setup failure detail", exc_info=exc)
    item = ERRORS.record(check_id="aws.setup", cloud="aws", scope=scope, call=call, code=code,
                         http_status=status, request_id=req, message=f"{what}. {msg}", hint=hint)
    findings.append(Finding("aws.setup", ERROR, scope, "", "", f"{item['message']} Hint: {hint}" if hint else item["message"]))


def run_aws(cfg: dict, benchmarks: set[str]):
    checks = select_checks("aws", benchmarks, cfg)
    allowed = build_allowlist(checks)
    findings, scopes = [], []
    wanted_accounts = {str(a) for a in cfg.get("account_ids", [])}
    for label, make in _targets(cfg, allowed):
        try:
            session = make()
            account = caller_account(session)
        except Exception as exc:
            assumed = bool(cfg.get("assume_role_name") and cfg.get("account_ids"))
            _setup_error(findings, label, "sts:AssumeRole" if assumed else "sts:GetCallerIdentity", exc,
                         f"Could not assume role {cfg.get('assume_role_name')}" if assumed else "Could not sign in to AWS")
            continue
        if wanted_accounts and account not in wanted_accounts:
            ERRORS.record(check_id="aws.setup", cloud="aws", scope=label, kind="warning", code="AccountNotInScope",
                          message=f"Profile {label} resolves to account {account}, which is not in account_ids. Skipped.",
                          hint="Add the account to account_ids or use the right profile.")
            continue
        try:
            all_regions = enabled_regions(session)
        except Exception as exc:
            _setup_error(findings, account, "ec2:DescribeRegions", exc, "Could not list enabled regions")
            continue
        wanted = cfg.get("regions") or all_regions
        excluded = set(cfg.get("exclude_regions") or [])
        regions = [r for r in wanted if r in all_regions and r not in excluded]
        skipped = [r for r in wanted if r not in all_regions]
        if skipped:
            ERRORS.record(check_id="aws.setup", cloud="aws", scope=account, kind="warning", code="RegionNotEnabled",
                          message=f"Regions not enabled for the account and skipped: {', '.join(skipped)}",
                          hint="Check the region names in scope.toml, or enable the regions in the account.")
        if not regions:
            log.error("AWS %s: no regions left to assess after applying the region filter", account)
            continue
        log.info("AWS account %s, %d region(s): %s", account, len(regions), ", ".join(regions))
        ctx = AwsContext(session, account, regions, cfg.get("generate_credential_report", True))
        findings.extend(run_checks(ctx, checks, account))
        scopes.append({"cloud": "aws", "id": account, "label": label, "regions": regions})
    return findings, scopes, checks
