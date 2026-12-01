# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Entra ID tenant review. Off by default, turned on with --entra or [entra] enabled = true.

It reads tenant settings from Microsoft Graph v1.0 with GET requests only, once per
tenant, using the same sign in as the Azure review. It never reads mail, files,
secrets or sign in logs.
"""

from __future__ import annotations

import logging

from ..azure.client import AzureContext, HttpGetClient, endpoint_url
from ..engine import ERROR, ERRORS, CallError, Finding, REGISTRY, run_checks
from . import checks_entra  # noqa: F401

log = logging.getLogger("cloudreview")


class EntraContext(AzureContext):
    """Same declared call guard as Azure, with no subscription and no resource filters."""

    def __init__(self, http, tenant_id, tenant_name, org=None, options=None):
        super().__init__(http, "", tenant_name)
        self.tenant_id = tenant_id
        self.org = org or {}
        self.options = options or {}

    def in_scope(self, resource):
        return True

    def list(self, key, scoped=False, **fmt):
        return super().list(key, scoped=False, **fmt)


def entra_checks(benchmarks: set[str]):
    wanted = set(benchmarks) | {"entra-review"}
    return sorted((c for c in REGISTRY.values() if c.cloud == "entra" and any(b in wanted for b, _ in c.benchmarks)),
                  key=lambda c: c.id)


def run_entra(cfg: dict, benchmarks: set[str], http: HttpGetClient | None = None, azure_cfg: dict | None = None):
    azure_cfg = azure_cfg or {}
    checks = entra_checks(benchmarks)
    findings, scopes = [], []
    tenant = cfg.get("tenant_id") or azure_cfg.get("tenant_id") or None
    try:
        if http is None:
            from ..azure import make_credential
            http = HttpGetClient(make_credential(cfg.get("auth") or azure_cfg.get("auth", "cli"), tenant))
        org = (http.get(endpoint_url("graph_organization"), "graph_organization").get("value") or [{}])[0]
    except Exception as exc:
        log.debug("Setup failure detail", exc_info=exc)
        ce = exc if isinstance(exc, CallError) else CallError(f"{type(exc).__name__}. {exc}", code=type(exc).__name__)
        hint = ce.hint or "Sign in with az login --tenant <tenant-id> and check the account can read the directory."
        ERRORS.record(check_id="entra.setup", cloud="entra", scope=tenant or "entra", call=ce.call or "graph_organization",
                      code=ce.code, http_status=ce.http_status, request_id=ce.request_id,
                      message=f"Could not read the tenant from Microsoft Graph. {ce}", hint=hint)
        return [Finding("entra.setup", ERROR, tenant or "entra", "", "", f"Could not read the tenant. {ce} Hint: {hint}")], scopes, checks
    tid = org.get("id") or tenant or "tenant"
    name = org.get("displayName") or tid
    log.info("Entra ID tenant %s (%s)", name, tid)
    ctx = EntraContext(http, tid, name, org, cfg)
    findings.extend(run_checks(ctx, checks, tid))
    scopes.append({"cloud": "entra", "id": tid, "label": name, "hybrid": bool(org.get("onPremisesSyncEnabled"))})
    return findings, scopes, checks
