# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Azure assessment entry point."""

from __future__ import annotations

import logging

from ..engine import ERROR, ERRORS, CallError, Finding, run_checks, select_checks
from . import checks_extended, checks_foundations, checks_services  # noqa: F401
from .client import AzureContext, HttpGetClient, endpoint_url

log = logging.getLogger("cloudreview")

def make_credential(auth: str, tenant_id: str | None):
    """Build an azure-identity credential. All options only request tokens, they
    never change anything in the tenant."""
    import azure.identity as ai
    kw = {"tenant_id": tenant_id} if tenant_id else {}
    if auth == "cli":
        return ai.AzureCliCredential(**kw)
    if auth == "device":
        return ai.DeviceCodeCredential(**kw)
    if auth == "browser":
        return ai.InteractiveBrowserCredential(**kw)
    if auth == "environment":
        return ai.EnvironmentCredential()
    if auth == "default":
        return ai.DefaultAzureCredential()
    raise ValueError(f"unknown azure auth method '{auth}'. Use cli, device, browser, environment or default.")


def list_subscriptions(http: HttpGetClient) -> list[dict]:
    """Every subscription visible to the signed in identity, across all pages."""
    listing = http.get(endpoint_url("subscriptions"), "subscriptions")
    subs = listing.get("value", [])
    nxt = listing.get("nextLink")
    while nxt:
        page = http.get(nxt, "subscriptions")
        subs.extend(page.get("value", []))
        nxt = page.get("nextLink")
    return subs


def _pick_subscriptions(all_subs, wanted, excluded, record=True):
    def match(s, keys):
        k = {x.lower() for x in keys}
        return s["subscriptionId"].lower() in k or s.get("displayName", "").lower() in k
    subs = [s for s in all_subs if s.get("state") in ("Enabled", "Warned", "PastDue", None)]
    if wanted:
        subs = [s for s in subs if match(s, wanted)]
        missing = [w for w in wanted if not any(match(s, [w]) for s in all_subs)]
        if missing and record:
            ERRORS.record(check_id="azure.setup", cloud="azure", scope="azure", kind="warning", code="SubscriptionNotVisible",
                          message=f"These subscriptions were not visible to the signed in identity: {', '.join(missing)}",
                          hint="Check the IDs or names, the tenant_id, and that the identity has Reader on them.")
    if excluded:
        subs = [s for s in subs if not match(s, excluded)]
    return subs


def run_azure(cfg: dict, benchmarks: set[str], http: HttpGetClient | None = None):
    checks = select_checks("azure", benchmarks, cfg)
    findings, scopes = [], []
    try:
        if http is None:
            http = HttpGetClient(make_credential(cfg.get("auth", "cli"), cfg.get("tenant_id") or None),
                                 allow_keyvault=bool(cfg.get("keyvault_items")))
        all_subs = list_subscriptions(http)
    except Exception as exc:
        log.debug("Setup failure detail", exc_info=exc)
        ce = exc if isinstance(exc, CallError) else CallError(f"{type(exc).__name__}. {exc}", code=type(exc).__name__)
        hint = ce.hint or "Sign in with az login (or the method set in auth) and check tenant_id."
        ERRORS.record(check_id="azure.setup", cloud="azure", scope=cfg.get("tenant_id") or "azure",
                      call=ce.call or "subscriptions", code=ce.code, http_status=ce.http_status,
                      request_id=ce.request_id, message=f"Could not sign in or list subscriptions. {ce}", hint=hint)
        return [Finding("azure.setup", ERROR, "azure", "", "", f"Could not sign in or list subscriptions. {ce} Hint: {hint}")], scopes, checks

    tenant = cfg.get("tenant_id")
    if tenant:
        all_subs = [s for s in all_subs if s.get("tenantId", tenant).lower() == tenant.lower()]
    subs = _pick_subscriptions(all_subs, cfg.get("subscriptions") or [], cfg.get("exclude_subscriptions") or [])
    if not subs:
        ERRORS.record(check_id="azure.setup", cloud="azure", scope="azure", code="NoSubscriptions",
                      message="No subscriptions in scope after filtering.",
                      hint="Check subscriptions, exclude_subscriptions and tenant_id in scope.toml.")
        return findings, scopes, checks

    seen_tenants = set()
    for s in subs:
        sid, name = s["subscriptionId"], s.get("displayName", s["subscriptionId"])
        log.info("Azure subscription %s (%s)", name, sid)
        ctx = AzureContext(http, sid, name, cfg.get("resource_groups"), cfg.get("locations"))
        tid = s.get("tenantId", "")
        ctx.is_first_in_tenant = tid not in seen_tenants
        seen_tenants.add(tid)
        findings.extend(run_checks(ctx, checks, sid))
        scopes.append({"cloud": "azure", "id": sid, "label": name, "tenant": tid,
                       "resource_groups": cfg.get("resource_groups") or [], "locations": cfg.get("locations") or []})
    return findings, scopes, checks
