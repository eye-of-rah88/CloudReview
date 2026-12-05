# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Azure and Entra side of the per check harness, built on recorded responses.

Responses are plain JSON, keyed by the endpoint key the check declares (see
ENDPOINTS in cloudreview/azure/client.py), so a case reads like the API call it
stands in for. Nothing reaches real Azure or Microsoft Graph.

Response values

* a list            becomes {"value": [...]}, a page of results
* an object         is returned as it is, for single object endpoints
* {"__status__": 403, "code": "AuthorizationFailed"}
                    fails the call the way the real client does (401 and 403
                    raise AccessProblem with a hint, 404 means not found)

A key may end in @<name> to answer only for one parent resource. For example
"blob_service@sa1" answers the blob service read for storage account sa1, and
"blob_service" answers it for every account that has no entry of its own.
"""

from __future__ import annotations

import copy
import fnmatch
import urllib.parse

from cloudreview.azure.client import (ENDPOINTS, AzureContext, HttpGetClient, ReadOnlyViolation, azure_hint,
                                      endpoint_url)
from cloudreview.engine import AccessProblem, CallError
from cloudreview.entra import EntraContext

from .core import CheckResult, get_check, run_single

SUB = "00000000-0000-0000-0000-000000000001"
SUB_NAME = "Prod"
TENANT = "11111111-1111-1111-1111-111111111111"
RG = f"/subscriptions/{SUB}/resourceGroups/rg1"


def resource_id(provider_type: str, name: str, rg: str = RG) -> str:
    """resource_id("Microsoft.Storage/storageAccounts", "sa1")"""
    return f"{rg}/providers/{provider_type}/{name}"


class RecordedHttp(HttpGetClient):
    """Answers GETs from recorded responses instead of the network. Keeps the real
    client's host allowlist, and records each (endpoint key, URL) it was asked for."""

    def __init__(self, responses: dict | None = None, allow_keyvault: bool = False):
        super().__init__(credential=None, allow_keyvault=allow_keyvault)
        self.responses = copy.deepcopy(responses or {})
        self.calls: list[tuple[str, str]] = []
        self._deny: list[tuple[str, int, str]] = []

    def deny(self, *patterns: str, status: int = 403, code: str = "AuthorizationFailed") -> "RecordedHttp":
        """Fail matching endpoint keys (wildcards allowed, so "*" fails everything)."""
        self._deny.extend((p, status, code) for p in patterns)
        return self

    def _lookup(self, key: str, path: str):
        for k, v in self.responses.items():
            if "@" in k:
                base, name = k.split("@", 1)
                if base == key and (f"/{name}/" in path or path.endswith(f"/{name}")):
                    return v
        return self.responses.get(key, {})

    def get(self, url: str, key: str = "") -> dict:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or not self._allowed(parsed.netloc):
            raise ReadOnlyViolation(f"refused request to non allowlisted host {parsed.netloc}")
        self.calls.append((key, url))
        for pattern, status, code in self._deny:
            if fnmatch.fnmatchcase(key, pattern):
                return self._fail(parsed, key, status, code)
        value = self._lookup(key, parsed.path)
        if isinstance(value, dict) and "__status__" in value:
            return self._fail(parsed, key, value["__status__"], value.get("code", ""))
        if isinstance(value, list):
            return {"value": copy.deepcopy(value)}
        return copy.deepcopy(value)

    def _fail(self, parsed, key, status, code):
        if status == 404:
            return {"__not_found__": True}
        cls = AccessProblem if status in (401, 403) else CallError
        raise cls(f"GET {parsed.path} returned HTTP {status}. {code}.", call=key, code=code or f"HTTP{status}",
                  http_status=status, request_id="harness-request-id",
                  hint=azure_hint(status, code, key, parsed.netloc))


def _check_calls(check, http: RecordedHttp, result: CheckResult):
    result.assert_no_guard_trips()
    for key, url in result.calls:
        assert key in check.calls, f"{check.id} asked for {key}, which it did not declare"
        assert url.startswith(("https://management.azure.com/", "https://graph.microsoft.com/v1.0/"))  \
            or ".vault.azure.net/" in url, url
        base, path, ver, _ = ENDPOINTS[key]
        if ver:
            assert f"api-version={ver}" in url, f"{key} sent without its api-version: {url}"


def run_azure_check(check_id: str, responses: dict | None = None, *, http: RecordedHttp | None = None,
                    resource_groups=None, locations=None, first_in_tenant: bool = True) -> CheckResult:
    check = get_check(check_id)
    assert check.cloud == "azure", f"{check_id} is not an Azure check"
    http = http or RecordedHttp(responses, allow_keyvault=bool(check.opt_in == "keyvault_items"))
    ctx = AzureContext(http, SUB, SUB_NAME, resource_groups, locations)
    ctx.is_first_in_tenant = first_in_tenant
    result = run_single(check_id, ctx, SUB, http.calls)
    _check_calls(check, http, result)
    return result


def run_entra_check(check_id: str, responses: dict | None = None, *, http: RecordedHttp | None = None,
                    org: dict | None = None, options: dict | None = None) -> CheckResult:
    check = get_check(check_id)
    assert check.cloud == "entra", f"{check_id} is not an Entra check"
    http = http or RecordedHttp(responses)
    org = org or {"id": TENANT, "displayName": "Contoso", "onPremisesSyncEnabled": False}
    ctx = EntraContext(http, TENANT, org.get("displayName", TENANT), org, options or {})
    result = run_single(check_id, ctx, TENANT, http.calls)
    _check_calls(check, http, result)
    return result


__all__ = ["RecordedHttp", "run_azure_check", "run_entra_check", "resource_id", "endpoint_url", "SUB", "TENANT", "RG"]
