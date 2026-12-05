# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Pre-flight permissions check. AWS runs against moto, Azure and Entra against canned responses."""

import json
import os
import re

import pytest

from cloudreview.azure.client import HttpGetClient
from cloudreview.benchmarks import resolve_selection
from cloudreview.engine import AccessProblem, CallError, REGISTRY, select_checks
from cloudreview.preflight import (MISSING, OK, UNVERIFIED, ERROR, aws_preflight, azure_preflight, blocking,
                                   entra_preflight, merge, placeholder_resource_id, report_lines)

moto = pytest.importorskip("moto")

os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "eu-west-2")

from cloudreview.aws.context import AwsContext  # noqa: E402
from cloudreview.cli import main  # noqa: E402

REGION = "eu-west-2"
SUB = "00000000-0000-0000-0000-000000000001"
TENANT = "11111111-1111-1111-1111-111111111111"


def by_perm(probes):
    return {p.permission: p for p in probes}


# AWS -------------------------------------------------------------------------------------------

def aws_run(cfg=None):
    cfg = cfg or {"regions": [REGION]}
    checks = select_checks("aws", resolve_selection(["all"], ["aws"]), cfg)
    return merge(aws_preflight(cfg, checks)), checks


@pytest.fixture
def aws():
    with moto.mock_aws():
        import boto3
        boto3.client("s3", region_name=REGION).create_bucket(
            Bucket="client-bucket", CreateBucketConfiguration={"LocationConstraint": REGION})
        yield


@pytest.fixture
def recorded_calls(monkeypatch):
    seen = []
    real = AwsContext.call

    def spy(self, service, op, region=None, **kw):
        seen.append((f"{service}:{op}", kw))
        return real(self, service, op, region, **kw)
    monkeypatch.setattr(AwsContext, "call", spy)
    return seen


def test_aws_all_allowed_in_moto(aws, recorded_calls):
    probes, checks = aws_run()
    assert not blocking(probes), [p for p in probes if p.status in (MISSING, ERROR)]
    perms = by_perm(probes)
    assert perms["s3:ListAllMyBuckets"].status == OK
    assert perms["iam:ListUsers"].status == OK
    # Bucket level calls use a real bucket from the account, never a guessed name.
    assert ("s3:GetBucketPolicy", {"Bucket": "client-bucket"}) in recorded_calls
    # Every permission a selected check needs has a row.
    from cloudreview.permissions import iam_action
    needed = {iam_action(k) for c in checks for k in c.calls}
    assert needed <= set(perms)


def test_aws_only_declared_calls_and_never_generates_report(aws, recorded_calls):
    _, checks = aws_run()
    declared = {k for c in checks for k in c.calls}
    called = {c for c, _ in recorded_calls}
    assert called <= declared
    assert "iam:GenerateCredentialReport" not in called


def test_aws_opt_in_calls_not_probed(aws, recorded_calls):
    opt_in_only = {k for c in REGISTRY.values() if c.cloud == "aws" and c.opt_in for k in c.calls} - \
                  {k for c in REGISTRY.values() if c.cloud == "aws" and not c.opt_in for k in c.calls}
    aws_run()
    assert opt_in_only, "expected some calls used only by opt in checks"
    assert not opt_in_only & {c for c, _ in recorded_calls}


def _deny(monkeypatch, denied, message="User: arn:aws:sts::123456789012:assumed-role/x is not authorized"):
    real = AwsContext.call

    def call(self, service, op, region=None, **kw):
        name = f"{service}:{op}"
        if name in denied:
            raise AccessProblem(f"{name} failed. AccessDenied. {message}", call=name, code="AccessDenied",
                                hint="The identity is missing it.")
        return real(self, service, op, region, **kw)
    monkeypatch.setattr(AwsContext, "call", call)


def test_aws_reports_exactly_what_is_missing(aws, monkeypatch):
    _deny(monkeypatch, {"s3:GetBucketPolicy", "iam:ListUsers"})
    probes, _ = aws_run()
    missing = {p.permission: p for p in probes if p.status == MISSING}
    assert set(missing) == {"s3:GetBucketPolicy", "iam:ListUsers"}
    assert missing["iam:ListUsers"].checks          # names the checks that need it
    assert blocking(probes)
    text = "\n".join(report_lines(probes))
    assert "iam:ListUsers" in text and "needed by" in text


def test_aws_no_bucket_list_means_bucket_calls_not_verified(aws, monkeypatch):
    _deny(monkeypatch, {"s3:ListBuckets"})
    perms = by_perm(aws_run()[0])
    assert perms["s3:ListAllMyBuckets"].status == MISSING
    assert perms["s3:GetBucketPolicy"].status == UNVERIFIED


def test_aws_service_not_turned_on_is_not_missing(aws, monkeypatch):
    _deny(monkeypatch, {"macie2:GetMacieSession"}, message="Macie is not enabled.")
    probes, _ = aws_run()
    assert by_perm(probes)["macie2:GetMacieSession"].status == OK


def test_aws_bad_profile_is_an_error(aws):
    probes, _ = aws_run({"profiles": ["no-such-profile"], "regions": [REGION]})
    assert [p.status for p in probes] == [ERROR]
    assert probes[0].code == "ProfileNotFound"


# Azure -----------------------------------------------------------------------------------------

class FakeArm(HttpGetClient):
    def __init__(self, deny=()):
        super().__init__(credential=None)
        self.urls = []
        self.deny = deny

    def get(self, url, key=""):
        self.urls.append(url)
        path = re.sub(r"\?.*$", "", url)
        for d in self.deny:
            if d in path:
                raise AccessProblem(f"GET {path} returned HTTP 403. AuthorizationFailed.", call=key,
                                    code="AuthorizationFailed", http_status=403, hint="Assign Reader.")
        if path.endswith("/subscriptions"):
            return {"value": [{"subscriptionId": SUB, "displayName": "Prod", "state": "Enabled", "tenantId": TENANT}]}
        if "cloudreview-preflight" in path:
            return {"__not_found__": True}
        return {"value": []}


def azure_run(deny=()):
    http = FakeArm(deny)
    cfg = {}
    checks = select_checks("azure", resolve_selection(["all"], ["azure"]), cfg)
    return merge(azure_preflight(cfg, checks, http)), http


def test_azure_all_allowed_and_placeholders_stay_in_subscription():
    probes, http = azure_run()
    assert not blocking(probes)
    perms = by_perm(probes)
    assert perms["Microsoft.Sql/servers/auditingSettings/read"].status == OK
    assert perms["Microsoft.Storage/storageAccounts/read"].status == OK
    for u in http.urls:
        assert u.startswith("https://management.azure.com/")
        if "cloudreview-preflight" in u:
            assert f"/subscriptions/{SUB}/resourceGroups/cloudreview-preflight/" in u


def test_azure_missing_permission():
    probes, _ = azure_run(deny=("Microsoft.Sql/servers",))
    missing = {p.permission for p in probes if p.status == MISSING}
    assert "Microsoft.Sql/servers/read" in missing
    assert "Microsoft.Sql/servers/auditingSettings/read" in missing
    assert "Microsoft.Storage/storageAccounts/read" not in missing


def test_azure_sign_in_failure():
    class Broken(FakeArm):
        def get(self, url, key=""):
            raise CallError("Could not get an access token", call="token:https://management.azure.com",
                            code="ClientAuthenticationError", hint="Sign in again.")
    checks = select_checks("azure", resolve_selection(["all"], ["azure"]), {})
    probes = azure_preflight({}, checks, Broken())
    assert [p.status for p in probes] == [ERROR]


def test_placeholder_resource_ids():
    base = f"/subscriptions/{SUB}/resourceGroups/cloudreview-preflight/providers"
    assert placeholder_resource_id("sql_auditing", SUB) == f"{base}/Microsoft.Sql/servers/cloudreview-preflight"
    assert placeholder_resource_id("sql_tde", SUB) == \
        f"{base}/Microsoft.Sql/servers/cloudreview-preflight/databases/cloudreview-preflight"
    assert placeholder_resource_id("web_config", SUB) == f"{base}/Microsoft.Web/sites/cloudreview-preflight"
    assert placeholder_resource_id("blob_service", SUB) == \
        f"{base}/Microsoft.Storage/storageAccounts/cloudreview-preflight"
    assert placeholder_resource_id("resource_diagnostics", SUB).startswith(f"{base}/Microsoft.Storage/")
    assert placeholder_resource_id("storage_accounts", SUB) is None


def test_keyvault_items_reported_not_verified():
    cfg = {"keyvault_items": True}
    checks = select_checks("azure", resolve_selection(["all"], ["azure"]), cfg)
    probes = merge(azure_preflight(cfg, checks, FakeArm()))
    kv = [p for p in probes if p.permission.startswith("Microsoft.KeyVault/vaults/") and "/vaults/read" not in p.permission]
    assert kv and all(p.status == UNVERIFIED for p in kv)


# Entra -----------------------------------------------------------------------------------------

class FakeGraph(HttpGetClient):
    def __init__(self, deny=()):
        super().__init__(credential=None)
        self.urls = []
        self.deny = deny

    def get(self, url, key=""):
        self.urls.append(url)
        path = re.sub(r"\?.*$", "", url)
        if any(d in path for d in self.deny):
            raise AccessProblem(f"GET {path} returned HTTP 403.", call=key, code="Authorization_RequestDenied",
                                http_status=403, hint="Needs Global Reader.")
        if path.endswith("/organization"):
            return {"value": [{"id": TENANT, "displayName": "Contoso"}]}
        if "00000000-0000-0000-0000-000000000000" in path:
            return {"__not_found__": True}
        return {"value": []}


def test_entra_missing_policy_permission():
    from cloudreview.entra import entra_checks
    http = FakeGraph(deny=("/v1.0/policies/",))
    probes = merge(entra_preflight({"tenant_id": TENANT}, entra_checks({"entra-review"}), http))
    perms = by_perm(probes)
    assert perms["Policy.Read.All"].status == MISSING
    assert perms["Application.Read.All"].status == OK
    assert perms["Organization.Read.All"].status == OK
    assert all(u.startswith("https://graph.microsoft.com/v1.0/") for u in http.urls)


# Command line ----------------------------------------------------------------------------------

def test_preflight_command_and_strict_run(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with moto.mock_aws():
        out = tmp_path / "pf.json"
        assert main(["preflight", "--cloud", "aws", "--regions", REGION, "--json", str(out)]) == 0
        data = json.loads(out.read_text())
        assert data["summary"]["missing"] == 0 and data["permissions"]

        _deny(monkeypatch, {"iam:ListUsers"})
        assert main(["preflight", "--cloud", "aws", "--regions", REGION]) == 1
        assert main(["run", "--cloud", "aws", "--regions", REGION, "--output", str(tmp_path / "o"),
                     "--strict-preflight"]) == 2
    run_dir = next((tmp_path / "o").iterdir())
    assert (run_dir / "preflight.json").exists()
    assert not (run_dir / "findings.json").exists()     # stopped before collection
