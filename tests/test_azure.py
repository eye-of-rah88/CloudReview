"""Azure tests with a fake HTTP layer. Nothing reaches real Azure."""

import re

import pytest

from cloudreview.azure import run_azure
from cloudreview.azure.client import ENDPOINTS, HttpGetClient, ReadOnlyViolation
from cloudreview.benchmarks import resolve_selection
from cloudreview.engine import REGISTRY

SUB = "00000000-0000-0000-0000-000000000001"
RG = f"/subscriptions/{SUB}/resourceGroups/rg1"
SA = f"{RG}/providers/Microsoft.Storage/storageAccounts/sa1"
SQL = f"{RG}/providers/Microsoft.Sql/servers/sql1"
NSG = f"{RG}/providers/Microsoft.Network/networkSecurityGroups/nsg1"
APP = f"{RG}/providers/Microsoft.Web/sites/app1"

DATA = {
    "/subscriptions": {"value": [{"subscriptionId": SUB, "displayName": "Prod", "state": "Enabled", "tenantId": "t1"},
                                 {"subscriptionId": "other", "displayName": "Dev", "state": "Enabled", "tenantId": "t1"}]},
    "Microsoft.Storage/storageAccounts": {"value": [{"id": SA, "name": "sa1", "location": "uksouth", "properties": {
        "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_0", "allowBlobPublicAccess": True,
        "networkAcls": {"defaultAction": "Allow", "bypass": "AzureServices"}}}]},
    "sa1/blobServices/default": {"properties": {"deleteRetentionPolicy": {"enabled": True, "days": 7}}},
    "Microsoft.Sql/servers": {"value": [{"id": SQL, "name": "sql1", "location": "uksouth",
                                         "properties": {"publicNetworkAccess": "Enabled", "minimalTlsVersion": "1.2"}}]},
    "sql1/firewallRules": {"value": [{"name": "AllowAllWindowsAzureIps", "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"}}]},
    "sql1/auditingSettings": {"value": [{"properties": {"state": "Disabled", "retentionDays": 0}}]},
    "Microsoft.Network/networkSecurityGroups": {"value": [{"id": NSG, "name": "nsg1", "location": "uksouth", "properties": {
        "securityRules": [{"name": "rdp", "properties": {"access": "Allow", "direction": "Inbound", "protocol": "Tcp",
                                                         "sourceAddressPrefix": "*", "destinationPortRange": "3389"}}]}}]},
    "Microsoft.Security/pricings": {"value": [{"name": "VirtualMachines", "properties": {"pricingTier": "Free"}},
                                              {"name": "StorageAccounts", "properties": {"pricingTier": "Standard"}}]},
    "Microsoft.Web/sites": {"value": [{"id": APP, "name": "app1", "location": "uksouth", "properties": {"httpsOnly": False}}]},
    "app1/config/web": {"properties": {"minTlsVersion": "1.2", "ftpsState": "AllAllowed"}},
    "identitySecurityDefaultsEnforcementPolicy": {"isEnabled": False},
    "authorizationPolicy": {"guestUserRoleId": "a0b1b346-4d3e-4e8b-98f8-753987be4970", "allowInvitesFrom": "everyone",
                            "defaultUserRolePermissions": {"allowedToCreateApps": True}},
}


class FakeHttp(HttpGetClient):
    def __init__(self):
        super().__init__(credential=None)
        self.urls = []

    def get(self, url, key=""):
        self.urls.append(url)
        path = re.sub(r"\?.*$", "", url)
        for key in sorted(DATA, key=len, reverse=True):
            if path.endswith(key):
                return DATA[key]
        return {"value": []}


def run(cfg=None):
    http = FakeHttp()
    sel = resolve_selection(["all"], ["azure"])
    f, s, c = run_azure(cfg or {"subscriptions": ["Prod"]}, sel, http=http)
    return f, s, http


def by_check(findings):
    out = {}
    for f in findings:
        out.setdefault(f.check_id, []).append(f)
    return out


def test_subscription_filter_by_name():
    f, s, _ = run()
    assert [x["id"] for x in s] == [SUB]


def test_no_errors_and_only_get_with_api_version():
    f, s, http = run()
    errs = [x for x in f if x.status == "ERROR"]
    assert not errs, errs
    for u in http.urls:
        assert u.startswith(("https://management.azure.com/", "https://graph.microsoft.com/"))
        if "management.azure.com" in u:
            assert "api-version=" in u


def test_detects_known_problems():
    f = by_check(run()[0])
    assert any(x.status == "FAIL" for x in f["azure.storage.min_tls"])
    assert any(x.status == "FAIL" for x in f["azure.storage.no_anonymous_blob"])
    assert any(x.status == "PASS" for x in f["azure.storage.blob_soft_delete"])
    assert any(x.status == "FAIL" for x in f["azure.sql.firewall"])
    assert any(x.status == "FAIL" for x in f["azure.sql.auditing"])
    assert any(x.status == "FAIL" for x in f["azure.network.rdp_restricted"])
    assert any(x.status == "PASS" for x in f["azure.network.ssh_restricted"])
    assert any(x.status == "FAIL" for x in f["azure.defender.servers"])
    assert any(x.status == "PASS" for x in f["azure.defender.storage"])
    assert any(x.status == "FAIL" for x in f["azure.appservice.https_only"])
    assert any(x.status == "FAIL" for x in f["azure.appservice.ftp_disabled"])
    assert any(x.status == "FAIL" for x in f["azure.entra.security_defaults_or_ca"])
    assert any(x.status == "FAIL" for x in f["azure.entra.users_cannot_register_apps"])


def test_resource_group_filter():
    f, _, _ = run({"subscriptions": [SUB], "resource_groups": ["some-other-rg"]})
    assert not any(SA in x.resource for x in f)


def test_no_entra_skips_graph():
    f, _, http = run({"subscriptions": [SUB], "include_entra_checks": False})
    assert not any("graph.microsoft.com" in u for u in http.urls)


def test_client_refuses_other_hosts():
    with pytest.raises(ReadOnlyViolation):
        HttpGetClient(credential=None).get("https://example.com/whatever")


def test_every_declared_endpoint_exists():
    for c in REGISTRY.values():
        if c.cloud == "azure":
            for k in c.calls:
                assert k in ENDPOINTS, (c.id, k)
