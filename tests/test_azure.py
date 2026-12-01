# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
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
    "Microsoft.Storage/storageAccounts": {"value": [{"id": SA, "name": "sa1", "kind": "StorageV2", "location": "uksouth", "properties": {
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
    "Microsoft.ContainerRegistry/registries": {"value": [{"id": f"{RG}/providers/Microsoft.ContainerRegistry/registries/acr1",
                                                          "location": "uksouth", "properties": {"adminUserEnabled": True,
                                                                                                "anonymousPullEnabled": False}}]},
    "sa1/fileServices/default": {"properties": {"shareDeleteRetentionPolicy": {"enabled": False},
                                                "protocolSettings": {"smb": {"versions": "SMB2.1;SMB3.0;SMB3.1.1"}}}},
    "Microsoft.Authorization/roleDefinitions": {"value": [
        {"id": "/providers/Microsoft.Authorization/roleDefinitions/r-owner", "properties": {"roleName": "Owner", "type": "BuiltInRole"}},
        {"id": "/providers/Microsoft.Authorization/roleDefinitions/r-contrib", "properties": {"roleName": "Contributor", "type": "BuiltInRole"}}]},
    "Microsoft.Authorization/roleAssignments": {"value": [
        {"properties": {"roleDefinitionId": f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/r-owner",
                        "principalId": "mi-1", "principalType": "ServicePrincipal", "scope": f"/subscriptions/{SUB}"}}]},
    "Microsoft.ContainerService/managedClusters": {"value": [{"id": f"{RG}/providers/Microsoft.ContainerService/managedClusters/aks1",
                                                              "location": "uksouth", "properties": {"enableRBAC": True}}]},
    "Microsoft.Network/virtualNetworks": {"value": [{"id": f"{RG}/providers/Microsoft.Network/virtualNetworks/vn1", "location": "uksouth",
                                                     "properties": {"subnets": [{"name": "app", "id": "vn1/subnets/app", "properties": {}},
                                                                                {"name": "GatewaySubnet", "id": "gw", "properties": {}}]}}]},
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
    assert any(x.status == "FAIL" for x in f["azure.acr.admin_user_disabled"])
    assert any(x.status == "PASS" for x in f["azure.acr.no_anonymous_pull"])
    assert any(x.status == "FAIL" for x in f["azure.storage.file_share_soft_delete"])
    assert any(x.status == "FAIL" for x in f["azure.storage.smb_version"])
    assert any(x.status == "FAIL" for x in f["azure.iam.owner_count"])
    assert any(x.status == "FAIL" for x in f["azure.iam.privileged_service_principals"])
    assert any(x.status == "FAIL" for x in f["azure.aks.api_not_public"])
    assert any(x.status == "FAIL" for x in f["azure.network.subnets_have_nsg"])
    assert not any(c.startswith(("entra.", "azure.entra.")) for c in f)
    assert "azure.keyvault.secret_expiry" not in f   # opt in only


def test_resource_group_filter():
    f, _, _ = run({"subscriptions": [SUB], "resource_groups": ["some-other-rg"]})
    assert not any(SA in x.resource for x in f)


def test_azure_run_never_calls_graph():
    f, _, http = run({"subscriptions": [SUB]})
    assert not any("graph.microsoft.com" in u for u in http.urls)


def test_keyvault_hosts_only_when_opted_in():
    with pytest.raises(ReadOnlyViolation):
        HttpGetClient(credential=None).get("https://myvault.vault.azure.net/secrets?api-version=2026-04-01")
    assert HttpGetClient(credential=None, allow_keyvault=True)._allowed("myvault.vault.azure.net")
    assert not HttpGetClient(credential=None, allow_keyvault=True)._allowed("evil.example.vault.azure.net.attacker.com")


def test_client_refuses_other_hosts():
    with pytest.raises(ReadOnlyViolation):
        HttpGetClient(credential=None).get("https://example.com/whatever")


def test_every_declared_endpoint_exists():
    for c in REGISTRY.values():
        if c.cloud == "azure":
            for k in c.calls:
                assert k in ENDPOINTS, (c.id, k)
