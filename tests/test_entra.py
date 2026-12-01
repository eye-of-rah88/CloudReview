# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Entra ID review tests with canned Microsoft Graph responses. Nothing reaches a real tenant."""

import re

from cloudreview.azure.client import HttpGetClient
from cloudreview.entra import run_entra
from cloudreview.entra.checks_entra import GLOBAL_ADMIN, MICROSOFT_TENANT, MS_GRAPH_APP, dynamic_rule_risks

TENANT = "11111111-1111-1111-1111-111111111111"
GRAPH_SP = "sp-graph"
DATA = {
    "/v1.0/organization": {"value": [{"id": TENANT, "displayName": "Contoso", "onPremisesSyncEnabled": True}]},
    "/v1.0/policies/identitySecurityDefaultsEnforcementPolicy": {"isEnabled": False},
    "/v1.0/policies/authorizationPolicy": {
        "guestUserRoleId": "a0b1b346-4d3e-4e8b-98f8-753987be4970", "allowInvitesFrom": "everyone",
        "allowEmailVerifiedUsersToJoinOrganization": True,
        "defaultUserRolePermissions": {"allowedToCreateApps": True, "allowedToCreateTenants": False,
                                       "permissionGrantPoliciesAssigned": ["ManagePermissionGrantsForSelf.microsoft-user-default-legacy"]}},
    "/v1.0/identity/conditionalAccess/policies": {"value": [
        {"displayName": "MFA all", "state": "enabled", "grantControls": {"builtInControls": ["mfa"]},
         "conditions": {"users": {"includeUsers": ["All"], "excludeUsers": ["u-breakglass", "u-svc"]},
                        "applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"]}},
        {"displayName": "Block legacy", "state": "enabledForReportingButNotEnforced", "grantControls": {"builtInControls": ["block"]},
         "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]},
                        "clientAppTypes": ["exchangeActiveSync", "other"]}}]},
    "/v1.0/identity/conditionalAccess/namedLocations": {"value": []},
    "/v1.0/groupSettings": {"value": [{"displayName": "Password Rule Settings", "values": [
        {"name": "LockoutThreshold", "value": "50"}, {"name": "EnableBannedPasswordCheck", "value": "True"},
        {"name": "BannedPasswordList", "value": "contoso\tpassword"}]}]},
    "/v1.0/groups": {"value": [{"id": "g1", "displayName": "All staff", "securityEnabled": True,
                                "membershipRule": 'user.mail -contains "@contoso.com"'},
                               {"id": "g2", "displayName": "Engineers", "securityEnabled": True,
                                "membershipRule": '(user.userType -eq "Member") and (user.employeeId -startsWith "E")'}]},
    "/v1.0/roleManagement/directory/roleDefinitions": {"value": [
        {"id": GLOBAL_ADMIN, "displayName": "Global Administrator", "isPrivileged": True, "templateId": GLOBAL_ADMIN}]},
    "/v1.0/roleManagement/directory/roleAssignments": {"value": [
        {"principalId": "u1", "roleDefinitionId": GLOBAL_ADMIN}, {"principalId": "guest1", "roleDefinitionId": GLOBAL_ADMIN}]},
    "/v1.0/directoryObjects/u1": {"@odata.type": "#microsoft.graph.user", "id": "u1", "userPrincipalName": "admin@contoso.com",
                                  "accountEnabled": True, "onPremisesSyncEnabled": True},
    "/v1.0/directoryObjects/guest1": {"@odata.type": "#microsoft.graph.user", "id": "guest1", "userType": "Guest",
                                      "userPrincipalName": "bob_partner.com#EXT#@contoso.onmicrosoft.com", "accountEnabled": True},
    "/v1.0/servicePrincipals": {"value": [
        {"id": GRAPH_SP, "appId": MS_GRAPH_APP, "displayName": "Microsoft Graph", "appOwnerOrganizationId": MICROSOFT_TENANT,
         "appRoles": [{"id": "role-rw", "value": "RoleManagement.ReadWrite.Directory"}, {"id": "role-ro", "value": "User.Read.All"}]},
        {"id": "sp-app", "appId": "a1", "displayName": "Deploy tool", "appOwnerOrganizationId": TENANT, "passwordCredentials": []},
        {"id": "sp-ext", "appId": "a2", "displayName": "Mail Helper", "appOwnerOrganizationId": "someone-else"}]},
    f"/v1.0/servicePrincipals/{GRAPH_SP}/appRoleAssignedTo": {"value": [
        {"principalId": "sp-app", "appRoleId": "role-rw"}, {"principalId": "sp-ext", "appRoleId": "role-ro"}]},
    "/v1.0/oauth2PermissionGrants": {"value": [{"clientId": "sp-ext", "consentType": "AllPrincipals", "scope": "openid Mail.Read"}]},
    "/v1.0/applications": {"value": [{"displayName": "Deploy tool", "passwordCredentials": [
        {"startDateTime": "2025-01-01T00:00:00Z", "endDateTime": "2027-01-01T00:00:00Z"}]}]},
    "/v1.0/policies/deviceRegistrationPolicy": {"multiFactorAuthConfiguration": "notRequired"},
}


class FakeGraph(HttpGetClient):
    def __init__(self):
        super().__init__(credential=None)
        self.urls = []

    def get(self, url, key=""):
        self.urls.append(url)
        path = re.sub(r"^https://graph.microsoft.com|\?.*$", "", url)
        return DATA.get(path, {"value": []} if not path.endswith("Policy") else {})


def run():
    http = FakeGraph()
    f, s, c = run_entra({}, {"entra-review", "azure-foundations"}, http)
    out = {}
    for x in f:
        out.setdefault(x.check_id, []).append(x)
    return out, s, http


def st(f, cid):
    return {x.status for x in f[cid]}


def test_only_graph_get_and_scope():
    f, s, http = run()
    assert s[0]["id"] == TENANT and s[0]["hybrid"] is True
    assert all(u.startswith("https://graph.microsoft.com/v1.0/") for u in http.urls)
    assert not any(x.status == "ERROR" for v in f.values() for x in v)


def test_conditional_access_and_tenant_settings():
    f, _, _ = run()
    assert st(f, "entra.ca.mfa_all_users") == {"PASS"}
    assert "u-breakglass" not in f["entra.ca.mfa_all_users"][0].detail and "2 users" in f["entra.ca.mfa_all_users"][0].detail
    assert st(f, "entra.ca.block_legacy_auth") == {"FAIL"}          # only report only
    assert st(f, "entra.ca.report_only") == {"MANUAL"}
    assert st(f, "entra.ca.device_code_flow") == {"FAIL"}
    assert st(f, "entra.user_consent_restricted") == {"FAIL"}
    assert st(f, "entra.guest_invites_restricted") == {"FAIL"}
    assert st(f, "entra.lockout_threshold") == {"FAIL"}
    assert st(f, "entra.banned_passwords") == {"PASS"}
    assert st(f, "entra.m365_group_creation_restricted") == {"FAIL"}  # default when no setting
    assert st(f, "entra.device_join_mfa") == {"FAIL"}


def test_groups_roles_and_apps():
    f, _, _ = run()
    dyn = {x.resource: x.status for x in f["entra.dynamic_groups.rules"]}
    assert dyn == {"All staff": "FAIL", "Engineers": "PASS"}
    assert st(f, "entra.roles.global_admin_count") == {"PASS"}
    assert st(f, "entra.roles.no_guest_admins") == {"FAIL"}
    assert st(f, "entra.roles.no_synced_admins") == {"FAIL"}
    apps = {x.resource: x.status for x in f["entra.apps.high_risk_app_permissions"]}
    assert apps == {"Deploy tool": "FAIL"}
    assert st(f, "entra.apps.admin_consent_grants") == {"FAIL"}
    assert st(f, "entra.apps.secret_lifetime") == {"FAIL"}


def test_dynamic_rule_parser():
    assert dynamic_rule_risks('user.department -eq "Sales"')
    assert not dynamic_rule_risks('(user.userType -eq "Member") and (user.employeeId -ne null)')
    assert not dynamic_rule_risks('device.deviceOSType -eq "Windows"')
