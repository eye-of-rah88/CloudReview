# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Read only Azure REST client.

The only HTTP method this module can send is GET, and only to the Azure
Resource Manager and Microsoft Graph hosts. ARM operations that reveal secrets
(listKeys, list app settings and similar) are POST operations in Azure, so they
are unreachable by design.

Every endpoint the tool can call is listed in ENDPOINTS with its API version.
Checks name the endpoint keys they use, and AzureContext refuses any key the
running check did not declare. The API versions were taken from the current
official Azure SDK for Python packages (see docs/REVIEWER_NOTES.md).
"""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request

from ..engine import AccessProblem, CallError, UndeclaredCall

log = logging.getLogger("cloudreview")

ARM = "https://management.azure.com"
GRAPH = "https://graph.microsoft.com"
ALLOWED_HOSTS = {urllib.parse.urlparse(ARM).netloc, urllib.parse.urlparse(GRAPH).netloc}
# Key Vault data plane hosts (<vault>.vault.azure.net) are allowed only when keyvault_items is turned on.
KEYVAULT_SUFFIX = ".vault.azure.net"
KEYVAULT_SCOPE_BASE = "https://vault.azure.net"

# key: (base, path template, api-version or None, description)
ENDPOINTS = {
    "subscriptions": (ARM, "/subscriptions", "2022-12-01", "List subscriptions visible to the signed in identity"),
    "storage_accounts": (ARM, "/subscriptions/{sub}/providers/Microsoft.Storage/storageAccounts", "2026-09-01", "List storage accounts"),
    "blob_service": (ARM, "{id}/blobServices/default", "2026-09-01", "Blob service properties of a storage account"),
    "sql_servers": (ARM, "/subscriptions/{sub}/providers/Microsoft.Sql/servers", "2025-01-01", "List Azure SQL logical servers"),
    "sql_auditing": (ARM, "{id}/auditingSettings", "2025-01-01", "SQL server auditing settings"),
    "sql_alert_policies": (ARM, "{id}/securityAlertPolicies", "2025-01-01", "SQL server Defender alert policies"),
    "sql_admins": (ARM, "{id}/administrators", "2025-01-01", "SQL server Entra ID administrators"),
    "sql_entra_only": (ARM, "{id}/azureADOnlyAuthentications", "2025-01-01", "SQL server Entra only authentication"),
    "sql_firewall": (ARM, "{id}/firewallRules", "2025-01-01", "SQL server firewall rules"),
    "sql_encryption_protector": (ARM, "{id}/encryptionProtector", "2025-01-01", "SQL server TDE protector"),
    "sql_databases": (ARM, "{id}/databases", "2025-01-01", "Databases on a SQL server"),
    "sql_tde": (ARM, "{id}/transparentDataEncryption", "2025-01-01", "Transparent data encryption state of a database"),
    "postgres_servers": (ARM, "/subscriptions/{sub}/providers/Microsoft.DBforPostgreSQL/flexibleServers", "2026-10-01", "List PostgreSQL flexible servers"),
    "postgres_config": (ARM, "{id}/configurations", "2026-10-01", "PostgreSQL server parameters"),
    "postgres_firewall": (ARM, "{id}/firewallRules", "2026-10-01", "PostgreSQL firewall rules"),
    "mysql_servers": (ARM, "/subscriptions/{sub}/providers/Microsoft.DBforMySQL/flexibleServers", "2024-12-30", "List MySQL flexible servers"),
    "mysql_config": (ARM, "{id}/configurations", "2024-12-30", "MySQL server parameters"),
    "cosmos_accounts": (ARM, "/subscriptions/{sub}/providers/Microsoft.DocumentDB/databaseAccounts", "2026-07-15", "List Cosmos DB accounts"),
    "key_vaults": (ARM, "/subscriptions/{sub}/providers/Microsoft.KeyVault/vaults", "2026-05-15", "List key vaults (management plane only)"),
    "web_apps": (ARM, "/subscriptions/{sub}/providers/Microsoft.Web/sites", "2025-05-01", "List App Service and Function apps"),
    "web_config": (ARM, "{id}/config/web", "2025-05-01", "App Service site configuration (no app settings or secrets)"),
    "virtual_machines": (ARM, "/subscriptions/{sub}/providers/Microsoft.Compute/virtualMachines", "2026-04-01", "List virtual machines"),
    "disks": (ARM, "/subscriptions/{sub}/providers/Microsoft.Compute/disks", "2026-03-02", "List managed disks"),
    "nsgs": (ARM, "/subscriptions/{sub}/providers/Microsoft.Network/networkSecurityGroups", "2026-05-01", "List network security groups"),
    "network_watchers": (ARM, "/subscriptions/{sub}/providers/Microsoft.Network/networkWatchers", "2026-05-01", "List Network Watchers"),
    "flow_logs": (ARM, "{id}/flowLogs", "2026-05-01", "Flow logs of a Network Watcher"),
    "bastion_hosts": (ARM, "/subscriptions/{sub}/providers/Microsoft.Network/bastionHosts", "2026-05-01", "List Azure Bastion hosts"),
    "defender_pricings": (ARM, "/subscriptions/{sub}/providers/Microsoft.Security/pricings", "2023-01-01", "Defender for Cloud plan per resource type"),
    "security_contacts": (ARM, "/subscriptions/{sub}/providers/Microsoft.Security/securityContacts", "2020-01-01-preview", "Defender for Cloud email notification settings"),
    "security_settings": (ARM, "/subscriptions/{sub}/providers/Microsoft.Security/settings", "2022-05-01", "Defender for Cloud integration settings"),
    "activity_log_alerts": (ARM, "/subscriptions/{sub}/providers/Microsoft.Insights/activityLogAlerts", "2020-10-01", "Activity log alert rules"),
    "subscription_diagnostics": (ARM, "/subscriptions/{sub}/providers/Microsoft.Insights/diagnosticSettings", "2021-05-01-preview", "Subscription activity log diagnostic settings"),
    "resource_diagnostics": (ARM, "{id}/providers/Microsoft.Insights/diagnosticSettings", "2021-05-01-preview", "Diagnostic settings of a resource"),
    "role_definitions": (ARM, "/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions", "2022-04-01", "Role definitions"),
    "aks_clusters": (ARM, "/subscriptions/{sub}/providers/Microsoft.ContainerService/managedClusters", "2026-09-01", "List AKS clusters"),
    "role_assignments": (ARM, "/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments?$filter=atScope()", "2022-04-01", "Role assignments at subscription scope and above"),
    "virtual_networks": (ARM, "/subscriptions/{sub}/providers/Microsoft.Network/virtualNetworks", "2026-05-01", "List virtual networks and subnets"),
    "web_auth_v2": (ARM, "{id}/config/authsettingsV2", "2025-05-01", "App Service authentication settings (names of settings only, no secret values)"),
    "subscription_tenant_policy": (ARM, "/providers/Microsoft.Subscription/policies/default", "2021-10-01", "Tenant policy for moving subscriptions in and out of the tenant"),
    # Key Vault data plane. Only used when keyvault_items = true. Lists item metadata (names, dates,
    # enabled state). The list operations never return secret values or private key material.
    "kv_keys": ("", "{vault}/keys", "2026-04-01", "Key Vault keys (metadata only)"),
    "kv_secrets": ("", "{vault}/secrets", "2026-04-01", "Key Vault secrets (metadata only, never values)"),
    "kv_certificates": ("", "{vault}/certificates", "2026-04-01", "Key Vault certificates (metadata only)"),
    # Microsoft Graph v1.0. Only used by the opt in Entra ID review (--entra). Paths checked against
    # the Microsoft Graph v1.0 OpenAPI description (github.com/microsoftgraph/msgraph-metadata).
    "graph_organization": (GRAPH, "/v1.0/organization?$select=id,displayName,onPremisesSyncEnabled,verifiedDomains", None, "Tenant ID, name and whether directory sync is on"),
    "graph_security_defaults": (GRAPH, "/v1.0/policies/identitySecurityDefaultsEnforcementPolicy", None, "Entra ID security defaults state"),
    "graph_authorization_policy": (GRAPH, "/v1.0/policies/authorizationPolicy", None, "Entra ID tenant wide user and guest settings"),
    "graph_conditional_access": (GRAPH, "/v1.0/identity/conditionalAccess/policies", None, "Conditional Access policies"),
    "graph_named_locations": (GRAPH, "/v1.0/identity/conditionalAccess/namedLocations", None, "Conditional Access named locations"),
    "graph_cross_tenant_default": (GRAPH, "/v1.0/policies/crossTenantAccessPolicy/default", None, "Default cross tenant access settings"),
    "graph_admin_consent_policy": (GRAPH, "/v1.0/policies/adminConsentRequestPolicy", None, "Admin consent request workflow settings"),
    "graph_auth_methods_policy": (GRAPH, "/v1.0/policies/authenticationMethodsPolicy", None, "Authentication methods policy"),
    "graph_device_registration": (GRAPH, "/v1.0/policies/deviceRegistrationPolicy", None, "Device join and registration policy"),
    "graph_group_settings": (GRAPH, "/v1.0/groupSettings", None, "Tenant directory settings (group creation, password protection, lockout)"),
    "graph_dynamic_groups": (GRAPH, "/v1.0/groups?$filter=groupTypes/any(c:c%20eq%20'DynamicMembership')&$select=id,displayName,membershipRule,membershipRuleProcessingState,securityEnabled,mailEnabled,groupTypes", None, "Dynamic membership groups and their rules"),
    "graph_role_definitions": (GRAPH, "/v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName,isBuiltIn,isPrivileged,templateId", None, "Directory role definitions"),
    "graph_role_assignments": (GRAPH, "/v1.0/roleManagement/directory/roleAssignments?$select=id,principalId,roleDefinitionId,directoryScopeId", None, "Active directory role assignments"),
    "graph_role_eligibility": (GRAPH, "/v1.0/roleManagement/directory/roleEligibilityScheduleInstances", None, "Eligible (PIM) directory role assignments"),
    "graph_directory_object": (GRAPH, "/v1.0/directoryObjects/{id}", None, "One role holder (user, group or service principal)"),
    "graph_applications": (GRAPH, "/v1.0/applications?$select=id,appId,displayName,signInAudience,passwordCredentials,keyCredentials,createdDateTime", None, "App registrations and the dates of their credentials (never the secret values)"),
    "graph_service_principals": (GRAPH, "/v1.0/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,accountEnabled,appRoles,passwordCredentials,keyCredentials", None, "Enterprise applications (service principals)"),
    "graph_app_role_assigned_to": (GRAPH, "/v1.0/servicePrincipals/{id}/appRoleAssignedTo", None, "Application permissions granted on an API such as Microsoft Graph"),
    "graph_oauth2_grants": (GRAPH, "/v1.0/oauth2PermissionGrants", None, "Delegated permission grants (user and admin consent)"),
    "graph_guests": (GRAPH, "/v1.0/users?$filter=userType%20eq%20'Guest'&$select=id,displayName,userPrincipalName,accountEnabled,createdDateTime,externalUserState,externalUserStateChangeDateTime", None, "Guest user accounts"),
    "graph_user_registration": (GRAPH, "/v1.0/reports/authenticationMethods/userRegistrationDetails", None, "Which users have registered MFA methods"),
    "graph_domains": (GRAPH, "/v1.0/domains", None, "Tenant domains and whether they are federated"),
}


def endpoint_url(key: str, **fmt) -> str:
    base, path, ver, _ = ENDPOINTS[key]
    url = base + path.format(**fmt)
    if ver:
        url += ("&" if "?" in url else "?") + "api-version=" + ver
    return url


class ReadOnlyViolation(Exception):
    pass


class HttpGetClient:
    """Minimal GET only HTTPS client using the Python standard library."""

    def __init__(self, credential, timeout=60, allow_keyvault=False):
        self.credential = credential
        self.timeout = timeout
        self.allow_keyvault = allow_keyvault
        self._tokens = {}

    def _allowed(self, host: str) -> bool:
        if host in ALLOWED_HOSTS:
            return True
        return self.allow_keyvault and host.endswith(KEYVAULT_SUFFIX) and host.count(".") == 3

    def _token(self, base: str) -> str:
        scope = (KEYVAULT_SCOPE_BASE if base.endswith(KEYVAULT_SUFFIX) else base) + "/.default"
        tok = self._tokens.get(scope)
        if not tok or tok.expires_on - 120 < time.time():
            try:
                tok = self.credential.get_token(scope)
            except Exception as exc:
                # azure-identity errors describe what went wrong without including any token.
                raise CallError(f"Could not get an access token for {base}. {type(exc).__name__}. {str(exc)[:400]}",
                                call=f"token:{base}", code=type(exc).__name__,
                                hint="Sign in again (az login, or az login --tenant <tenant-id>), or check the auth setting in scope.toml.") from exc
            self._tokens[scope] = tok
        return tok.token

    def get(self, url: str, key: str = "") -> dict:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or not self._allowed(parsed.netloc):
            raise ReadOnlyViolation(f"refused request to non allowlisted host {parsed.netloc}")
        base = f"https://{parsed.netloc}"
        call = key or parsed.path
        for attempt in range(6):
            req = urllib.request.Request(url, method="GET", headers={
                "Authorization": "Bearer " + self._token(base),
                "Accept": "application/json",
                "User-Agent": "cloudreview-readonly",
            })
            if req.get_method() != "GET":
                raise ReadOnlyViolation("only GET is permitted")
            log.debug("GET %s%s", parsed.netloc, parsed.path + ("?" + parsed.query if parsed.query else ""))
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = json.loads(resp.read().decode("utf-8") or "{}")
                    log.debug("  HTTP %s, %s item(s)", resp.status, len(body.get("value", [])) if isinstance(body, dict) else "-")
                    return body
            except urllib.error.HTTPError as exc:
                req_id = (exc.headers.get("x-ms-request-id") or exc.headers.get("request-id")
                          or exc.headers.get("x-ms-correlation-request-id") or "")
                if exc.code in (429, 500, 502, 503, 504) and attempt < 5:
                    wait = int(exc.headers.get("Retry-After", 2 ** attempt))
                    log.debug("  HTTP %s, retrying in %ss (attempt %s)", exc.code, wait, attempt + 1)
                    time.sleep(min(wait, 60))
                    continue
                raw = exc.read().decode("utf-8", "ignore")
                code, message = _azure_error(raw)
                if exc.code == 404 or code in NOT_PRESENT_CODES:
                    log.debug("  HTTP %s %s, treated as no resources", exc.code, code)
                    return {"__not_found__": True}
                cls = AccessProblem if exc.code in (401, 403) else CallError
                raise cls(f"GET {parsed.path} returned HTTP {exc.code}. {code}. {message}".strip(), call=call,
                          code=code or f"HTTP{exc.code}", http_status=exc.code, request_id=req_id,
                          hint=azure_hint(exc.code, code, key, parsed.netloc)) from exc
            except urllib.error.URLError as exc:
                if attempt < 2:
                    time.sleep(2)
                    continue
                raise CallError(f"GET {parsed.path} could not connect. {exc.reason}", call=call, code="ConnectionError",
                                hint="Check network or proxy access to management.azure.com and graph.microsoft.com. "
                                     "Set HTTPS_PROXY if your network needs a proxy.") from exc
        raise CallError(f"GET {parsed.path} still failing after retries", call=call, code="RetriesExhausted",
                        hint="Azure kept throttling or failing the request. Re-run later or narrow the scope.")


# Error codes that mean "this resource type is not in use here", not a failure.
NOT_PRESENT_CODES = {"MissingSubscriptionRegistration", "SubscriptionNotRegistered", "ResourceNotFound",
                     "ResourceGroupNotFound", "NoRegisteredProviderFound"}


def _azure_error(raw: str):
    try:
        err = json.loads(raw).get("error", {})
        return err.get("code", ""), (err.get("message", "") or "")[:300]
    except (ValueError, AttributeError):
        return "", raw[:300]


def azure_hint(status: int, code: str, key: str, host: str) -> str:
    if status == 401:
        return "The access token was rejected. Sign in again, and check tenant_id matches the subscription's tenant."
    if status == 403 and "graph" in host:
        from ..permissions import GRAPH_PERMISSIONS
        return ("The Entra ID review needs the Global Reader directory role, or for a service principal the Graph "
                f"application permission {GRAPH_PERMISSIONS.get(key, 'listed in docs/CHECKS.md')}. "
                "Some reports also need an Entra ID P1 or P2 licence.")
    if status == 403:
        from ..permissions import AZURE_ACTIONS
        action = AZURE_ACTIONS.get(key, "")
        return (f"The identity is missing {action or 'read access'} on this scope. Assign Reader on the subscription "
                "or the CloudReview custom role. Check for deny assignments too.")
    if code == "InvalidApiVersionParameter" or code == "NoRegisteredProviderFound":
        return "This API version is not available in this cloud. Please report it with run.log."
    return ""


class AzureContext:
    def __init__(self, http: HttpGetClient, subscription_id: str, subscription_name: str,
                 resource_groups: list[str] | None = None, locations: list[str] | None = None):
        self.http = http
        self.sub = subscription_id
        self.sub_name = subscription_name
        self.resource_groups = {rg.lower() for rg in (resource_groups or [])}
        self.locations = {loc.lower().replace(" ", "") for loc in (locations or [])}
        self.current_check = None
        self._cache = {}

    def _declared(self, key):
        if self.current_check is None or key not in self.current_check.calls:
            raise UndeclaredCall(key)

    def in_scope(self, resource: dict) -> bool:
        rid = resource.get("id", "").lower()
        if self.resource_groups:
            parts = rid.split("/")
            rg = parts[parts.index("resourcegroups") + 1] if "resourcegroups" in parts else ""
            if rg not in self.resource_groups:
                return False
        if self.locations and resource.get("location"):
            if resource["location"].lower().replace(" ", "") not in self.locations:
                return False
        return True

    def get(self, key: str, **fmt) -> dict:
        self._declared(key)
        fmt.setdefault("sub", self.sub)
        url = endpoint_url(key, **fmt)
        if url not in self._cache:
            self._cache[url] = self.http.get(url, key)
        return self._cache[url]

    def list(self, key: str, scoped: bool = True, **fmt) -> list:
        """Follow nextLink / @odata.nextLink paging. Filters to the resource group and
        location scope when scoped is True."""
        self._declared(key)
        fmt.setdefault("sub", self.sub)
        url = endpoint_url(key, **fmt)
        ck = ("list", url)
        if ck not in self._cache:
            items, nxt = [], url
            while nxt:
                page = self.http.get(nxt, key)
                if page.get("__not_found__"):
                    break
                items.extend(page.get("value", []))
                nxt = page.get("nextLink") or page.get("@odata.nextLink")
            self._cache[ck] = items
        items = self._cache[ck]
        return [i for i in items if self.in_scope(i)] if scoped else items


def rg_of(resource_id: str) -> str:
    parts = resource_id.split("/")
    low = [p.lower() for p in parts]
    return parts[low.index("resourcegroups") + 1] if "resourcegroups" in low else ""
