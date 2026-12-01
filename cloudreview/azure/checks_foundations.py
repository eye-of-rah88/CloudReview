"""CIS Microsoft Azure Foundations checks: identity, Defender for Cloud, logging,
networking, Key Vault and access control."""

from __future__ import annotations

from ..engine import FAIL, INFO, MANUAL, PASS, check, warn_handled
from .client import AccessProblem

FOUNDATIONS = "azure-foundations"
COMPUTE = "azure-compute"
DATABASE = "azure-database"
STORAGE = "azure-storage"


def _p(r):
    return r.get("properties", {}) or {}


# Identity (Microsoft Graph, evaluated once per tenant) -------------------------------

def _once_per_tenant(ctx):
    """Graph checks are tenant wide. Only the first subscription of each tenant runs them."""
    return getattr(ctx, "is_first_in_tenant", True)


@check(id="azure.entra.security_defaults_or_ca", cloud="azure", service="Entra ID",
       title="Security defaults are enabled, or Conditional Access policies are in force", severity="high",
       benchmarks=[(FOUNDATIONS, None)],
       calls=["graph_security_defaults", "graph_conditional_access"],
       remediation="Enable security defaults, or build Conditional Access policies that require MFA for all users.")
def security_defaults(ctx):
    if not _once_per_tenant(ctx):
        return []
    sd = ctx.get("graph_security_defaults")
    if sd.get("isEnabled"):
        return [(PASS, "tenant", "securityDefaults", "Security defaults are enabled")]
    pols = ctx.list("graph_conditional_access", scoped=False)
    on = [p for p in pols if p.get("state") == "enabled"]
    mfa_all = [p for p in on if "mfa" in ((p.get("grantControls") or {}).get("builtInControls") or [])
               and "All" in (((p.get("conditions") or {}).get("users") or {}).get("includeUsers") or [])]
    if mfa_all:
        return [(PASS, "tenant", "conditionalAccess", f"{len(mfa_all)} enabled policy(ies) require MFA for all users")]
    if on:
        return [(MANUAL, "tenant", "conditionalAccess", f"{len(on)} enabled CA policies but none clearly require MFA for all users. Review them.")]
    return [(FAIL, "tenant", "conditionalAccess", "Security defaults off and no enabled Conditional Access policies")]


GUEST_MOST_RESTRICTED = "2af84b1e-32c8-42b7-82bc-daa82404023b"
GUEST_LIMITED = "10dae51f-b6af-4016-8d66-8c2a99b929b3"


def _authz(ctx):
    return ctx.get("graph_authorization_policy")


@check(id="azure.entra.guest_access_restricted", cloud="azure", service="Entra ID",
       title="Guest user access is restricted to their own directory objects", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["graph_authorization_policy"],
       remediation="External Identities, External collaboration settings, set guest access to the most restricted option.")
def guest_access(ctx):
    if not _once_per_tenant(ctx):
        return []
    rid = _authz(ctx).get("guestUserRoleId")
    ok = rid == GUEST_MOST_RESTRICTED
    label = {GUEST_MOST_RESTRICTED: "restricted", GUEST_LIMITED: "limited"}.get(rid, "same as members")
    return [(PASS if ok else FAIL, "tenant", "authorizationPolicy", f"Guest access is {label}")]


@check(id="azure.entra.guest_invites_restricted", cloud="azure", service="Entra ID",
       title="Only administrators can invite guest users", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["graph_authorization_policy"],
       remediation="External collaboration settings, allow invites only from users in specific admin roles.")
def guest_invites(ctx):
    if not _once_per_tenant(ctx):
        return []
    v = _authz(ctx).get("allowInvitesFrom")
    ok = v in ("adminsAndGuestInviters", "none")
    return [(PASS if ok else FAIL, "tenant", "authorizationPolicy", f"allowInvitesFrom is {v}")]


def _default_perm(ctx, key):
    return (_authz(ctx).get("defaultUserRolePermissions") or {}).get(key)


@check(id="azure.entra.users_cannot_register_apps", cloud="azure", service="Entra ID",
       title="Users cannot register applications", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["graph_authorization_policy"],
       remediation="User settings, set 'Users can register applications' to No.")
def register_apps(ctx):
    if not _once_per_tenant(ctx):
        return []
    v = _default_perm(ctx, "allowedToCreateApps")
    return [(PASS if v is False else FAIL, "tenant", "authorizationPolicy", f"allowedToCreateApps is {v}")]


@check(id="azure.entra.users_cannot_create_tenants", cloud="azure", service="Entra ID",
       title="Non admin users cannot create tenants", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=["graph_authorization_policy"],
       remediation="User settings, set 'Restrict non-admin users from creating tenants' to Yes.")
def create_tenants(ctx):
    if not _once_per_tenant(ctx):
        return []
    v = _default_perm(ctx, "allowedToCreateTenants")
    return [(PASS if v is False else FAIL, "tenant", "authorizationPolicy", f"allowedToCreateTenants is {v}")]


@check(id="azure.entra.users_cannot_create_security_groups", cloud="azure", service="Entra ID",
       title="Users cannot create security groups", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=["graph_authorization_policy"],
       remediation="Groups, General, set 'Users can create security groups' to No.")
def create_groups(ctx):
    if not _once_per_tenant(ctx):
        return []
    v = _default_perm(ctx, "allowedToCreateSecurityGroups")
    return [(PASS if v is False else FAIL, "tenant", "authorizationPolicy", f"allowedToCreateSecurityGroups is {v}")]


@check(id="azure.iam.no_custom_owner_roles", cloud="azure", service="Access control",
       title="No custom role grants subscription owner level '*' actions", severity="high",
       benchmarks=[(FOUNDATIONS, None)], calls=["role_definitions"],
       remediation="Remove the custom role, or replace '*' with the specific actions needed.")
def custom_owner(ctx):
    out = []
    for r in ctx.list("role_definitions", scoped=False):
        p = _p(r)
        if p.get("type") != "CustomRole":
            continue
        actions = [a for perm in p.get("permissions", []) for a in perm.get("actions", [])]
        scopes = p.get("assignableScopes", [])
        broad = any(s == "/" or s.lower().rstrip("/") == f"/subscriptions/{ctx.sub}".lower() for s in scopes)
        bad = "*" in actions and broad
        out.append((FAIL if bad else PASS, "global", p.get("roleName", r["id"]),
                    "Grants '*' at subscription or root scope" if bad else "No full owner actions"))
    return out or [(PASS, "global", ctx.sub, "No custom roles")]


# Defender for Cloud -----------------------------------------------------------------

DEFENDER_PLANS = [
    ("VirtualMachines", "servers", "Defender for Servers", [FOUNDATIONS, COMPUTE]),
    ("AppServices", "app_service", "Defender for App Service", [FOUNDATIONS, COMPUTE]),
    ("SqlServers", "azure_sql", "Defender for Azure SQL Databases", [FOUNDATIONS, DATABASE]),
    ("SqlServerVirtualMachines", "sql_on_machines", "Defender for SQL servers on machines", [FOUNDATIONS, DATABASE]),
    ("OpenSourceRelationalDatabases", "oss_databases", "Defender for open source relational databases", [FOUNDATIONS, DATABASE]),
    ("CosmosDbs", "cosmos_db", "Defender for Azure Cosmos DB", [FOUNDATIONS, DATABASE]),
    ("StorageAccounts", "storage", "Defender for Storage", [FOUNDATIONS, STORAGE]),
    ("Containers", "containers", "Defender for Containers", [FOUNDATIONS]),
    ("KeyVaults", "key_vault", "Defender for Key Vault", [FOUNDATIONS]),
    ("Arm", "resource_manager", "Defender for Resource Manager", [FOUNDATIONS]),
    ("CloudPosture", "cspm", "Defender CSPM", [FOUNDATIONS]),
]


def _make_defender_check(name, slug, label, benches):
    @check(id=f"azure.defender.{slug}", cloud="azure", service="Defender for Cloud",
           title=f"{label} is enabled (Standard tier)", severity="medium",
           benchmarks=[(b, None) for b in benches], calls=["defender_pricings"],
           remediation=f"Defender for Cloud, Environment settings, the subscription, turn on {label}.")
    def _f(ctx):
        for p in ctx.list("defender_pricings", scoped=False):
            if p.get("name") == name:
                tier = _p(p).get("pricingTier")
                return [(PASS if tier == "Standard" else FAIL, "global", f"{ctx.sub}/pricings/{name}", f"Tier {tier}")]
        return [(INFO, "global", f"{ctx.sub}/pricings/{name}", "Plan not offered for this subscription")]
    return _f


for _n, _s, _l, _b in DEFENDER_PLANS:
    _make_defender_check(_n, _s, _l, _b)


@check(id="azure.defender.security_contact_email", cloud="azure", service="Defender for Cloud",
       title="Additional email addresses are configured for security alerts", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["security_contacts"],
       remediation="Defender for Cloud, Environment settings, Email notifications, add a security team address.")
def contact_email(ctx):
    cs = ctx.list("security_contacts", scoped=False)
    emails = [e for c in cs for e in (_p(c).get("emails") or "").split(";") if e.strip()]
    return [(PASS if emails else FAIL, "global", ctx.sub, f"{len(emails)} address(es) configured")]


@check(id="azure.defender.notify_high_alerts", cloud="azure", service="Defender for Cloud",
       title="Email notification for high severity alerts is turned on", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["security_contacts"],
       remediation="Email notifications, notify about alerts with High severity or lower.")
def notify_high(ctx):
    for c in ctx.list("security_contacts", scoped=False):
        an = _p(c).get("alertNotifications") or {}
        if an.get("state") == "On" and an.get("minimalSeverity") in ("High", "Medium", "Low"):
            return [(PASS, "global", ctx.sub, f"On, minimal severity {an.get('minimalSeverity')}")]
    return [(FAIL, "global", ctx.sub, "Alert email notifications are not on")]


@check(id="azure.defender.notify_owners", cloud="azure", service="Defender for Cloud",
       title="Email notifications are sent to subscription owners", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=["security_contacts"],
       remediation="Email notifications, send to all users with the Owner role.")
def notify_owners(ctx):
    for c in ctx.list("security_contacts", scoped=False):
        nr = _p(c).get("notificationsByRole") or {}
        if nr.get("state") == "On" and "Owner" in (nr.get("roles") or []):
            return [(PASS, "global", ctx.sub, "Owners are notified")]
    return [(FAIL, "global", ctx.sub, "Owners are not notified")]


def _setting(ctx, name):
    for s in ctx.list("security_settings", scoped=False):
        if s.get("name") == name:
            return _p(s).get("enabled")
    return None


@check(id="azure.defender.endpoint_integration", cloud="azure", service="Defender for Cloud",
       title="Microsoft Defender for Endpoint integration is enabled", severity="medium",
       benchmarks=[(FOUNDATIONS, None), (COMPUTE, None)], calls=["security_settings"],
       remediation="Environment settings, Integrations, allow Defender for Endpoint to access your data.")
def wdatp(ctx):
    v = _setting(ctx, "WDATP")
    return [(PASS if v else FAIL, "global", ctx.sub, f"WDATP enabled {v}")]


@check(id="azure.defender.cloud_apps_integration", cloud="azure", service="Defender for Cloud",
       title="Microsoft Defender for Cloud Apps integration is enabled", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=["security_settings"],
       remediation="Environment settings, Integrations, allow Defender for Cloud Apps to access your data.")
def mcas(ctx):
    v = _setting(ctx, "MCAS")
    return [(PASS if v else FAIL, "global", ctx.sub, f"MCAS enabled {v}")]


# Logging and monitoring -------------------------------------------------------------

@check(id="azure.monitor.activity_log_export", cloud="azure", service="Monitor",
       title="A diagnostic setting exports the activity log with the required categories", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["subscription_diagnostics"],
       remediation="Monitor, Activity log, Export, send Administrative, Alert, Policy and Security to a workspace or storage.")
def activity_export(ctx):
    need = {"Administrative", "Alert", "Policy", "Security"}
    best = set()
    settings = ctx.list("subscription_diagnostics", scoped=False)
    for s in settings:
        enabled = {lg.get("category") for lg in _p(s).get("logs", []) if lg.get("enabled")}
        if need <= enabled:
            return [(PASS, "global", s["id"], "All required categories exported")]
        best = max(best, enabled & need, key=len)
    if not settings:
        return [(FAIL, "global", ctx.sub, "No subscription diagnostic setting exists")]
    return [(FAIL, "global", ctx.sub, f"Missing categories: {', '.join(sorted(need - best))}")]


ACTIVITY_ALERTS = [
    ("policy_assignment_create", "Microsoft.Authorization/policyAssignments/write", "Create policy assignment"),
    ("policy_assignment_delete", "Microsoft.Authorization/policyAssignments/delete", "Delete policy assignment"),
    ("nsg_create_update", "Microsoft.Network/networkSecurityGroups/write", "Create or update network security group"),
    ("nsg_delete", "Microsoft.Network/networkSecurityGroups/delete", "Delete network security group"),
    ("security_solution_create_update", "Microsoft.Security/securitySolutions/write", "Create or update security solution"),
    ("security_solution_delete", "Microsoft.Security/securitySolutions/delete", "Delete security solution"),
    ("sql_firewall_create_update", "Microsoft.Sql/servers/firewallRules/write", "Create or update SQL server firewall rule"),
    ("sql_firewall_delete", "Microsoft.Sql/servers/firewallRules/delete", "Delete SQL server firewall rule"),
    ("public_ip_create_update", "Microsoft.Network/publicIPAddresses/write", "Create or update public IP address"),
    ("public_ip_delete", "Microsoft.Network/publicIPAddresses/delete", "Delete public IP address"),
]


def _alert_matches(alert, op, sub):
    p = _p(alert)
    if not p.get("enabled", True):
        return False
    scopes = [s.lower().rstrip("/") for s in p.get("scopes", [])]
    if f"/subscriptions/{sub}".lower() not in scopes:
        return False
    for cond in (p.get("condition") or {}).get("allOf", []):
        if cond.get("field") == "operationName":
            vals = [cond.get("equals")] + list(cond.get("containsAny") or [])
            if any(v and v.lower() == op.lower() for v in vals):
                return True
        for alt in cond.get("anyOf") or []:
            if alt.get("field") == "operationName" and (alt.get("equals") or "").lower() == op.lower():
                return True
    return False


def _make_alert_check(slug, op, label):
    @check(id=f"azure.monitor.alert_{slug}", cloud="azure", service="Monitor",
           title=f"An activity log alert exists for '{label}'", severity="low",
           benchmarks=[(FOUNDATIONS, None)], calls=["activity_log_alerts"],
           remediation=f"Monitor, Alerts, create an activity log alert on operation {op} scoped to the subscription.")
    def _f(ctx):
        hits = [a["name"] for a in ctx.list("activity_log_alerts", scoped=False) if _alert_matches(a, op, ctx.sub)]
        return [(PASS if hits else FAIL, "global", ctx.sub, f"Alert(s): {', '.join(hits)}" if hits else f"No enabled alert for {op}")]
    return _f


for _slug, _op, _label in ACTIVITY_ALERTS:
    _make_alert_check(_slug, _op, _label)


# Networking --------------------------------------------------------------------------

INTERNET = {"*", "0.0.0.0", "0.0.0.0/0", "internet", "any", "::/0"}


def _rule_ports(p):
    ranges = []
    for r in [p.get("destinationPortRange")] + list(p.get("destinationPortRanges") or []):
        if not r:
            continue
        if r == "*":
            ranges.append((0, 65535))
        elif "-" in r:
            a, b = r.split("-", 1)
            ranges.append((int(a), int(b)))
        else:
            ranges.append((int(r), int(r)))
    return ranges


def _open_rules(nsg, port=None, protocol=None):
    hits = []
    for rule in _p(nsg).get("securityRules", []):
        p = _p(rule)
        if p.get("access") != "Allow" or p.get("direction") != "Inbound":
            continue
        srcs = [p.get("sourceAddressPrefix")] + list(p.get("sourceAddressPrefixes") or [])
        if not any((s or "").lower() in INTERNET for s in srcs):
            continue
        proto = p.get("protocol", "*")
        if protocol and proto not in ("*", protocol):
            continue
        if port is None or any(a <= port <= b for a, b in _rule_ports(p)):
            hits.append(rule.get("name"))
    return hits


def _make_nsg_check(slug, title, port, protocol, sev):
    @check(id=f"azure.network.{slug}", cloud="azure", service="Networking", title=title, severity=sev,
           benchmarks=[(FOUNDATIONS, None)], calls=["nsgs"],
           remediation="Remove the rule or restrict its source to known addresses. Use Azure Bastion for admin access.")
    def _f(ctx):
        out = []
        for nsg in ctx.list("nsgs"):
            hits = _open_rules(nsg, port, protocol)
            out.append((FAIL if hits else PASS, nsg.get("location", ""), nsg["id"],
                        f"Open rules: {', '.join(hits)}" if hits else "No matching open rules"))
        return out
    return _f


_make_nsg_check("rdp_restricted", "RDP access from the internet is restricted", 3389, "Tcp", "high")
_make_nsg_check("ssh_restricted", "SSH access from the internet is restricted", 22, "Tcp", "high")
_make_nsg_check("udp_restricted", "UDP access from the internet is restricted", None, "Udp", "medium")
_make_nsg_check("http_restricted", "HTTP and HTTPS access from the internet is evaluated and restricted", 443, "Tcp", "low")


@check(id="azure.network.network_watcher", cloud="azure", service="Networking",
       title="Network Watcher is enabled in every region that has network resources", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=["network_watchers", "nsgs"],
       remediation="Enable Network Watcher for each listed region.")
def network_watcher(ctx):
    watched = {w.get("location", "").lower() for w in ctx.list("network_watchers", scoped=False)
               if _p(w).get("provisioningState") == "Succeeded"}
    used = {n.get("location", "").lower() for n in ctx.list("nsgs")}
    out = [(PASS if loc in watched else FAIL, loc, f"{ctx.sub}/networkWatcher/{loc}",
            "Enabled" if loc in watched else "Not enabled") for loc in sorted(used) if loc]
    return out or [(INFO, "global", ctx.sub, "No network security groups in scope")]


@check(id="azure.network.flow_log_retention", cloud="azure", service="Networking",
       title="Flow log retention is 90 days or more", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=["network_watchers", "flow_logs"],
       remediation="Set the flow log retention policy to 90 days or more, or 0 for indefinite.")
def flow_logs(ctx):
    out = []
    for w in ctx.list("network_watchers", scoped=False):
        for fl in ctx.list("flow_logs", scoped=True, id=w["id"]):
            rp = _p(fl).get("retentionPolicy") or {}
            days = rp.get("days", 0)
            ok = rp.get("enabled") and (days == 0 or days >= 90)
            out.append((PASS if ok else FAIL, fl.get("location", ""), fl["id"],
                        f"Retention enabled {rp.get('enabled')}, days {days}"))
    return out or [(MANUAL, "global", ctx.sub, "No flow logs found. Confirm whether flow logging is required.")]


@check(id="azure.network.bastion_present", cloud="azure", service="Networking",
       title="An Azure Bastion host exists for administrative access", severity="info",
       benchmarks=[(FOUNDATIONS, None)], calls=["bastion_hosts"], manual=True,
       remediation="Deploy Azure Bastion and remove direct RDP and SSH exposure.")
def bastion(ctx):
    hosts = ctx.list("bastion_hosts")
    return [(PASS if hosts else MANUAL, "global", ctx.sub,
             f"{len(hosts)} Bastion host(s)" if hosts else "No Bastion host. Confirm how admins reach VMs.")]


# Key Vault ---------------------------------------------------------------------------

def _vaults(ctx):
    return ctx.list("key_vaults")


@check(id="azure.keyvault.purge_protection", cloud="azure", service="Key Vault",
       title="Key vaults have soft delete and purge protection enabled", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["key_vaults"],
       remediation="Enable purge protection on the vault. It cannot be turned off afterwards.")
def kv_purge(ctx):
    out = []
    for v in _vaults(ctx):
        p = _p(v)
        ok = p.get("enablePurgeProtection") and p.get("enableSoftDelete", True)
        out.append((PASS if ok else FAIL, v.get("location", ""), v["id"],
                    f"Soft delete {p.get('enableSoftDelete', True)}, purge protection {bool(p.get('enablePurgeProtection'))}"))
    return out


@check(id="azure.keyvault.rbac", cloud="azure", service="Key Vault",
       title="Key vaults use the Azure RBAC permission model", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=["key_vaults"],
       remediation="Switch the vault access configuration to Azure role based access control.")
def kv_rbac(ctx):
    return [(PASS if _p(v).get("enableRbacAuthorization") else FAIL, v.get("location", ""), v["id"],
             "RBAC" if _p(v).get("enableRbacAuthorization") else "Access policies") for v in _vaults(ctx)]


@check(id="azure.keyvault.private_access", cloud="azure", service="Key Vault",
       title="Key vaults disable public network access or use private endpoints", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["key_vaults"],
       remediation="Disable public network access and add a private endpoint, or restrict the firewall to selected networks.")
def kv_private(ctx):
    out = []
    for v in _vaults(ctx):
        p = _p(v)
        pna = p.get("publicNetworkAccess", "Enabled")
        acl = (p.get("networkAcls") or {}).get("defaultAction", "Allow")
        ok = pna == "Disabled" or acl == "Deny"
        out.append((PASS if ok else FAIL, v.get("location", ""), v["id"],
                    f"Public network access {pna}, firewall default {acl}, private endpoints {len(p.get('privateEndpointConnections') or [])}"))
    return out


@check(id="azure.keyvault.logging", cloud="azure", service="Key Vault",
       title="Audit logging is enabled for key vaults", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["key_vaults", "resource_diagnostics"],
       remediation="Add a diagnostic setting that sends AuditEvent (or the audit category group) to a workspace or storage.")
def kv_logging(ctx):
    out = []
    for v in _vaults(ctx):
        try:
            ds = ctx.list("resource_diagnostics", scoped=False, id=v["id"])
        except AccessProblem as exc:
            warn_handled(ctx, exc)
            out.append((MANUAL, v.get("location", ""), v["id"], f"Could not read diagnostics: {exc}"))
            continue
        ok = any(lg.get("enabled") and (lg.get("category") == "AuditEvent" or lg.get("categoryGroup") in ("audit", "allLogs"))
                 for d in ds for lg in _p(d).get("logs", []))
        out.append((PASS if ok else FAIL, v.get("location", ""), v["id"], "Audit logs exported" if ok else "No audit log export"))
    return out
