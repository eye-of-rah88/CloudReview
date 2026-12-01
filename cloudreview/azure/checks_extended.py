# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""CIS Azure Foundations 5.0.0 additions that need code, and CloudReview extended Azure checks.

Simple property checks (for example Container Registry admin user, Redis TLS or
storage public network access) are declarative rules in the check packs under
packs/. The checks here need more than one call or some logic.
"""

from __future__ import annotations

from datetime import datetime, timezone

from ..engine import FAIL, MANUAL, PASS, CallError, check, warn_handled
from .client import AccessProblem

FOUNDATIONS = "azure-foundations"
COMPUTE = "azure-compute"
STORAGE = "azure-storage"
EXTENDED = "azure-extended"


def _p(r):
    return r.get("properties", {}) or {}


# AKS ---------------------------------------------------------------------------------

@check(id="azure.aks.api_not_public", cloud="azure", service="AKS",
       title="AKS API servers are private or limited to authorised IP ranges", severity="high",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["aks_clusters"],
       remediation="Make the cluster private, or set authorised IP ranges on the API server.")
def aks_public(ctx):
    out = []
    for c in ctx.list("aks_clusters"):
        a = _p(c).get("apiServerAccessProfile") or {}
        ok = a.get("enablePrivateCluster") or bool(a.get("authorizedIPRanges"))
        out.append((PASS if ok else FAIL, c.get("location", ""), c["id"],
                    "Private cluster" if a.get("enablePrivateCluster") else
                    f"Authorised ranges {', '.join(a.get('authorizedIPRanges') or []) or 'none, open to the internet'}"))
    return out


@check(id="azure.aks.entra_rbac", cloud="azure", service="AKS",
       title="AKS clusters use Entra ID authentication with Kubernetes RBAC and no local accounts", severity="high",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["aks_clusters"],
       remediation="Enable Entra ID integration, Kubernetes RBAC and 'disable local accounts'. The local admin "
                   "kubeconfig gives cluster admin to anyone with listClusterAdminCredential.")
def aks_auth(ctx):
    out = []
    for c in ctx.list("aks_clusters"):
        p = _p(c)
        missing = []
        if not p.get("enableRBAC"):
            missing.append("Kubernetes RBAC")
        if not p.get("aadProfile"):
            missing.append("Entra ID integration")
        if not p.get("disableLocalAccounts"):
            missing.append("local accounts disabled")
        out.append((FAIL if missing else PASS, c.get("location", ""), c["id"],
                    f"Missing {', '.join(missing)}" if missing else "Entra ID with RBAC, no local accounts"))
    return out


@check(id="azure.aks.network_policy", cloud="azure", service="AKS",
       title="AKS clusters have a network policy engine", severity="medium",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["aks_clusters"],
       remediation="Create clusters with a network policy engine (Azure, Calico or Cilium) and restrict pod traffic.")
def aks_netpol(ctx):
    return [(PASS if (_p(c).get("networkProfile") or {}).get("networkPolicy") else FAIL, c.get("location", ""), c["id"],
             f"Network policy {(_p(c).get('networkProfile') or {}).get('networkPolicy') or 'none'}") for c in ctx.list("aks_clusters")]


@check(id="azure.aks.defender_and_policy", cloud="azure", service="AKS",
       title="AKS clusters run Defender for Containers sensors and Azure Policy", severity="medium",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["aks_clusters"],
       remediation="Enable the Defender sensor and the Azure Policy add on.")
def aks_defender(ctx):
    out = []
    for c in ctx.list("aks_clusters"):
        p = _p(c)
        defender = (((p.get("securityProfile") or {}).get("defender") or {}).get("securityMonitoring") or {}).get("enabled")
        policy = ((p.get("addonProfiles") or {}).get("azurepolicy") or {}).get("enabled")
        out.append((PASS if defender and policy else FAIL, c.get("location", ""), c["id"],
                    f"Defender sensor {bool(defender)}, Azure Policy add on {bool(policy)}"))
    return out


# Role assignments --------------------------------------------------------------------

ROLE_CALLS = ["role_assignments", "role_definitions"]


def _role_names(ctx):
    return {r["id"].rsplit("/", 1)[-1].lower(): _p(r).get("roleName") for r in ctx.list("role_definitions", scoped=False)}


def _assignments(ctx, role_name, at_sub_only=True):
    names = _role_names(ctx)
    out = []
    for a in ctx.list("role_assignments", scoped=False):
        p = _p(a)
        rname = names.get(p.get("roleDefinitionId", "").rsplit("/", 1)[-1].lower())
        scope = p.get("scope", "").lower().rstrip("/")
        if rname == role_name and (not at_sub_only or scope in (f"/subscriptions/{ctx.sub}".lower(), "/")
                                   or scope.startswith("/providers/microsoft.management/managementgroups")):
            out.append(p)
    return out


@check(id="azure.iam.owner_count", cloud="azure", service="Access control",
       title="There are between two and three subscription owners", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=ROLE_CALLS,
       remediation="Keep two or three owners (including inherited ones). Use Contributor or narrower roles for others.")
def owners(ctx):
    o = _assignments(ctx, "Owner")
    n = len({p.get("principalId") for p in o})
    kinds = sorted({p.get("principalType", "?") for p in o})
    return [(PASS if 2 <= n <= 3 else FAIL, "global", ctx.sub, f"{n} owner principal(s) ({', '.join(kinds) or 'none'})")]


@check(id="azure.iam.user_access_admin_restricted", cloud="azure", service="Access control",
       title="User Access Administrator is not permanently assigned at subscription scope or above", severity="high",
       benchmarks=[(FOUNDATIONS, None)], calls=ROLE_CALLS,
       remediation="Remove standing User Access Administrator assignments. Global Administrators who elevated access "
                   "at root scope should remove it straight after use.")
def uaa(ctx):
    a = _assignments(ctx, "User Access Administrator")
    root = [p for p in a if p.get("scope") == "/"]
    if not a:
        return [(PASS, "global", ctx.sub, "No User Access Administrator assignments")]
    return [(FAIL, "global", p.get("principalId"), f"User Access Administrator at {p.get('scope')}"
             + (" (root scope, usually from 'elevate access')" if p in root else "")) for p in a]


@check(id="azure.iam.privileged_service_principals", cloud="azure", service="Access control",
       title="Service principals and managed identities with Owner or access admin rights are justified",
       severity="high", benchmarks=[(EXTENDED, None)], calls=ROLE_CALLS, manual=True,
       remediation="Give workload identities the narrowest role they need. Anyone who controls an app's credentials, or "
                   "can run code where a managed identity lives, inherits its role.")
def priv_sps(ctx):
    out = []
    for role in ("Owner", "User Access Administrator", "Role Based Access Control Administrator", "Contributor"):
        for p in _assignments(ctx, role):
            if p.get("principalType") == "ServicePrincipal":
                out.append((MANUAL if role == "Contributor" else FAIL, "global", p.get("principalId"),
                            f"Service principal or managed identity holds {role} at {p.get('scope')}"))
    return out or [(PASS, "global", ctx.sub, "No workload identity holds Owner, Contributor or access admin roles")]


@check(id="azure.iam.subscription_transfer_blocked", cloud="azure", service="Access control",
       title="Subscriptions cannot be moved in or out of the tenant without approval", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["subscription_tenant_policy"],
       remediation="In Subscriptions, Manage policies, block subscriptions leaving and entering the tenant, and list "
                   "only the exempted users who need it.")
def transfer(ctx):
    if not getattr(ctx, "is_first_in_tenant", True):
        return []
    try:
        p = _p(ctx.get("subscription_tenant_policy"))
    except AccessProblem as exc:
        warn_handled(ctx, exc)
        return [(MANUAL, "tenant", "subscription policy", "Could not read the tenant subscription policy. Check it in the portal.")]
    ok = p.get("blockSubscriptionsLeavingTenant") and p.get("blockSubscriptionsIntoTenant")
    return [(PASS if ok else FAIL, "tenant", "subscription policy",
             f"Leaving blocked {p.get('blockSubscriptionsLeavingTenant')}, entering blocked {p.get('blockSubscriptionsIntoTenant')}, "
             f"{len(p.get('exemptedPrincipals') or [])} exempted")]


# Networking --------------------------------------------------------------------------

SPECIAL_SUBNETS = {"gatewaysubnet", "azurefirewallsubnet", "azurefirewallmanagementsubnet", "azurebastionsubnet",
                   "routeserversubnet"}


@check(id="azure.network.subnets_have_nsg", cloud="azure", service="Networking",
       title="Subnets are associated with a network security group", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["virtual_networks"],
       remediation="Associate an NSG with every subnet except those Azure does not allow (gateway, firewall, route server).")
def subnets_nsg(ctx):
    out = []
    for vn in ctx.list("virtual_networks"):
        for s in _p(vn).get("subnets") or []:
            if s.get("name", "").lower() in SPECIAL_SUBNETS:
                continue
            ok = bool(_p(s).get("networkSecurityGroup"))
            out.append((PASS if ok else FAIL, vn.get("location", ""), s.get("id", s.get("name")), "NSG attached" if ok else "No NSG"))
    return out


@check(id="azure.monitor.alert_service_health", cloud="azure", service="Monitor",
       title="An activity log alert exists for Service Health", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=["activity_log_alerts"],
       remediation="Create a Service Health alert for the subscription.")
def service_health(ctx):
    hits = []
    for a in ctx.list("activity_log_alerts", scoped=False):
        p = _p(a)
        if not p.get("enabled", True):
            continue
        conds = (p.get("condition") or {}).get("allOf", [])
        if any(c.get("field") == "category" and (c.get("equals") or "").lower() == "servicehealth" for c in conds):
            hits.append(a.get("name"))
    return [(PASS if hits else FAIL, "global", ctx.sub, f"Alert(s): {', '.join(hits)}" if hits else "No Service Health alert")]


# App Service -------------------------------------------------------------------------

@check(id="azure.appservice.authentication", cloud="azure", service="App Service",
       title="App Service authentication is enabled where apps should not be anonymous", severity="low",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["web_apps", "web_auth_v2"], manual=True,
       remediation="Turn on App Service authentication with Entra ID for internal apps, or confirm the app "
                   "authenticates users itself.")
def app_auth(ctx):
    out = []
    for app in ctx.list("web_apps"):
        try:
            s = _p(ctx.get("web_auth_v2", id=app["id"]))
        except AccessProblem as exc:
            warn_handled(ctx, exc)
            out.append((MANUAL, app.get("location", ""), app["id"], f"Could not read authentication settings. {exc.code}"))
            continue
        on = (s.get("platform") or {}).get("enabled")
        out.append((PASS if on else MANUAL, app.get("location", ""), app["id"],
                    "Built in authentication on" if on else "Built in authentication off. Confirm the app handles sign in."))
    return out


@check(id="azure.appservice.cors_not_wildcard", cloud="azure", service="App Service",
       title="App Service CORS does not allow every origin", severity="medium",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["web_apps", "web_config"],
       remediation="Replace '*' in CORS allowed origins with the specific origins that need access.")
def cors(ctx):
    out = []
    for app in ctx.list("web_apps"):
        origins = ((_p(ctx.get("web_config", id=app["id"])).get("cors") or {}).get("allowedOrigins")) or []
        bad = "*" in origins
        out.append((FAIL if bad else PASS, app.get("location", ""), app["id"],
                    "CORS allows any origin" if bad else f"{len(origins)} allowed origin(s)"))
    return out


# Key Vault items (opt in, data plane metadata only) -------------------------------------

def _vault_items(ctx, vault, key):
    uri = (_p(vault).get("vaultUri") or "").rstrip("/")
    if not uri:
        return None, "no vault URI"
    try:
        return ctx.list(key, scoped=False, vault=uri), ""
    except CallError as exc:
        warn_handled(ctx, exc)
        return None, f"{exc.code or exc.http_status}. Needs Key Vault Reader (RBAC) or List permission, and network access to the vault."


def _exp_checks(ctx, key, label):
    out = []
    for v in ctx.list("key_vaults"):
        items, err = _vault_items(ctx, v, key)
        loc = v.get("location", "")
        if items is None:
            out.append((MANUAL, loc, v["id"], f"Could not list {label}. {err}"))
            continue
        for it in items:
            attrs = it.get("attributes") or {}
            if not attrs.get("enabled", True) or it.get("managed"):
                continue
            name = it.get("kid") or it.get("id")
            out.append((PASS if attrs.get("exp") else FAIL, loc, name,
                        "Has an expiry date" if attrs.get("exp") else "No expiry date"))
    return out


KV_RBAC_NOTE = "Requires keyvault_items = true in scope.toml (or --keyvault-items)."


@check(id="azure.keyvault.key_expiry", cloud="azure", service="Key Vault",
       title="Every enabled Key Vault key has an expiry date", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["key_vaults", "kv_keys"], opt_in="keyvault_items",
       rationale=KV_RBAC_NOTE, remediation="Set an expiry date on each key and use a rotation policy.")
def kv_key_exp(ctx):
    return _exp_checks(ctx, "kv_keys", "keys")


@check(id="azure.keyvault.secret_expiry", cloud="azure", service="Key Vault",
       title="Every enabled Key Vault secret has an expiry date", severity="medium",
       benchmarks=[(FOUNDATIONS, None)], calls=["key_vaults", "kv_secrets"], opt_in="keyvault_items",
       rationale=KV_RBAC_NOTE, remediation="Set an expiry date on each secret and rotate it before then.")
def kv_secret_exp(ctx):
    return _exp_checks(ctx, "kv_secrets", "secrets")


@check(id="azure.keyvault.certificate_validity", cloud="azure", service="Key Vault",
       title="Key Vault certificates are valid for 12 months or less", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=["key_vaults", "kv_certificates"], opt_in="keyvault_items",
       rationale=KV_RBAC_NOTE, remediation="Issue certificates with a validity of 12 months or less and auto renew them.")
def kv_cert_validity(ctx):
    out = []
    for v in ctx.list("key_vaults"):
        items, err = _vault_items(ctx, v, "kv_certificates")
        if items is None:
            out.append((MANUAL, v.get("location", ""), v["id"], f"Could not list certificates. {err}"))
            continue
        for it in items:
            a = it.get("attributes") or {}
            if a.get("nbf") and a.get("exp"):
                months = (a["exp"] - a["nbf"]) / (86400 * 30.4)
                out.append((PASS if months <= 12.5 else FAIL, v.get("location", ""), it.get("id"),
                            f"Valid for about {months:.0f} months, expires "
                            f"{datetime.fromtimestamp(a['exp'], timezone.utc).date().isoformat()}"))
    return out
