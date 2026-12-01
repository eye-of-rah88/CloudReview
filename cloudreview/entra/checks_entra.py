# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Entra ID tenant checks.

Covers the identity section of the CIS Microsoft Azure Foundations benchmark plus the
areas attackers use most against Entra ID: Conditional Access gaps, guest and
external access, dynamic group rules, privileged roles, applications with powerful
permissions or long lived credentials, consent grants and federation.

Each check runs once per tenant. Nothing here reads mail, files, secrets or sign in
logs, and credential checks only read dates, never secret values.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from ..engine import FAIL, INFO, MANUAL, PASS, AccessProblem, CallError, check, warn_handled

AZF = "azure-foundations"
ER = "entra-review"
T = "tenant"

GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
AZURE_MANAGEMENT_APP = "797f4846-ba00-4fd7-ba43-dac1f8f63013"
MS_GRAPH_APP = "00000003-0000-0000-c000-000000000000"
MICROSOFT_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
GUEST_MOST_RESTRICTED = "2af84b1e-32c8-42b7-82bc-daa82404023b"
GUEST_LIMITED = "10dae51f-b6af-4016-8d66-8c2a99b929b3"

# Microsoft Graph application permissions that give a path to tenant takeover or bulk data access.
HIGH_RISK_APP_PERMISSIONS = {
    "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All",
    "Directory.ReadWrite.All", "Domain.ReadWrite.All", "Group.ReadWrite.All", "GroupMember.ReadWrite.All",
    "User.ReadWrite.All", "UserAuthenticationMethod.ReadWrite.All", "Policy.ReadWrite.ConditionalAccess",
    "Policy.ReadWrite.AuthenticationMethod", "Organization.ReadWrite.All", "ServicePrincipalEndpoint.ReadWrite.All",
    "PrivilegedAccess.ReadWrite.AzureADGroup", "RoleManagementPolicy.ReadWrite.Directory",
    "Mail.ReadWrite", "Mail.Send", "Mail.Read", "Files.ReadWrite.All", "Files.Read.All", "Sites.FullControl.All",
    "Sites.ReadWrite.All", "Sites.Read.All", "User.Invite.All",
}
# Delegated scopes that are dangerous when an admin consents for every user.
HIGH_RISK_DELEGATED = {
    "Directory.ReadWrite.All", "Directory.AccessAsUser.All", "RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All", "User.ReadWrite.All", "Group.ReadWrite.All",
    "Mail.ReadWrite", "Mail.Read", "Mail.Send", "Files.ReadWrite.All", "Files.Read.All", "Sites.ReadWrite.All",
    "Sites.Read.All", "full_access_as_user", "EWS.AccessAsUser.All", "Policy.ReadWrite.ConditionalAccess",
}


def _now():
    return datetime.now(timezone.utc)


def _ts(v):
    if not v:
        return None
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")[:32])
    except ValueError:
        return None


def _days(a, b):
    if not a or not b:
        return None
    return (b - a).days


# Conditional Access helpers ----------------------------------------------------------

def _policies(ctx):
    return ctx.list("graph_conditional_access")


def _enabled(ctx):
    return [p for p in _policies(ctx) if p.get("state") == "enabled"]


def _cond(p):
    return p.get("conditions") or {}


def _users(p):
    return _cond(p).get("users") or {}


def _apps(p):
    return _cond(p).get("applications") or {}


def _grant(p):
    return p.get("grantControls") or {}


def _requires_mfa(p):
    g = _grant(p)
    return "mfa" in (g.get("builtInControls") or []) or bool(g.get("authenticationStrength"))


def _blocks(p):
    return "block" in (_grant(p).get("builtInControls") or [])


def _all_users(p):
    return "All" in (_users(p).get("includeUsers") or [])


def _all_apps(p):
    return "All" in (_apps(p).get("includeApplications") or [])


def _client_ok(p, wanted=("browser", "mobileAppsAndDesktopClients")):
    types = _cond(p).get("clientAppTypes") or ["all"]
    return "all" in types or all(w in types for w in wanted)


def _exclusions(p):
    u = _users(p)
    parts = []
    for k, label in (("excludeUsers", "users"), ("excludeGroups", "groups"), ("excludeRoles", "roles")):
        n = len(u.get(k) or [])
        if n:
            parts.append(f"{n} {label}")
    if u.get("excludeGuestsOrExternalUsers"):
        parts.append("guests or external users")
    return parts


def _names(ps):
    return ", ".join(sorted(p.get("displayName", p.get("id", "?")) for p in ps))[:600]


def _ca_result(ctx, matches, what, sev_fail=FAIL):
    if ctx.get("graph_security_defaults").get("isEnabled"):
        return [(PASS, T, "securityDefaults", f"Security defaults are on, which covers {what}")]
    if matches:
        ex = [f"{p.get('displayName')} excludes {', '.join(_exclusions(p))}" for p in matches if _exclusions(p)]
        detail = f"Enforced by {_names(matches)}"
        if ex:
            detail += ". Exclusions to review: " + "; ".join(ex)[:500]
        return [(PASS, T, "conditionalAccess", detail)]
    return [(sev_fail, T, "conditionalAccess", f"No enabled Conditional Access policy enforces {what}")]


CA_CALLS = ["graph_security_defaults", "graph_conditional_access"]


@check(id="entra.security_defaults_or_ca", cloud="entra", service="Entra ID",
       title="Security defaults are enabled, or Conditional Access policies are in force", severity="high",
       benchmarks=[(AZF, None), (ER, None)], calls=CA_CALLS,
       remediation="Enable security defaults, or build Conditional Access policies that require MFA for all users.")
def security_defaults(ctx):
    if ctx.get("graph_security_defaults").get("isEnabled"):
        return [(PASS, T, "securityDefaults", "Security defaults are enabled")]
    on = _enabled(ctx)
    if on:
        return [(PASS, T, "conditionalAccess", f"Security defaults off, {len(on)} enabled Conditional Access policies")]
    return [(FAIL, T, "conditionalAccess", "Security defaults off and no enabled Conditional Access policies")]


@check(id="entra.ca.mfa_all_users", cloud="entra", service="Conditional Access",
       title="A Conditional Access policy requires MFA for all users and all apps", severity="high",
       benchmarks=[(AZF, None), (ER, None)], calls=CA_CALLS,
       remediation="Create a policy for All users and All resources that grants access only with MFA or an "
                   "authentication strength. Keep exclusions to two break glass accounts.")
def ca_mfa_all(ctx):
    m = [p for p in _enabled(ctx) if _all_users(p) and _all_apps(p) and _requires_mfa(p) and _client_ok(p)]
    return _ca_result(ctx, m, "MFA for all users")


@check(id="entra.ca.mfa_admins", cloud="entra", service="Conditional Access",
       title="A Conditional Access policy requires MFA for administrator roles", severity="critical",
       benchmarks=[(ER, None)], calls=CA_CALLS,
       remediation="Create a policy that includes the privileged directory roles (at least Global Administrator) "
                   "for All resources and requires MFA or a phishing resistant authentication strength.")
def ca_mfa_admins(ctx):
    m = [p for p in _enabled(ctx) if _requires_mfa(p) and _all_apps(p)
         and (_all_users(p) or GLOBAL_ADMIN in (_users(p).get("includeRoles") or []))
         and GLOBAL_ADMIN not in (_users(p).get("excludeRoles") or [])]
    return _ca_result(ctx, m, "MFA for administrators")


@check(id="entra.ca.mfa_azure_management", cloud="entra", service="Conditional Access",
       title="MFA is required for Azure management (portal, CLI, PowerShell)", severity="high",
       benchmarks=[(AZF, None), (ER, None)], calls=CA_CALLS,
       remediation="Create a policy for All users that targets the Windows Azure Service Management API app "
                   f"({AZURE_MANAGEMENT_APP}) or All resources and requires MFA.")
def ca_mfa_arm(ctx):
    m = [p for p in _enabled(ctx) if _requires_mfa(p) and _all_users(p)
         and (_all_apps(p) or AZURE_MANAGEMENT_APP in (_apps(p).get("includeApplications") or []))]
    return _ca_result(ctx, m, "MFA for Azure management")


@check(id="entra.ca.mfa_admin_portals", cloud="entra", service="Conditional Access",
       title="MFA is required to access Microsoft admin portals", severity="high",
       benchmarks=[(AZF, None), (ER, None)], calls=CA_CALLS,
       remediation="Create a policy for All users that targets Microsoft Admin Portals and requires MFA.")
def ca_mfa_portals(ctx):
    m = [p for p in _enabled(ctx) if _requires_mfa(p) and _all_users(p)
         and (_all_apps(p) or "MicrosoftAdminPortals" in (_apps(p).get("includeApplications") or []))]
    return _ca_result(ctx, m, "MFA for admin portals")


@check(id="entra.ca.block_legacy_auth", cloud="entra", service="Conditional Access",
       title="Legacy authentication is blocked", severity="high",
       benchmarks=[(ER, None)], calls=CA_CALLS,
       remediation="Create a policy for All users and All resources with client apps Exchange ActiveSync and "
                   "Other clients, set to Block access.")
def ca_legacy(ctx):
    m = [p for p in _enabled(ctx) if _blocks(p) and _all_users(p)
         and {"exchangeActiveSync", "other"} <= set(_cond(p).get("clientAppTypes") or [])]
    return _ca_result(ctx, m, "a block on legacy authentication")


@check(id="entra.ca.signin_risk", cloud="entra", service="Conditional Access",
       title="Risky sign ins require MFA or are blocked", severity="medium",
       benchmarks=[(AZF, None), (ER, None)], calls=CA_CALLS,
       remediation="Create a sign in risk policy (needs Entra ID P2) for All users that requires MFA at medium "
                   "and high risk.")
def ca_signin_risk(ctx):
    m = [p for p in _enabled(ctx) if (_cond(p).get("signInRiskLevels") or []) and (_requires_mfa(p) or _blocks(p))]
    return _ca_result(ctx, m, "a response to risky sign ins")


@check(id="entra.ca.user_risk", cloud="entra", service="Conditional Access",
       title="High risk users must change their password or are blocked", severity="medium",
       benchmarks=[(ER, None)], calls=CA_CALLS,
       remediation="Create a user risk policy (needs Entra ID P2) for All users that requires a secure password "
                   "change at high risk.")
def ca_user_risk(ctx):
    m = [p for p in _enabled(ctx) if (_cond(p).get("userRiskLevels") or [])
         and ("passwordChange" in (_grant(p).get("builtInControls") or []) or _blocks(p) or _requires_mfa(p))]
    return _ca_result(ctx, m, "a response to risky users")


@check(id="entra.ca.device_code_flow", cloud="entra", service="Conditional Access",
       title="Device code flow is blocked except where needed", severity="high",
       benchmarks=[(AZF, None), (ER, None)], calls=CA_CALLS,
       remediation="Create a policy for All users and All resources with the authentication flows condition set to "
                   "device code flow, set to Block access. Exclude only the accounts that need it.")
def ca_device_code(ctx):
    m = [p for p in _enabled(ctx) if _blocks(p) and "deviceCodeFlow" in
         str(((_cond(p).get("authenticationFlows") or {}).get("transferMethods") or ""))]
    return _ca_result(ctx, m, "a block on device code flow (used in device code phishing)")


@check(id="entra.ca.trusted_locations", cloud="entra", service="Conditional Access",
       title="Trusted named locations are defined", severity="low",
       benchmarks=[(AZF, None), (ER, None)], calls=["graph_named_locations"], manual=True,
       remediation="Define the organisation's egress IP ranges as a trusted named location.")
def ca_locations(ctx):
    locs = ctx.list("graph_named_locations")
    trusted = [n for n in locs if n.get("isTrusted")]
    countries = [n for n in locs if n.get("countriesAndRegions")]
    if trusted:
        wide = [n.get("displayName") for n in trusted for r in (n.get("ipRanges") or [])
                if str(r.get("cidrAddress", "")).endswith(("/0", "/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8"))]
        if wide:
            return [(FAIL, T, "namedLocations", f"Trusted location(s) with very wide ranges: {', '.join(wide)}")]
        return [(PASS, T, "namedLocations", f"{len(trusted)} trusted IP location(s), {len(countries)} country location(s)")]
    return [(MANUAL, T, "namedLocations", f"No trusted IP locations. {len(countries)} country location(s). Confirm this is intended.")]


@check(id="entra.ca.report_only", cloud="entra", service="Conditional Access",
       title="No important Conditional Access policy is left in report only mode", severity="medium",
       benchmarks=[(ER, None)], calls=["graph_conditional_access"], manual=True,
       remediation="Review report only and disabled policies. Turn on the ones that were meant to protect the tenant.")
def ca_report_only(ctx):
    pols = _policies(ctx)
    ro = [p for p in pols if p.get("state") == "enabledForReportingButNotEnforced"]
    off = [p for p in pols if p.get("state") == "disabled"]
    if not ro and not off:
        return [(PASS, T, "conditionalAccess", f"All {len(pols)} policies are enforced")]
    return [(MANUAL, T, "conditionalAccess", f"Report only: {_names(ro) or 'none'}. Disabled: {_names(off) or 'none'}")]


@check(id="entra.ca.exclusions", cloud="entra", service="Conditional Access",
       title="Conditional Access exclusions are limited and reviewed", severity="medium",
       benchmarks=[(ER, None)], calls=["graph_conditional_access"], manual=True,
       remediation="Keep exclusions to two monitored break glass accounts. Move other exclusions into narrowly scoped "
                   "policies. Accounts excluded from MFA are prime targets for password spraying.")
def ca_exclusions(ctx):
    out = []
    for p in _enabled(ctx):
        ex = _exclusions(p)
        if ex and (_requires_mfa(p) or _blocks(p)):
            out.append((MANUAL, T, p.get("displayName", p.get("id")), "Excludes " + ", ".join(ex)))
    return out or [(PASS, T, "conditionalAccess", "No enabled MFA or block policy has exclusions")]


@check(id="entra.ca.geo_block", cloud="entra", service="Conditional Access",
       title="A location based block policy is considered", severity="low",
       benchmarks=[(AZF, None), (ER, None)], calls=["graph_conditional_access"], manual=True,
       remediation="Consider blocking sign ins from countries the organisation does not operate in.")
def ca_geo(ctx):
    m = [p for p in _enabled(ctx) if _blocks(p) and (_cond(p).get("locations") or {}).get("includeLocations")]
    return [(PASS, T, "conditionalAccess", f"Location block: {_names(m)}")] if m else \
        [(MANUAL, T, "conditionalAccess", "No enabled location based block policy. Confirm this is a conscious decision.")]


# Authorization policy ----------------------------------------------------------------

def _authz(ctx):
    return ctx.get("graph_authorization_policy")


def _dp(ctx, key):
    return (_authz(ctx).get("defaultUserRolePermissions") or {}).get(key)


def _authz_check(cid, title, key, sev, rem, cis=True):
    @check(id=f"entra.{cid}", cloud="entra", service="Entra ID", title=title, severity=sev,
           benchmarks=([(AZF, None)] if cis else []) + [(ER, None)], calls=["graph_authorization_policy"],
           remediation=rem)
    def _f(ctx):
        v = _dp(ctx, key)
        return [(PASS if v is False else FAIL, T, "authorizationPolicy", f"{key} is {v}")]
    return _f


_authz_check("users_cannot_register_apps", "Users cannot register applications", "allowedToCreateApps", "medium",
             "User settings, set 'Users can register applications' to No.")
_authz_check("users_cannot_create_tenants", "Non admin users cannot create tenants", "allowedToCreateTenants", "low",
             "User settings, set 'Restrict non-admin users from creating tenants' to Yes.")
_authz_check("users_cannot_create_security_groups", "Users cannot create security groups",
             "allowedToCreateSecurityGroups", "low", "Groups, General, set 'Users can create security groups' to No.")
_authz_check("users_cannot_read_bitlocker_keys", "Users cannot read BitLocker keys of devices they own",
             "allowedToReadBitlockerKeysForOwnedDevice", "low",
             "Devices, Device settings, set 'Restrict users from recovering the BitLocker key(s) for their owned devices' to Yes.",
             cis=False)


@check(id="entra.guest_access_restricted", cloud="entra", service="External identities",
       title="Guest user access is restricted to their own directory objects", severity="medium",
       benchmarks=[(AZF, None), (ER, None)], calls=["graph_authorization_policy"],
       remediation="External Identities, External collaboration settings, set guest access to the most restricted option.")
def guest_access(ctx):
    rid = _authz(ctx).get("guestUserRoleId")
    label = {GUEST_MOST_RESTRICTED: "restricted", GUEST_LIMITED: "limited"}.get(rid, "the same as members")
    return [(PASS if rid == GUEST_MOST_RESTRICTED else FAIL, T, "authorizationPolicy", f"Guest access is {label}")]


@check(id="entra.guest_invites_restricted", cloud="entra", service="External identities",
       title="Only administrators can invite guest users", severity="medium",
       benchmarks=[(AZF, None), (ER, None)], calls=["graph_authorization_policy"],
       remediation="External collaboration settings, allow invites only from users in specific admin roles.")
def guest_invites(ctx):
    v = _authz(ctx).get("allowInvitesFrom")
    return [(PASS if v in ("adminsAndGuestInviters", "none") else FAIL, T, "authorizationPolicy", f"allowInvitesFrom is {v}")]


@check(id="entra.email_verified_join_off", cloud="entra", service="External identities",
       title="Email verified users cannot join the tenant by self service sign up", severity="medium",
       benchmarks=[(ER, None)], calls=["graph_authorization_policy"],
       remediation="Turn off allowEmailVerifiedUsersToJoinOrganization with the Microsoft Graph authorization policy.")
def email_join(ctx):
    v = _authz(ctx).get("allowEmailVerifiedUsersToJoinOrganization")
    return [(PASS if v is False else FAIL, T, "authorizationPolicy", f"allowEmailVerifiedUsersToJoinOrganization is {v}")]


@check(id="entra.user_consent_restricted", cloud="entra", service="Applications",
       title="Users cannot consent to applications, or only to verified publishers with low risk permissions",
       severity="high", benchmarks=[(AZF, None), (ER, None)], calls=["graph_authorization_policy"],
       remediation="Enterprise applications, Consent and permissions, set user consent to 'Do not allow user consent' "
                   "or to verified publishers for selected permissions, and turn on the admin consent workflow.")
def user_consent(ctx):
    pols = [p for p in (_dp(ctx, "permissionGrantPoliciesAssigned") or []) if "ManagePermissionGrantsForSelf" in p]
    if not pols:
        return [(PASS, T, "authorizationPolicy", "User consent is not allowed")]
    if any(p.endswith("microsoft-user-default-legacy") for p in pols):
        return [(FAIL, T, "authorizationPolicy", "Users can consent to any app for any permission they hold. "
                 "This enables illicit consent grant phishing.")]
    if all(p.endswith("microsoft-user-default-low") for p in pols):
        return [(PASS, T, "authorizationPolicy", "Users can consent only to verified publishers for low risk permissions")]
    return [(MANUAL, T, "authorizationPolicy", f"Custom consent policy assigned: {', '.join(pols)}")]


@check(id="entra.admin_consent_workflow", cloud="entra", service="Applications",
       title="The admin consent request workflow is turned on", severity="low",
       benchmarks=[(ER, None)], calls=["graph_admin_consent_policy"],
       remediation="Enterprise applications, Admin consent settings, let users request admin consent and name reviewers.")
def admin_consent(ctx):
    p = ctx.get("graph_admin_consent_policy")
    return [(PASS if p.get("isEnabled") else FAIL, T, "adminConsentRequestPolicy",
             f"Enabled {bool(p.get('isEnabled'))}, reviewers {len(p.get('reviewers') or [])}")]


# Directory settings ------------------------------------------------------------------

def _setting(ctx, template_name, name, default=None):
    for s in ctx.list("graph_group_settings"):
        if (s.get("displayName") or "").lower() == template_name.lower():
            for v in s.get("values") or []:
                if v.get("name") == name:
                    return v.get("value"), True
    return default, False


@check(id="entra.m365_group_creation_restricted", cloud="entra", service="Groups",
       title="Users cannot create Microsoft 365 groups", severity="low",
       benchmarks=[(AZF, None), (ER, None)], calls=["graph_group_settings"],
       remediation="Groups, General, set 'Users can create Microsoft 365 groups' to No, or restrict creation to a group "
                   "with the Group.Unified directory setting.")
def m365_groups(ctx):
    v, found = _setting(ctx, "Group.Unified", "EnableGroupCreation", "true")
    ok = str(v).lower() == "false"
    return [(PASS if ok else FAIL, T, "groupSettings/Group.Unified",
             f"EnableGroupCreation {v}" + ("" if found else " (default, no setting object)"))]


@check(id="entra.lockout_threshold", cloud="entra", service="Password protection",
       title="Smart lockout threshold is 10 or fewer failed sign ins", severity="medium",
       benchmarks=[(AZF, None), (ER, None)], calls=["graph_group_settings"],
       remediation="Authentication methods, Password protection, set the lockout threshold to 10 or fewer.")
def lockout_threshold(ctx):
    v, found = _setting(ctx, "Password Rule Settings", "LockoutThreshold", "10")
    ok = str(v).isdigit() and int(v) <= 10
    return [(PASS if ok else FAIL, T, "groupSettings/Password Rule Settings", f"LockoutThreshold {v}" + ("" if found else " (default)"))]


@check(id="entra.lockout_duration", cloud="entra", service="Password protection",
       title="Smart lockout duration is 60 seconds or more", severity="low",
       benchmarks=[(AZF, None), (ER, None)], calls=["graph_group_settings"],
       remediation="Authentication methods, Password protection, set the lockout duration to 60 seconds or more.")
def lockout_duration(ctx):
    v, found = _setting(ctx, "Password Rule Settings", "LockoutDurationInSeconds", "60")
    ok = str(v).isdigit() and int(v) >= 60
    return [(PASS if ok else FAIL, T, "groupSettings/Password Rule Settings", f"LockoutDurationInSeconds {v}" + ("" if found else " (default)"))]


@check(id="entra.banned_passwords", cloud="entra", service="Password protection",
       title="A custom banned password list is enforced", severity="medium",
       benchmarks=[(AZF, None), (ER, None)], calls=["graph_group_settings"],
       remediation="Authentication methods, Password protection, set 'Enforce custom list' to Yes and add organisation "
                   "specific words such as company, product and place names.")
def banned_pw(ctx):
    on, _ = _setting(ctx, "Password Rule Settings", "EnableBannedPasswordCheck", "false")
    words, _ = _setting(ctx, "Password Rule Settings", "BannedPasswordList", "")
    n = len([w for w in re.split(r"[\t,]", words or "") if w.strip()])
    ok = str(on).lower() == "true" and n > 0
    return [(PASS if ok else FAIL, T, "groupSettings/Password Rule Settings", f"Enforced {on}, {n} custom word(s)")]


@check(id="entra.device_join_mfa", cloud="entra", service="Devices",
       title="MFA is required to register or join devices", severity="medium",
       benchmarks=[(AZF, None), (ER, None)], calls=["graph_device_registration", "graph_conditional_access"],
       remediation="Require MFA through a Conditional Access policy on the user action 'Register or join devices', or "
                   "set 'Require Multifactor Authentication to register or join devices' to Yes.")
def device_mfa(ctx):
    pol = ctx.get("graph_device_registration")
    if pol.get("multiFactorAuthConfiguration") == "required":
        return [(PASS, T, "deviceRegistrationPolicy", "Device settings require MFA")]
    ca = [p for p in _enabled(ctx) if "urn:user:registerdevice" in (_apps(p).get("includeUserActions") or []) and _requires_mfa(p)]
    if ca:
        return [(PASS, T, "conditionalAccess", f"Enforced by {_names(ca)}")]
    return [(FAIL, T, "deviceRegistrationPolicy", "MFA is not required to join or register devices. Attackers with a "
             "password can register a device and obtain a Primary Refresh Token.")]


# Dynamic groups ----------------------------------------------------------------------

ATTACKER_CONTROLLED = re.compile(r"user\.(mail|userPrincipalName|otherMails|displayName|givenName|surname|"
                                 r"proxyAddresses|companyName|department|jobTitle|city|country)\b", re.I)


def dynamic_rule_risks(rule: str) -> list[str]:
    risks = []
    r = rule or ""
    if "device." not in r.lower() and not re.search(r"user\.userType\s+-eq\s+\"?Member\"?", r, re.I):
        risks.append("does not require userType Member, so guest accounts can match")
    m = ATTACKER_CONTROLLED.findall(r)
    if m and re.search(r"-(contains|match|startsWith|endsWith|notContains|notMatch|any)", r, re.I):
        risks.append(f"matches on {', '.join(sorted(set(x.lower() for x in m)))} with a partial match. Guests and some "
                     "users can set or choose these values")
    elif m:
        risks.append(f"uses {', '.join(sorted(set(x.lower() for x in m)))}, which guests or users may be able to influence")
    return risks


@check(id="entra.dynamic_groups.rules", cloud="entra", service="Groups",
       title="Dynamic group membership rules cannot be satisfied by guests or user controlled attributes",
       severity="high", benchmarks=[(ER, None)], calls=["graph_dynamic_groups"],
       remediation="Add (user.userType -eq \"Member\") to dynamic rules, and base membership on attributes only "
                   "administrators or HR systems can set, such as employeeId or extension attributes synced from HR.")
def dynamic_groups(ctx):
    out = []
    for g in ctx.list("graph_dynamic_groups"):
        risks = dynamic_rule_risks(g.get("membershipRule", ""))
        sec = g.get("securityEnabled")
        paused = g.get("membershipRuleProcessingState") == "Paused"
        name = g.get("displayName", g.get("id"))
        if risks:
            sev = FAIL if sec and any("guest" in r for r in risks) else MANUAL
            out.append((sev, T, name, f"Rule {g.get('membershipRule')!r} " + "; ".join(risks)
                        + (". Security group, so it may grant access." if sec else ".")))
        else:
            out.append((PASS, T, name, "Rule requires member users and uses no user controlled attributes"
                        + (" (processing paused)" if paused else "")))
    return out


# Privileged roles --------------------------------------------------------------------

def _role_defs(ctx):
    return {r["id"]: r for r in ctx.list("graph_role_definitions")}


def _priv_assignments(ctx):
    """Active assignments of privileged roles, each with its principal resolved."""
    if "priv" in ctx._cache:
        return ctx._cache["priv"]
    defs = _role_defs(ctx)
    out = []
    for a in ctx.list("graph_role_assignments"):
        d = defs.get(a.get("roleDefinitionId")) or {}
        if not (d.get("isPrivileged") or d.get("templateId") == GLOBAL_ADMIN or a.get("roleDefinitionId") == GLOBAL_ADMIN):
            continue
        try:
            obj = ctx.get("graph_directory_object", id=a["principalId"])
        except CallError as exc:
            warn_handled(ctx, exc)
            obj = {"id": a["principalId"]}
        out.append({"role": d.get("displayName", a.get("roleDefinitionId")),
                    "global_admin": d.get("templateId") == GLOBAL_ADMIN or a.get("roleDefinitionId") == GLOBAL_ADMIN,
                    "scope": a.get("directoryScopeId"), "principal": obj})
    ctx._cache["priv"] = out
    return out


def _ptype(o):
    return (o.get("@odata.type") or "").replace("#microsoft.graph.", "") or "unknown"


def _pname(o):
    return o.get("userPrincipalName") or o.get("displayName") or o.get("id", "?")


ROLE_CALLS = ["graph_role_definitions", "graph_role_assignments", "graph_directory_object"]


@check(id="entra.roles.global_admin_count", cloud="entra", service="Privileged access",
       title="Between two and four accounts hold Global Administrator", severity="high",
       benchmarks=[(AZF, None), (ER, None)], calls=ROLE_CALLS,
       remediation="Keep at least two (one a break glass account) and fewer than five Global Administrators. Use "
                   "least privileged roles and PIM for everyone else.")
def ga_count(ctx):
    gas = [a for a in _priv_assignments(ctx) if a["global_admin"]]
    n = len({a["principal"].get("id") for a in gas})
    names = ", ".join(sorted({_pname(a["principal"]) for a in gas}))[:500]
    ok = 2 <= n <= 4
    return [(PASS if ok else FAIL, T, "Global Administrator", f"{n} active holder(s): {names}")]


@check(id="entra.roles.no_guest_admins", cloud="entra", service="Privileged access",
       title="No guest accounts hold privileged directory roles", severity="critical",
       benchmarks=[(ER, None)], calls=ROLE_CALLS,
       remediation="Remove privileged roles from guest accounts. Use a member account in this tenant instead.")
def guest_admins(ctx):
    bad = [a for a in _priv_assignments(ctx) if _ptype(a["principal"]) == "user"
           and (a["principal"].get("userType") == "Guest" or "#EXT#" in (a["principal"].get("userPrincipalName") or ""))]
    return [(FAIL, T, _pname(a["principal"]), f"Guest holds {a['role']}") for a in bad] or \
        [(PASS, T, "directoryRoles", "No guest holds a privileged role")]


@check(id="entra.roles.no_disabled_admins", cloud="entra", service="Privileged access",
       title="No disabled accounts keep privileged directory roles", severity="medium",
       benchmarks=[(AZF, None), (ER, None)], calls=ROLE_CALLS,
       remediation="Remove role assignments from disabled accounts. Re-enabling such an account restores admin access.")
def disabled_admins(ctx):
    bad = [a for a in _priv_assignments(ctx) if _ptype(a["principal"]) == "user" and a["principal"].get("accountEnabled") is False]
    return [(FAIL, T, _pname(a["principal"]), f"Disabled account holds {a['role']}") for a in bad] or \
        [(PASS, T, "directoryRoles", "No disabled account holds a privileged role")]


@check(id="entra.roles.no_synced_admins", cloud="entra", service="Privileged access",
       title="Privileged roles are held by cloud only accounts, not accounts synced from on premises",
       severity="high", benchmarks=[(ER, None)], calls=ROLE_CALLS,
       remediation="Give administrators separate cloud only accounts so that a compromise of on premises Active "
                   "Directory cannot be used to take over the tenant.")
def synced_admins(ctx):
    bad = [a for a in _priv_assignments(ctx) if _ptype(a["principal"]) == "user" and a["principal"].get("onPremisesSyncEnabled")]
    return [(FAIL, T, _pname(a["principal"]), f"Synced account holds {a['role']}") for a in bad] or \
        [(PASS, T, "directoryRoles", "No synced account holds a privileged role")]


@check(id="entra.roles.service_principal_admins", cloud="entra", service="Privileged access",
       title="Service principals holding privileged directory roles are known and justified", severity="high",
       benchmarks=[(ER, None)], calls=ROLE_CALLS, manual=True,
       remediation="Remove privileged directory roles from applications unless essential. Anyone who can add a "
                   "credential to such an app (its owners, Application Administrators) inherits the role.")
def sp_admins(ctx):
    sps = [a for a in _priv_assignments(ctx) if _ptype(a["principal"]) == "servicePrincipal"]
    groups = [a for a in _priv_assignments(ctx) if _ptype(a["principal"]) == "group"]
    out = [(MANUAL, T, _pname(a["principal"]), f"Service principal holds {a['role']}") for a in sps]
    out += [(MANUAL, T, _pname(a["principal"]), f"Group holds {a['role']}. Review its owners and members.") for a in groups]
    return out or [(PASS, T, "directoryRoles", "No service principal or group holds a privileged role")]


@check(id="entra.roles.pim_in_use", cloud="entra", service="Privileged access",
       title="Privileged roles are mainly eligible through PIM rather than permanently active", severity="medium",
       benchmarks=[(ER, None)], calls=ROLE_CALLS + ["graph_role_eligibility"],
       remediation="Use Privileged Identity Management (Entra ID P2) so admins activate roles just in time.")
def pim(ctx):
    active = [a for a in _priv_assignments(ctx) if _ptype(a["principal"]) == "user"]
    try:
        elig = ctx.list("graph_role_eligibility")
    except CallError as exc:
        warn_handled(ctx, exc)
        return [(MANUAL, T, "PIM", f"Could not read eligible assignments, often because PIM is not licensed. {exc.code}")]
    if elig and len(active) <= 4:
        return [(PASS, T, "PIM", f"{len(elig)} eligible assignment(s), {len(active)} permanently active privileged user(s)")]
    return [(FAIL, T, "PIM", f"{len(elig)} eligible assignment(s), {len(active)} permanently active privileged user(s)")]


# Applications ------------------------------------------------------------------------

def _sps(ctx):
    return ctx.list("graph_service_principals")


@check(id="entra.apps.high_risk_app_permissions", cloud="entra", service="Applications",
       title="Applications with high risk Microsoft Graph application permissions are known and justified",
       severity="critical", benchmarks=[(ER, None)],
       calls=["graph_service_principals", "graph_app_role_assigned_to"],
       remediation="Remove application permissions the app does not need. Whoever controls the app's credentials can "
                   "use these permissions without any user signing in.")
def app_perms(ctx):
    sps = _sps(ctx)
    graph = next((s for s in sps if s.get("appId") == MS_GRAPH_APP), None)
    if not graph:
        return [(INFO, T, "Microsoft Graph", "Microsoft Graph service principal not found")]
    roles = {r["id"]: r.get("value") for r in graph.get("appRoles") or []}
    by_sp = {s["id"]: s for s in sps}
    hits = {}
    for a in ctx.list("graph_app_role_assigned_to", id=graph["id"]):
        val = roles.get(a.get("appRoleId"))
        if val in HIGH_RISK_APP_PERMISSIONS:
            hits.setdefault(a.get("principalId"), []).append(val)
    out = []
    for pid, perms in hits.items():
        sp = by_sp.get(pid, {})
        owner = "Microsoft" if sp.get("appOwnerOrganizationId") == MICROSOFT_TENANT else (
            "this tenant" if sp.get("appOwnerOrganizationId") == ctx.tenant_id else "another tenant")
        status = MANUAL if owner == "Microsoft" else FAIL
        out.append((status, T, sp.get("displayName", pid), f"Owned by {owner}. Graph application permissions: {', '.join(sorted(perms))}"))
    return out or [(PASS, T, "Microsoft Graph", "No app holds a high risk Graph application permission")]


@check(id="entra.apps.admin_consent_grants", cloud="entra", service="Applications",
       title="No third party app has tenant wide consent for high risk delegated permissions", severity="high",
       benchmarks=[(ER, None)], calls=["graph_service_principals", "graph_oauth2_grants"],
       remediation="Review the grant, and revoke it if the app is not needed. Tenant wide consent lets the app act "
                   "as every user who signs in to it.")
def consent_grants(ctx):
    by_sp = {s["id"]: s for s in _sps(ctx)}
    out = []
    for g in ctx.list("graph_oauth2_grants"):
        scopes = set((g.get("scope") or "").split())
        risky = scopes & HIGH_RISK_DELEGATED
        if not risky:
            continue
        sp = by_sp.get(g.get("clientId"), {})
        org = sp.get("appOwnerOrganizationId")
        if org == MICROSOFT_TENANT:
            continue
        who = "all users" if g.get("consentType") == "AllPrincipals" else "one user"
        third = org != ctx.tenant_id
        status = FAIL if (third and g.get("consentType") == "AllPrincipals") else MANUAL
        out.append((status, T, sp.get("displayName", g.get("clientId")),
                    f"{'Third party' if third else 'Internal'} app with consent for {who}: {', '.join(sorted(risky))}"))
    return out or [(PASS, T, "oauth2PermissionGrants", "No non Microsoft app has high risk delegated permissions")]


def _cred_issues(creds, now, max_days=365):
    long_lived, expired = [], []
    for c in creds or []:
        start, end = _ts(c.get("startDateTime")), _ts(c.get("endDateTime"))
        if end and end < now:
            expired.append(c)
        elif _days(start, end) is not None and _days(start, end) > max_days:
            long_lived.append(c)
    return long_lived, expired


@check(id="entra.apps.secret_lifetime", cloud="entra", service="Applications",
       title="App registration client secrets are valid for 12 months or less", severity="medium",
       benchmarks=[(ER, None)], calls=["graph_applications"],
       remediation="Replace long lived client secrets with certificates or federated credentials (workload identity "
                   "federation), and set an app management policy that limits secret lifetime.")
def secret_lifetime(ctx):
    now, out = _now(), []
    for app in ctx.list("graph_applications"):
        long_lived, expired = _cred_issues(app.get("passwordCredentials"), now)
        if long_lived:
            out.append((FAIL, T, app.get("displayName", app.get("appId")),
                        f"{len(long_lived)} client secret(s) valid for more than 12 months"))
        elif app.get("passwordCredentials"):
            out.append((PASS, T, app.get("displayName", app.get("appId")),
                        f"{len(app['passwordCredentials'])} secret(s), {len(expired)} expired"))
    return out or [(PASS, T, "applications", "No app registration uses client secrets")]


@check(id="entra.apps.sp_credentials", cloud="entra", service="Applications",
       title="No password credentials are added directly to enterprise applications", severity="high",
       benchmarks=[(ER, None)], calls=["graph_service_principals"],
       remediation="Remove passwords added to service principals, especially Microsoft first party apps. Attackers add "
                   "them to keep access that does not show on the app registration.")
def sp_creds(ctx):
    out = []
    for sp in _sps(ctx):
        pw = sp.get("passwordCredentials") or []
        if not pw:
            continue
        first_party = sp.get("appOwnerOrganizationId") == MICROSOFT_TENANT
        out.append((FAIL if first_party else MANUAL, T, sp.get("displayName", sp.get("appId")),
                    f"{len(pw)} password credential(s) on the service principal"
                    + (" of a Microsoft first party app. This is a known persistence technique." if first_party else "")))
    return out or [(PASS, T, "servicePrincipals", "No service principal has its own password credentials")]


# Guests, authentication methods, federation --------------------------------------------------

@check(id="entra.guests.review", cloud="entra", service="External identities",
       title="Guest users are reviewed regularly", severity="low",
       benchmarks=[(AZF, None), (ER, None)], calls=["graph_guests"], manual=True,
       remediation="Set up access reviews for guests, and remove guests whose invitation was never accepted.")
def guests(ctx):
    gs = ctx.list("graph_guests")
    now = _now()
    pending = [g for g in gs if g.get("externalUserState") == "PendingAcceptance"
               and (_days(_ts(g.get("createdDateTime")), now) or 0) > 30]
    if not gs:
        return [(PASS, T, "guests", "No guest accounts")]
    out = [(MANUAL, T, "guests", f"{len(gs)} guest account(s), {sum(1 for g in gs if g.get('accountEnabled'))} enabled. "
            "Confirm they are reviewed.")]
    if pending:
        out.append((FAIL, T, "guests", f"{len(pending)} invitation(s) not accepted after 30 days. Unredeemed "
                    "invitations can be redeemed by whoever controls the mailbox."))
    return out


WEAK_METHODS = {"sms": "SMS", "voice": "voice call", "email": "email one time passcode"}


@check(id="entra.auth_methods.phishing_resistant", cloud="entra", service="Authentication",
       title="Phishing resistant methods are enabled and weak methods are limited", severity="medium",
       benchmarks=[(AZF, None), (ER, None)], calls=["graph_auth_methods_policy"],
       remediation="Enable passkeys (FIDO2) or Windows Hello for Business and Microsoft Authenticator, and turn off SMS "
                   "and voice where possible. Weak methods allow SIM swap and real time phishing.")
def auth_methods(ctx):
    pol = ctx.get("graph_auth_methods_policy")
    cfgs = pol.get("authenticationMethodConfigurations")
    if cfgs is None:
        return [(MANUAL, T, "authenticationMethodsPolicy", "Method configurations were not returned. Review them in the portal.")]
    state = {c.get("id", "").lower(): c.get("state") for c in cfgs}
    weak = [WEAK_METHODS[k] for k in WEAK_METHODS if state.get(k) == "enabled"]
    strong = [k for k in ("fido2", "x509certificate", "microsoftauthenticator") if state.get(k) == "enabled"]
    detail = f"Strong methods on: {', '.join(strong) or 'none'}. Weak methods on: {', '.join(weak) or 'none'}"
    if "fido2" not in strong and "x509certificate" not in strong:
        return [(FAIL, T, "authenticationMethodsPolicy", detail)]
    return [(MANUAL if weak else PASS, T, "authenticationMethodsPolicy", detail)]


@check(id="entra.mfa_registration.admins", cloud="entra", service="Authentication",
       title="Every administrator has registered MFA", severity="critical",
       benchmarks=[(ER, None)], calls=["graph_user_registration"],
       remediation="Make every admin register MFA now. An admin without MFA can be taken over with only a password.")
def mfa_admins(ctx):
    try:
        rows = ctx.list("graph_user_registration")
    except AccessProblem as exc:
        warn_handled(ctx, exc)
        return [(MANUAL, T, "userRegistrationDetails", "Could not read the registration report. It needs "
                 "AuditLog.Read.All and Entra ID P1 or P2.")]
    admins = [r for r in rows if r.get("isAdmin")]
    bad = [r for r in admins if not r.get("isMfaRegistered")]
    users = [r for r in rows if r.get("userType") == "member"]
    no_mfa = sum(1 for r in users if not r.get("isMfaCapable"))
    out = [(FAIL, T, r.get("userPrincipalName", "?"), "Admin with no MFA method registered") for r in bad]
    out.append((PASS if not bad else FAIL, T, "userRegistrationDetails",
                f"{len(admins)} admin(s), {len(bad)} without MFA. {no_mfa} of {len(users)} member users are not MFA capable"))
    return out


@check(id="entra.domains.federation", cloud="entra", service="Federation",
       title="Federated domains and their identity providers are known and secured", severity="medium",
       benchmarks=[(ER, None)], calls=["graph_domains"], manual=True,
       remediation="Confirm each federated domain is expected. Protect the federation server and its token signing "
                   "certificate as tier zero, or move to cloud authentication.")
def federation(ctx):
    doms = ctx.list("graph_domains")
    fed = [d for d in doms if d.get("authenticationType") == "Federated"]
    unverified = [d for d in doms if not d.get("isVerified")]
    out = [(MANUAL, T, d.get("id"), "Federated domain. Whoever controls its token signing key can sign in as any user of it.")
           for d in fed]
    out += [(INFO, T, d.get("id"), "Unverified domain") for d in unverified]
    return out or [(PASS, T, "domains", f"{len(doms)} managed domain(s), none federated")]


@check(id="entra.cross_tenant.inbound_default", cloud="entra", service="External identities",
       title="Default cross tenant inbound access is reviewed", severity="low",
       benchmarks=[(ER, None)], calls=["graph_cross_tenant_default"], manual=True,
       remediation="Block B2B direct connect by default and allow only named partner tenants. Decide whether to trust "
                   "MFA and device claims from other tenants.")
def cross_tenant(ctx):
    d = ctx.get("graph_cross_tenant_default")

    def access(k):
        return (((d.get(k) or {}).get("usersAndGroups") or {}).get("accessType")) or "?"
    trust = d.get("inboundTrust") or {}
    detail = (f"B2B collaboration inbound {access('b2bCollaborationInbound')}, B2B direct connect inbound "
              f"{access('b2bDirectConnectInbound')}, trusts external MFA {trust.get('isMfaAccepted')}, "
              f"compliant devices {trust.get('isCompliantDeviceAccepted')}")
    status = FAIL if access("b2bDirectConnectInbound") == "allowed" else MANUAL
    return [(status, T, "crossTenantAccessPolicy/default", detail)]


@check(id="entra.hybrid_identity", cloud="entra", service="Federation",
       title="Directory synchronisation from on premises is recorded for attack path analysis", severity="info",
       benchmarks=[(ER, None)], calls=["graph_organization"],
       remediation="If sync is on, protect the Entra Connect or Cloud Sync servers as tier zero.")
def hybrid(ctx):
    on = bool(ctx.org.get("onPremisesSyncEnabled"))
    return [(INFO, T, ctx.org.get("displayName", ctx.tenant_id),
             "Directory sync from on premises is on" if on else "Cloud only directory")]
