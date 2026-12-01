# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Identity and access management checks (CIS AWS Foundations section 1)."""

from __future__ import annotations

from ..engine import check
from .util import FAIL, FOUNDATIONS, INFO, MANUAL, PASS, days_since, now

CRED = ["iam:GenerateCredentialReport", "iam:GetCredentialReport"]


def _root(ctx):
    for row in ctx.credential_report():
        if row.get("user") == "<root_account>":
            return row
    return None


@check(id="aws.account.security_contact", cloud="aws", service="Account",
       title="Security contact information is registered for the account",
       severity="low", benchmarks=[(FOUNDATIONS, "1.2")],
       calls=["account:GetAlternateContact"],
       rationale="AWS uses the security contact to tell you about abuse or compromise.",
       remediation="Account settings, Alternate contacts, add a Security contact.")
def security_contact(ctx):
    got = ctx.call("account", "GetAlternateContact", ok_codes=("ResourceNotFoundException",),
                   AlternateContactType="SECURITY")
    if got and got.get("AlternateContact", {}).get("EmailAddress"):
        return [(PASS, "global", ctx.account_id, "Security contact is set")]
    return [(FAIL, "global", ctx.account_id, "No security alternate contact is set")]


@check(id="aws.iam.root_access_keys", cloud="aws", service="IAM",
       title="No access keys exist for the root user", severity="critical",
       benchmarks=[(FOUNDATIONS, "1.3")], calls=CRED,
       rationale="Root access keys give unrestricted programmatic control of the account.",
       remediation="Sign in as root, Security credentials, delete the access keys.")
def root_access_keys(ctx):
    r = _root(ctx)
    if r is None:
        return [(INFO, "global", "root", "Root user not present in credential report")]
    active = [k for k in ("1", "2") if r.get(f"access_key_{k}_active") == "true"]
    if active:
        return [(FAIL, "global", r["arn"], f"Root has {len(active)} active access key(s)")]
    return [(PASS, "global", r["arn"], "Root has no active access keys")]


@check(id="aws.iam.root_mfa", cloud="aws", service="IAM",
       title="MFA is enabled for the root user", severity="critical",
       benchmarks=[(FOUNDATIONS, "1.4")], calls=["iam:GetAccountSummary"],
       remediation="Sign in as root and assign an MFA device.")
def root_mfa(ctx):
    s = ctx.call("iam", "GetAccountSummary")["SummaryMap"]
    if s.get("AccountMFAEnabled") == 1:
        return [(PASS, "global", "root", "Root MFA is enabled")]
    return [(FAIL, "global", "root", "Root MFA is not enabled")]


@check(id="aws.iam.root_hardware_mfa", cloud="aws", service="IAM",
       title="Hardware or phishing resistant MFA is used for the root user", severity="high",
       benchmarks=[(FOUNDATIONS, "1.5")],
       calls=["iam:GetAccountSummary", "iam:ListVirtualMFADevices"],
       remediation="Replace the root virtual MFA with a hardware key or passkey.")
def root_hardware_mfa(ctx):
    if ctx.call("iam", "GetAccountSummary")["SummaryMap"].get("AccountMFAEnabled") != 1:
        return [(FAIL, "global", "root", "Root has no MFA at all")]
    devices = ctx.paginate("iam", "ListVirtualMFADevices", None, "VirtualMFADevices", AssignmentStatus="Assigned")
    for d in devices:
        if d.get("User", {}).get("Arn", "").endswith(":root") or d["SerialNumber"].endswith(":mfa/root-account-mfa-device"):
            return [(FAIL, "global", "root", "Root uses a virtual (app based) MFA device")]
    return [(PASS, "global", "root", "Root MFA is not a virtual device")]


@check(id="aws.iam.root_recent_use", cloud="aws", service="IAM",
       title="The root user is not used for everyday tasks", severity="medium",
       benchmarks=[(FOUNDATIONS, "1.6")], calls=CRED, manual=True,
       remediation="Use IAM Identity Center or IAM roles for daily work. Keep root for the few tasks that need it.")
def root_recent_use(ctx):
    r = _root(ctx)
    if r is None:
        return []
    used = [days_since(r.get("password_last_used")),
            days_since(r.get("access_key_1_last_used_date")),
            days_since(r.get("access_key_2_last_used_date"))]
    used = [d for d in used if d is not None]
    if used and min(used) <= 90:
        return [(MANUAL, "global", r["arn"], f"Root was last used {min(used)} day(s) ago. Confirm the reason.")]
    return [(PASS, "global", r["arn"], "Root not used in the last 90 days")]


def _password_policy(ctx):
    got = ctx.call("iam", "GetAccountPasswordPolicy", ok_codes=("NoSuchEntity",))
    return got["PasswordPolicy"] if got else None


@check(id="aws.iam.password_length", cloud="aws", service="IAM",
       title="IAM password policy requires at least 14 characters", severity="medium",
       benchmarks=[(FOUNDATIONS, "1.7")], calls=["iam:GetAccountPasswordPolicy"],
       remediation="IAM, Account settings, set minimum password length to 14 or more.")
def password_length(ctx):
    p = _password_policy(ctx)
    if not p:
        return [(FAIL, "global", ctx.account_id, "No account password policy is set")]
    n = p.get("MinimumPasswordLength", 0)
    return [((PASS if n >= 14 else FAIL), "global", ctx.account_id, f"Minimum length is {n}")]


@check(id="aws.iam.password_reuse", cloud="aws", service="IAM",
       title="IAM password policy prevents reuse of the last 24 passwords", severity="low",
       benchmarks=[(FOUNDATIONS, "1.8")], calls=["iam:GetAccountPasswordPolicy"],
       remediation="IAM, Account settings, prevent password reuse and remember 24.")
def password_reuse(ctx):
    p = _password_policy(ctx)
    if not p:
        return [(FAIL, "global", ctx.account_id, "No account password policy is set")]
    n = p.get("PasswordReusePrevention", 0)
    return [((PASS if n >= 24 else FAIL), "global", ctx.account_id, f"Password reuse prevention is {n}")]


@check(id="aws.iam.console_users_mfa", cloud="aws", service="IAM",
       title="MFA is enabled for every IAM user with a console password", severity="high",
       benchmarks=[(FOUNDATIONS, "1.9")], calls=CRED,
       remediation="Assign an MFA device to each listed user, or remove the console password.")
def console_users_mfa(ctx):
    out = []
    for r in ctx.credential_report():
        if r["user"] == "<root_account>" or r.get("password_enabled") != "true":
            continue
        ok = r.get("mfa_active") == "true"
        out.append((PASS if ok else FAIL, "global", r["arn"], "MFA active" if ok else "Console password without MFA"))
    return out or [(PASS, "global", ctx.account_id, "No IAM users have console passwords")]


@check(id="aws.iam.unused_credentials", cloud="aws", service="IAM",
       title="Credentials unused for 45 days or more are disabled", severity="medium",
       benchmarks=[(FOUNDATIONS, "1.11")], calls=CRED,
       remediation="Disable or remove the unused password or access key.")
def unused_credentials(ctx):
    out = []
    for r in ctx.credential_report():
        if r["user"] == "<root_account>":
            continue
        problems = []
        if r.get("password_enabled") == "true":
            last = days_since(r.get("password_last_used"))
            age = days_since(r.get("password_last_changed")) or days_since(r.get("user_creation_time"))
            if (last is None and (age or 0) >= 45) or (last is not None and last >= 45):
                problems.append("console password unused for 45+ days")
        for k in ("1", "2"):
            if r.get(f"access_key_{k}_active") != "true":
                continue
            last = days_since(r.get(f"access_key_{k}_last_used_date"))
            age = days_since(r.get(f"access_key_{k}_last_rotated"))
            if (last is None and (age or 0) >= 45) or (last is not None and last >= 45):
                problems.append(f"access key {k} unused for 45+ days")
        if problems:
            out.append((FAIL, "global", r["arn"], ", ".join(problems)))
        else:
            out.append((PASS, "global", r["arn"], "No stale credentials"))
    return out or [(PASS, "global", ctx.account_id, "No IAM users")]


@check(id="aws.iam.single_active_key", cloud="aws", service="IAM",
       title="Each IAM user has at most one active access key", severity="low",
       benchmarks=[(FOUNDATIONS, "1.12")], calls=CRED,
       remediation="Deactivate and delete the extra access key.")
def single_active_key(ctx):
    out = []
    for r in ctx.credential_report():
        if r["user"] == "<root_account>":
            continue
        n = sum(1 for k in ("1", "2") if r.get(f"access_key_{k}_active") == "true")
        if n:
            out.append((PASS if n == 1 else FAIL, "global", r["arn"], f"{n} active access key(s)"))
    return out or [(PASS, "global", ctx.account_id, "No IAM users with active keys")]


@check(id="aws.iam.key_rotation", cloud="aws", service="IAM",
       title="Active access keys are rotated every 90 days or less", severity="medium",
       benchmarks=[(FOUNDATIONS, "1.13")], calls=CRED,
       remediation="Create a new key, move workloads to it, then delete the old key.")
def key_rotation(ctx):
    out = []
    for r in ctx.credential_report():
        if r["user"] == "<root_account>":
            continue
        for k in ("1", "2"):
            if r.get(f"access_key_{k}_active") != "true":
                continue
            age = days_since(r.get(f"access_key_{k}_last_rotated"))
            ok = age is not None and age <= 90
            out.append((PASS if ok else FAIL, "global", f"{r['arn']} key {k}", f"Key age {age} days"))
    return out or [(PASS, "global", ctx.account_id, "No active access keys")]


@check(id="aws.iam.user_direct_policies", cloud="aws", service="IAM",
       title="IAM users receive permissions only through groups or roles", severity="low",
       benchmarks=[(FOUNDATIONS, "1.14")],
       calls=["iam:ListUsers", "iam:ListAttachedUserPolicies", "iam:ListUserPolicies"],
       remediation="Move the user's policies to a group and add the user to that group.")
def user_direct_policies(ctx):
    out = []
    for u in ctx.paginate("iam", "ListUsers", None, "Users"):
        name = u["UserName"]
        att = ctx.paginate("iam", "ListAttachedUserPolicies", None, "AttachedPolicies", UserName=name)
        inl = ctx.paginate("iam", "ListUserPolicies", None, "PolicyNames", UserName=name)
        if att or inl:
            out.append((FAIL, "global", u["Arn"], f"{len(att)} attached and {len(inl)} inline policies on the user"))
        else:
            out.append((PASS, "global", u["Arn"], "No policies directly on the user"))
    return out or [(PASS, "global", ctx.account_id, "No IAM users")]


def _statements(doc):
    st = doc.get("Statement", [])
    return st if isinstance(st, list) else [st]


def _as_list(v):
    return v if isinstance(v, list) else [v]


@check(id="aws.iam.no_full_admin_policies", cloud="aws", service="IAM",
       title="No attached customer managed policy grants full '*:*' administrative rights", severity="high",
       benchmarks=[(FOUNDATIONS, "1.15")], calls=["iam:ListPolicies", "iam:GetPolicyVersion"],
       remediation="Replace the policy with least privilege permissions, or detach it.")
def no_full_admin(ctx):
    out = []
    for p in ctx.paginate("iam", "ListPolicies", None, "Policies", Scope="Local", OnlyAttached=True):
        v = ctx.call("iam", "GetPolicyVersion", PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])
        doc = v["PolicyVersion"]["Document"]
        bad = any(s.get("Effect") == "Allow" and "*" in _as_list(s.get("Action", []))
                  and "*" in _as_list(s.get("Resource", [])) for s in _statements(doc))
        out.append((FAIL if bad else PASS, "global", p["Arn"],
                    "Grants Action * on Resource *" if bad else "No full admin statement"))
    return out or [(PASS, "global", ctx.account_id, "No attached customer managed policies")]


@check(id="aws.iam.support_role", cloud="aws", service="IAM",
       title="A support role exists to manage incidents with AWS Support", severity="low",
       benchmarks=[(FOUNDATIONS, "1.16")], calls=["iam:ListEntitiesForPolicy"],
       remediation="Create a role or group with the AWSSupportAccess managed policy.")
def support_role(ctx):
    arn = f"arn:{ctx.partition}:iam::aws:policy/AWSSupportAccess"
    got = ctx.call("iam", "ListEntitiesForPolicy", PolicyArn=arn)
    n = len(got.get("PolicyRoles", [])) + len(got.get("PolicyGroups", [])) + len(got.get("PolicyUsers", []))
    return [((PASS if got.get("PolicyRoles") else FAIL), "global", arn,
             f"Attached to {n} entities, {len(got.get('PolicyRoles', []))} role(s)")]


@check(id="aws.iam.expired_certificates", cloud="aws", service="IAM",
       title="Expired SSL/TLS certificates stored in IAM are removed", severity="low",
       benchmarks=[(FOUNDATIONS, "1.18")], calls=["iam:ListServerCertificates"],
       remediation="Delete expired server certificates from IAM.")
def expired_certs(ctx):
    out = []
    for c in ctx.paginate("iam", "ListServerCertificates", None, "ServerCertificateMetadataList"):
        expired = c["Expiration"] < now()
        out.append((FAIL if expired else PASS, "global", c["Arn"], f"Expires {c['Expiration']:%Y-%m-%d}"))
    return out or [(PASS, "global", ctx.account_id, "No server certificates in IAM")]


@check(id="aws.iam.access_analyzer", cloud="aws", service="IAM Access Analyzer",
       title="IAM Access Analyzer is enabled in every assessed region", severity="medium",
       benchmarks=[(FOUNDATIONS, "1.19")], calls=["accessanalyzer:ListAnalyzers"],
       remediation="Create an account or organisation analyzer in each region.")
def access_analyzer(ctx):
    out = []
    for region in ctx.regions:
        a = [x for x in ctx.paginate("accessanalyzer", "ListAnalyzers", region, "analyzers")
             if x.get("status") == "ACTIVE"]
        out.append((PASS if a else FAIL, region, f"access-analyzer/{region}",
                    f"{len(a)} active analyzer(s)"))
    return out


@check(id="aws.iam.cloudshell_full_access", cloud="aws", service="IAM",
       title="No identity has the AWSCloudShellFullAccess policy attached", severity="medium",
       benchmarks=[(FOUNDATIONS, "1.21")], calls=["iam:ListEntitiesForPolicy"],
       remediation="Detach AWSCloudShellFullAccess and grant a narrower CloudShell policy if needed.")
def cloudshell(ctx):
    arn = f"arn:{ctx.partition}:iam::aws:policy/AWSCloudShellFullAccess"
    got = ctx.call("iam", "ListEntitiesForPolicy", PolicyArn=arn)
    names = ([u["UserName"] for u in got.get("PolicyUsers", [])] + [g["GroupName"] for g in got.get("PolicyGroups", [])]
             + [r["RoleName"] for r in got.get("PolicyRoles", [])])
    if names:
        return [(FAIL, "global", arn, "Attached to " + ", ".join(names))]
    return [(PASS, "global", arn, "Not attached to any identity")]
