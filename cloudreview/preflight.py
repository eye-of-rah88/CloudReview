# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Pre-flight permissions check.

Before collection starts, make one read only call for each permission the selected checks need and
report exactly which ones are missing. It goes through the same two guards as a real run: the AWS
session allowlist and the per check declared call guard. Preflight runs as a synthetic check that
declares the union of the selected checks' calls, so it can call nothing a real run could not.

Some calls need a resource (a bucket, a table, a SQL server). Where the account has none to hand, the
probe names a placeholder that cannot exist in the client's account or subscription. A refusal is
then a real refusal, and "not found" means the identity was allowed to ask. Where even that is not
possible (Key Vault data plane, or an error that says nothing about permissions) the permission is
reported as not verified rather than guessed.

Statuses
  ok           the call was allowed
  missing      the cloud refused it. This is what the client has to fix
  unverified   the probe could not tell either way. The detail says why
  error        the tool could not sign in or reach the cloud at all
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field

from .engine import AccessProblem, CallError, Check, UndeclaredCall

log = logging.getLogger("cloudreview")

OK, MISSING, UNVERIFIED, ERROR = "ok", "missing", "unverified", "error"
_RANK = {OK: 0, UNVERIFIED: 1, MISSING: 2, ERROR: 3}

PLACEHOLDER = "cloudreview-preflight"
PLACEHOLDER_GUID = "00000000-0000-0000-0000-000000000000"


@dataclass
class Probe:
    cloud: str
    scope: str
    permission: str
    status: str
    calls: list = field(default_factory=list)
    checks: list = field(default_factory=list)
    code: str = ""
    detail: str = ""
    hint: str = ""

    def as_dict(self):
        return self.__dict__.copy()


def _synthetic(cloud: str, calls) -> Check:
    """A check that declares exactly the calls the selected checks declared, so the guards apply."""
    return Check(id=f"preflight.{cloud}", cloud=cloud, service="preflight", title="Pre-flight permissions check",
                 severity="info", benchmarks=[], calls=sorted(set(calls)), rationale="", remediation="",
                 func=lambda ctx: [])


def _needed_by(checks) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for c in checks:
        for k in c.calls:
            out.setdefault(k, []).append(c.id)
    return out


def merge(probes: list[Probe]) -> list[Probe]:
    """One row per permission and scope. Several calls can need the same permission. The worst result wins."""
    rows: dict[tuple, Probe] = {}
    for p in probes:
        k = (p.cloud, p.scope, p.permission)
        if k not in rows:
            rows[k] = Probe(p.cloud, p.scope, p.permission, p.status, list(p.calls), list(p.checks), p.code, p.detail, p.hint)
            continue
        r = rows[k]
        r.calls = sorted(set(r.calls) | set(p.calls))
        r.checks = sorted(set(r.checks) | set(p.checks))
        if _RANK[p.status] > _RANK[r.status]:
            r.status, r.code, r.detail, r.hint = p.status, p.code, p.detail, p.hint
    return sorted(rows.values(), key=lambda p: (p.cloud, p.scope, -_RANK[p.status], p.permission))


# AWS ---------------------------------------------------------------------------------------------

# Codes that mean the identity was allowed to make the call and AWS then answered about the resource.
AWS_ALLOWED_CODES = {
    "DryRunOperation", "NoSuchEntity", "NotFoundException", "ResourceNotFoundException", "TrailNotFoundException",
    "TableNotFoundException", "RepositoryNotFoundException", "RepositoryPolicyNotFoundException", "LoadBalancerNotFound",
    "DBClusterSnapshotNotFoundFault", "DBSnapshotNotFound", "ClusterNotFound", "NotFound", "QueueDoesNotExist",
    "AWS.SimpleQueueService.NonExistentQueue", "NoSuchPublicAccessBlockConfiguration", "NoSuchBucketPolicy",
    "ReportNotPresent", "ReportExpired", "ReportInProgress", "InvalidInstanceID.NotFound",
    "ServerSideEncryptionConfigurationNotFoundError", "AWSOrganizationsNotInUseException",
}

# Services whose API is global. Everything else is probed in the first region in scope.
AWS_GLOBAL_SERVICES = {"iam", "cloudfront", "organizations", "account"}

# Calls that change state, however slightly. Preflight never makes them.
AWS_NEVER_PROBE = {"iam:GenerateCredentialReport": "Asks IAM to build a credential report, so preflight does not "
                                                   "call it. iam:GetCredentialReport is checked instead."}

LIMIT_PARAMS = ("MaxResults", "MaxItems", "MaxRecords", "Limit", "MaxBuckets", "PageSize", "maxResults")


def _arn(ctx, service, region, rest):
    return f"arn:{ctx.partition}:{service}:{region or ''}:{ctx.account_id}:{rest}"


# Parameters for calls that need a resource. Each returns the parameters, or None when there is nothing
# safe to test against. Placeholders always sit inside the client's own account, so a probe never reaches
# another account's resource.
def _aws_params_for(call, ctx, region, found):
    first_bucket = (found.get("s3:ListBuckets") or {}).get("Buckets") or []
    bucket = {"Bucket": first_bucket[0]["Name"]} if first_bucket else None
    detectors = (found.get("guardduty:ListDetectors") or {}).get("DetectorIds") or []
    table = {
        "account:GetAlternateContact": {"AlternateContactType": "SECURITY"},
        "apigateway:GetStages": {"restApiId": "cloudreviewpf"},
        "cloudtrail:GetEventSelectors": {"TrailName": PLACEHOLDER},
        "cloudtrail:GetTrailStatus": {"Name": PLACEHOLDER},
        "dynamodb:DescribeContinuousBackups": {"TableName": PLACEHOLDER},
        "dynamodb:DescribeTable": {"TableName": PLACEHOLDER},
        "ec2:DescribeInstanceAttribute": {"InstanceId": "i-0000000000000000f", "Attribute": "userData", "DryRun": True},
        "ecr:GetRepositoryPolicy": {"repositoryName": PLACEHOLDER},
        "eks:DescribeCluster": {"name": PLACEHOLDER},
        "elbv2:DescribeLoadBalancerAttributes": {"LoadBalancerArn": _arn(
            ctx, "elasticloadbalancing", region, f"loadbalancer/app/{PLACEHOLDER}/0000000000000000")},
        "elbv2:DescribeListeners": {"LoadBalancerArn": _arn(
            ctx, "elasticloadbalancing", region, f"loadbalancer/app/{PLACEHOLDER}/0000000000000000")},
        "guardduty:GetDetector": {"DetectorId": detectors[0]} if detectors else None,
        "iam:GetPolicyVersion": {"PolicyArn": f"arn:{ctx.partition}:iam::aws:policy/SecurityAudit", "VersionId": "v1"},
        "iam:ListEntitiesForPolicy": {"PolicyArn": f"arn:{ctx.partition}:iam::aws:policy/SecurityAudit", "MaxItems": 1},
        "iam:ListAttachedUserPolicies": {"UserName": PLACEHOLDER},
        "iam:ListUserPolicies": {"UserName": PLACEHOLDER},
        "kms:DescribeKey": {"KeyId": PLACEHOLDER_GUID},
        "kms:GetKeyPolicy": {"KeyId": PLACEHOLDER_GUID, "PolicyName": "default"},
        "kms:GetKeyRotationStatus": {"KeyId": PLACEHOLDER_GUID},
        "lambda:GetPolicy": {"FunctionName": PLACEHOLDER},
        "lambda:ListFunctionUrlConfigs": {"FunctionName": PLACEHOLDER},
        "rds:DescribeDBClusterSnapshotAttributes": {"DBClusterSnapshotIdentifier": PLACEHOLDER},
        "rds:DescribeDBSnapshotAttributes": {"DBSnapshotIdentifier": PLACEHOLDER},
        "redshift:DescribeLoggingStatus": {"ClusterIdentifier": PLACEHOLDER},
        "s3control:GetPublicAccessBlock": {"AccountId": ctx.account_id},
        "sns:GetTopicAttributes": {"TopicArn": _arn(ctx, "sns", region, PLACEHOLDER)},
        "sns:ListSubscriptionsByTopic": {"TopicArn": _arn(ctx, "sns", region, PLACEHOLDER)},
        "sqs:GetQueueAttributes": {"QueueUrl": f"https://sqs.{region}.amazonaws.com/{ctx.account_id}/{PLACEHOLDER}",
                                   "AttributeNames": ["Policy"]},
    }
    if call.startswith("s3:") and call != "s3:ListBuckets":
        return bucket
    return table.get(call, "generic")


def _generic_params(ctx, service, op, region):
    """Parameters for a call that needs no resource. Asks for as little data as the API allows."""
    model = ctx.client(service, region).meta.service_model.operation_model(op)
    shape = model.input_shape
    if shape is None:
        return {}
    if shape.required_members:
        return None
    params = {}
    if "DryRun" in shape.members:
        return {"DryRun": True}
    for name in LIMIT_PARAMS:
        if name in shape.members and shape.members[name].type_name == "integer":
            meta = shape.members[name].metadata
            params[name] = min(max(meta.get("min", 1), 20), meta.get("max", 20))
            break
    return params


def _service_off(message: str) -> bool:
    """Macie, Inspector and Security Hub answer AccessDenied or InvalidAccess when the service is simply
    not turned on. A real refusal always contains the AWS wording "not authorized"."""
    m = message.lower()
    if "not authorized" in m or "explicit deny" in m or "no identity-based policy" in m:
        return False
    return "not enabled" in m or "not subscribed" in m


def _aws_probe(ctx, call, region, params, needed) -> Probe:
    from .permissions import iam_action
    service, op = call.split(":", 1)
    p = Probe("aws", ctx.account_id, iam_action(call), OK, [call], needed.get(call, []))
    try:
        ctx.call(service, op, region, **params)
        p.detail = "Allowed."
    except AccessProblem as exc:
        if _service_off(str(exc)):
            p.code, p.detail = exc.code, "Allowed (the service is not turned on in this region)."
        else:
            p.status, p.code, p.detail, p.hint = MISSING, exc.code, str(exc), exc.hint
    except CallError as exc:
        if exc.code in AWS_ALLOWED_CODES or (exc.code == "InvalidAccessException" and _service_off(str(exc))):
            p.code = exc.code
            p.detail = "Allowed (tested against a placeholder resource)." if exc.code != "DryRunOperation" \
                else "Allowed (dry run)."
        else:
            p.status, p.code, p.detail, p.hint = UNVERIFIED, exc.code, str(exc), exc.hint
    except UndeclaredCall as exc:  # cannot happen unless a bug breaks the synthetic check
        p.status, p.code, p.detail = ERROR, "UndeclaredCall", f"Blocked undeclared call {exc}"
    except Exception as exc:  # anything else says nothing about permissions
        log.debug("Preflight probe %s failed", call, exc_info=exc)
        p.status, p.code, p.detail = UNVERIFIED, type(exc).__name__, f"{type(exc).__name__}. {str(exc)[:200]}"
    return p


def aws_probes_for_account(ctx, checks) -> list[Probe]:
    """Probe every AWS permission the checks need, in one account. ctx is an AwsContext."""
    needed = _needed_by(checks)
    calls = sorted(needed)
    ctx.current_check = _synthetic("aws", calls)
    region0 = ctx.regions[0] if ctx.regions else None
    found, out = {}, []
    # Resource free calls first, so that list results (buckets, detectors) can feed the rest.
    order = sorted(calls, key=lambda c: (_aws_params_for(c, ctx, region0, {}) != "generic", c))
    try:
        for call in order:
            service, op = call.split(":", 1)
            region = None if service in AWS_GLOBAL_SERVICES else region0
            if call in AWS_NEVER_PROBE:
                out.append(Probe("aws", ctx.account_id, call, UNVERIFIED, [call], needed[call],
                                 "NotProbed", AWS_NEVER_PROBE[call]))
                continue
            params = _aws_params_for(call, ctx, region, found)
            if params == "generic":
                try:
                    params = _generic_params(ctx, service, op, region)
                except Exception as exc:  # unknown operation name in a pack
                    params, why = None, f"{type(exc).__name__}. {exc}"
                else:
                    why = "The call needs a resource and preflight has no safe placeholder for it."
            else:
                why = "There is no resource of this type in the account to test against."
            if params is None:
                from .permissions import iam_action
                out.append(Probe("aws", ctx.account_id, iam_action(call), UNVERIFIED, [call], needed[call],
                                 "NoResource", why))
                continue
            p = _aws_probe(ctx, call, region, params, needed)
            if p.status == OK:
                try:
                    found[call] = ctx.call(service, op, region, **params)
                except Exception:  # noqa: BLE001  only used to find a real resource for later probes
                    pass
            out.append(p)
    finally:
        ctx.current_check = None
    return out


def aws_preflight(cfg: dict, checks) -> list[Probe]:
    from .aws import _targets
    from .aws.context import AwsContext, build_allowlist, caller_account, enabled_regions, to_call_error
    allowed = build_allowlist(checks)
    out: list[Probe] = []
    wanted_accounts = {str(a) for a in cfg.get("account_ids", [])}
    assumed = bool(cfg.get("assume_role_name") and cfg.get("account_ids"))
    for label, make in _targets(cfg, allowed):
        call = "sts:AssumeRole" if assumed else "sts:GetCallerIdentity"
        try:
            session = make()
            account = caller_account(session)
        except Exception as exc:
            out.append(_aws_setup_failure(label, call, exc, to_call_error))
            continue
        if wanted_accounts and account not in wanted_accounts:
            out.append(Probe("aws", label, "account in scope", ERROR, [], [], "AccountNotInScope",
                             f"Profile {label} resolves to account {account}, which is not in account_ids.",
                             "Add the account to account_ids or use the right profile."))
            continue
        out.append(Probe("aws", account, call, OK, [call], ["aws.setup"], detail="Signed in."))
        try:
            all_regions = enabled_regions(session)
        except Exception as exc:
            out.append(_aws_setup_failure(account, "ec2:DescribeRegions", exc, to_call_error))
            continue
        out.append(Probe("aws", account, "ec2:DescribeRegions", OK, ["ec2:DescribeRegions"], ["aws.setup"],
                         detail="Allowed."))
        excluded = set(cfg.get("exclude_regions") or [])
        regions = [r for r in (cfg.get("regions") or all_regions) if r in all_regions and r not in excluded]
        if not regions:
            out.append(Probe("aws", account, "regions", ERROR, [], [], "NoRegions",
                             "No regions left to assess after applying the region filter."))
            continue
        ctx = AwsContext(session, account, regions, cfg.get("generate_credential_report", True))
        out.extend(aws_probes_for_account(ctx, checks))
    return out


def _aws_setup_failure(scope, call, exc, to_call_error):
    from botocore.exceptions import ProfileNotFound
    log.debug("Preflight setup failure detail", exc_info=exc)
    if isinstance(exc, ProfileNotFound):
        return Probe("aws", scope, call, ERROR, [call], ["aws.setup"], "ProfileNotFound", str(exc),
                     "Check the profile name in scope.toml against ~/.aws/config.")
    ce = to_call_error(exc, call, None)
    status = MISSING if isinstance(ce, AccessProblem) else ERROR
    return Probe("aws", scope, call, status, [call], ["aws.setup"], ce.code, str(ce), ce.hint)


# Azure and Entra ---------------------------------------------------------------------------------

def placeholder_resource_id(key: str, sub: str) -> str | None:
    """A resource ID that cannot exist, of the type an {id} endpoint expects, inside the client's own
    subscription. ARM checks access on the path before it looks the resource up, so a refusal is real."""
    from .azure.client import ENDPOINTS
    from .permissions import AZURE_ACTIONS
    path = ENDPOINTS[key][1]
    action = AZURE_ACTIONS.get(key)
    base = f"/subscriptions/{sub}/resourceGroups/{PLACEHOLDER}/providers"
    if not path.startswith("{id}"):
        return None
    if "/providers/" in path:  # an extension resource, such as diagnostic settings: any resource will do
        return f"{base}/Microsoft.Storage/storageAccounts/{PLACEHOLDER.replace('-', '')}"
    if not action:
        return None
    parts = action.split("/")
    provider, types = parts[0], parts[1:-1]
    suffix = {s.lower() for s in path[len("{id}"):].split("/") if s}
    while len(types) > 1 and types[-1].lower() in suffix:
        types.pop()
    return f"{base}/{provider}/" + "/".join(f"{t}/{PLACEHOLDER}" for t in types)


def _http_probe(ctx, cloud, scope, key, needed, permission, fmt) -> Probe:
    p = Probe(cloud, scope, permission, OK, [key], needed.get(key, []))
    try:
        got = ctx.get(key, **fmt)
        p.detail = "Allowed (nothing of this type here, or tested against a placeholder)." \
            if isinstance(got, dict) and got.get("__not_found__") else "Allowed."
    except AccessProblem as exc:
        token = exc.http_status == 401
        p.status, p.code, p.detail, p.hint = (ERROR if token else MISSING), exc.code, str(exc), exc.hint
    except CallError as exc:
        broken = exc.call.startswith("token:") or exc.code in ("ConnectionError", "RetriesExhausted")
        p.status, p.code, p.detail, p.hint = (ERROR if broken else UNVERIFIED), exc.code, str(exc), exc.hint
    except UndeclaredCall as exc:
        p.status, p.code, p.detail = ERROR, "UndeclaredCall", f"Blocked undeclared call {exc}"
    except Exception as exc:  # anything else says nothing about permissions
        log.debug("Preflight probe %s failed", key, exc_info=exc)
        p.status, p.code, p.detail = UNVERIFIED, type(exc).__name__, f"{type(exc).__name__}. {str(exc)[:200]}"
    return p


def _azure_permission(key):
    from .permissions import AZURE_ACTIONS, AZURE_DATA_ACTIONS, GRAPH_PERMISSIONS
    return AZURE_ACTIONS.get(key) or AZURE_DATA_ACTIONS.get(key) or GRAPH_PERMISSIONS.get(key) or key


def _http_probes(ctx, cloud, scope, keys, needed, sub=None) -> list[Probe]:
    from .azure.client import ENDPOINTS, GRAPH
    out = []
    for key in keys:
        base, path, _, _ = ENDPOINTS[key]
        perm = _azure_permission(key)
        if "{vault}" in path:
            out.append(Probe(cloud, scope, perm, UNVERIFIED, [key], needed.get(key, []), "NotProbed",
                             "Key Vault data plane access is set per vault, so it can only be seen during the run.",
                             "Assign Key Vault Reader on RBAC vaults, or List on keys, secrets and certificates "
                             "in each vault's access policy."))
            continue
        fmt = {}
        if "{id}" in path:
            if base == GRAPH:
                fmt["id"] = PLACEHOLDER_GUID
            else:
                rid = placeholder_resource_id(key, sub or PLACEHOLDER_GUID)
                if rid is None:
                    out.append(Probe(cloud, scope, perm, UNVERIFIED, [key], needed.get(key, []), "NoPlaceholder",
                                     "Preflight cannot build a test resource ID for this call."))
                    continue
                fmt["id"] = rid
        if "{" in path.replace("{sub}", "").replace("{id}", ""):
            out.append(Probe(cloud, scope, perm, UNVERIFIED, [key], needed.get(key, []), "NoPlaceholder",
                             "Preflight cannot fill in this call's path."))
            continue
        out.append(_http_probe(ctx, cloud, scope, key, needed, perm, fmt))
    return out


def azure_preflight(cfg: dict, checks, http) -> list[Probe]:
    from .azure import list_subscriptions, _pick_subscriptions
    from .azure.client import AzureContext, ENDPOINTS
    out: list[Probe] = []
    scope0 = cfg.get("tenant_id") or "azure"
    try:
        all_subs = list_subscriptions(http)
    except Exception as exc:
        log.debug("Preflight setup failure detail", exc_info=exc)
        ce = exc if isinstance(exc, CallError) else CallError(f"{type(exc).__name__}. {exc}", code=type(exc).__name__)
        return [Probe("azure", scope0, "Microsoft.Resources/subscriptions/read", ERROR, ["subscriptions"], ["azure.setup"],
                      ce.code, f"Could not sign in or list subscriptions. {ce}",
                      ce.hint or "Sign in with az login (or the method set in auth) and check tenant_id.")]
    tenant = cfg.get("tenant_id")
    if tenant:
        all_subs = [s for s in all_subs if s.get("tenantId", tenant).lower() == tenant.lower()]
    subs = _pick_subscriptions(all_subs, cfg.get("subscriptions") or [], cfg.get("exclude_subscriptions") or [],
                               record=False)
    if not subs:
        return [Probe("azure", scope0, "Microsoft.Resources/subscriptions/read", ERROR, ["subscriptions"],
                      ["azure.setup"], "NoSubscriptions", "No subscriptions in scope are visible to this identity.",
                      "Check subscriptions, exclude_subscriptions and tenant_id in scope.toml, and that the identity "
                      "has Reader on them.")]
    needed = _needed_by(checks)
    keys = sorted(needed)
    per_sub = [k for k in keys if "{sub}" in ENDPOINTS[k][1] or ENDPOINTS[k][1].startswith("{id}")
               or "{vault}" in ENDPOINTS[k][1]]
    once = [k for k in keys if k not in per_sub]
    synthetic = _synthetic("azure", keys)
    first = True
    for s in subs:
        sid = s["subscriptionId"]
        out.append(Probe("azure", sid, "Microsoft.Resources/subscriptions/read", OK, ["subscriptions"],
                         ["azure.setup"], detail="Subscription visible."))
        ctx = AzureContext(http, sid, s.get("displayName", sid))
        ctx.current_check = synthetic
        out.extend(_http_probes(ctx, "azure", sid, per_sub, needed, sub=sid))
        if first and once:
            out.extend(_http_probes(ctx, "azure", "tenant", once, needed, sub=sid))
            first = False
        ctx.current_check = None
    return out


def entra_preflight(cfg: dict, checks, http, azure_cfg: dict | None = None) -> list[Probe]:
    from .entra import EntraContext
    azure_cfg = azure_cfg or {}
    tenant = cfg.get("tenant_id") or azure_cfg.get("tenant_id") or "entra"
    needed = _needed_by(checks)
    keys = sorted(set(needed) | {"graph_organization"})
    ctx = EntraContext(http, tenant, tenant)
    ctx.current_check = _synthetic("entra", keys)
    try:
        org = _http_probe(ctx, "entra", tenant, "graph_organization", needed, _azure_permission("graph_organization"), {})
        if org.status == ERROR:
            org.detail = f"Could not read the tenant from Microsoft Graph. {org.detail}"
            return [org]
        return [org] + _http_probes(ctx, "entra", tenant, [k for k in keys if k != "graph_organization"], needed)
    finally:
        ctx.current_check = None


# Whole run ---------------------------------------------------------------------------------------

def run_preflight(cfg: dict, selected: set[str], http=None) -> list[Probe]:
    """Probe every cloud in scope. cfg is the full scope after command line overrides."""
    from .engine import select_checks
    clouds = cfg["general"]["clouds"]
    entra_on = bool(cfg.get("entra", {}).get("enabled"))
    probes: list[Probe] = []
    if "aws" in clouds:
        probes += aws_preflight(cfg.get("aws", {}), select_checks("aws", selected, cfg.get("aws", {})))
    if ("azure" in clouds or entra_on) and http is None:
        from .azure import make_credential
        from .azure.client import HttpGetClient
        az = cfg.get("azure", {})
        try:
            http = HttpGetClient(make_credential(az.get("auth", "cli"), az.get("tenant_id") or None),
                                 allow_keyvault=bool(az.get("keyvault_items")))
        except Exception as exc:
            for cloud in [c for c in ("azure", "entra") if c in clouds or (c == "entra" and entra_on)]:
                probes.append(Probe(cloud, az.get("tenant_id") or cloud, "sign in", ERROR, [], [], type(exc).__name__,
                                    f"Could not build the Azure credential. {exc}",
                                    "Install azure-identity and sign in with az login, or check auth in scope.toml."))
            return merge(probes)
    if "azure" in clouds:
        probes += azure_preflight(cfg.get("azure", {}), select_checks("azure", selected, cfg.get("azure", {})), http)
    if entra_on:
        from .entra import entra_checks
        probes += entra_preflight(cfg.get("entra", {}), entra_checks(selected), http, cfg.get("azure", {}))
    return merge(probes)


def summary(probes: list[Probe]) -> dict:
    return {s: sum(1 for p in probes if p.status == s) for s in (OK, MISSING, UNVERIFIED, ERROR)}


def blocking(probes: list[Probe]) -> bool:
    return any(p.status in (MISSING, ERROR) for p in probes)


def report_lines(probes: list[Probe], verbose: bool = False) -> list[str]:
    lines = ["Pre-flight permissions check"]
    scopes: dict[tuple, list[Probe]] = {}
    for p in probes:
        scopes.setdefault((p.cloud, p.scope), []).append(p)
    for (cloud, scope), rows in scopes.items():
        n = summary(rows)
        lines.append(f"  {cloud.upper():<6} {scope:<40} {n[OK]} allowed, {n[MISSING]} missing, "
                     f"{n[UNVERIFIED]} not verified, {n[ERROR]} errors")
    bad = [p for p in probes if p.status in (ERROR, MISSING)]
    if bad:
        lines.append("\nMissing permissions and sign in problems. Fix these before the run:")
        for p in bad:
            who = ", ".join(p.checks[:3]) + (f" and {len(p.checks) - 3} more" if len(p.checks) > 3 else "")
            lines.append(f"  {p.status.upper():<8} {p.cloud:<6} {p.scope:<38} {p.permission}")
            lines.append(f"           needed by {who or 'setup'}")
            if p.hint:
                lines.append(f"           Hint: {p.hint}")
    unv = [p for p in probes if p.status == UNVERIFIED]
    if unv:
        lines.append(f"\n{len(unv)} permission(s) could not be verified before the run. They are checked during it.")
        for p in (unv if verbose else unv[:10]):
            lines.append(f"  {p.cloud:<6} {p.scope:<38} {p.permission}  ({p.code}) {p.detail[:120]}")
        if len(unv) > 10 and not verbose:
            lines.append(f"  ... and {len(unv) - 10} more. See preflight.json, or run with -v.")
    if not bad:
        lines.append("\nNo missing permissions found.")
    return lines


def to_json(probes: list[Probe]) -> str:
    return json.dumps({"summary": summary(probes), "permissions": [p.as_dict() for p in probes]}, indent=2)

