# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Logging and monitoring checks (CIS AWS Foundations sections 3 and 4)."""

from __future__ import annotations

import re

from ..engine import AccessProblem, check, warn_handled
from .util import FAIL, FOUNDATIONS, MANUAL, PASS

TRAILS = ["cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors"]


def trails(ctx):
    """All trails visible from the assessed regions, with status and selectors."""
    key = ("trails",)
    if key in ctx._cache:
        return ctx._cache[key]
    seen = {}
    for region in ctx.regions:
        for t in ctx.call("cloudtrail", "DescribeTrails", region, includeShadowTrails=True)["trailList"]:
            if t["TrailARN"] in seen:
                continue
            home = t.get("HomeRegion", region)
            try:
                status = ctx.call("cloudtrail", "GetTrailStatus", home, Name=t["TrailARN"])
                sel = ctx.call("cloudtrail", "GetEventSelectors", home, TrailName=t["TrailARN"])
            except AccessProblem as exc:
                warn_handled(ctx, exc)
                status, sel = {}, {}
            seen[t["TrailARN"]] = (t, status or {}, sel or {})
    ctx._cache[key] = list(seen.values())
    return ctx._cache[key]


def _mgmt_all(sel) -> bool:
    for s in sel.get("EventSelectors", []) or []:
        if s.get("IncludeManagementEvents") and s.get("ReadWriteType") == "All":
            return True
    for a in sel.get("AdvancedEventSelectors", []) or []:
        fields = {f["Field"]: f for f in a.get("FieldSelectors", [])}
        cat = fields.get("eventCategory", {}).get("Equals", [])
        if "Management" in cat and "readOnly" not in fields:
            return True
    return False


def _s3_object_logging(sel, kind: str) -> bool:
    """kind is 'WriteOnly' or 'ReadOnly'. True when S3 data events of that kind are logged."""
    for s in sel.get("EventSelectors", []) or []:
        if s.get("ReadWriteType") in ("All", kind):
            for d in s.get("DataResources", []):
                if d.get("Type") == "AWS::S3::Object":
                    return True
    for a in sel.get("AdvancedEventSelectors", []) or []:
        fields = {f["Field"]: f for f in a.get("FieldSelectors", [])}
        if "AWS::S3::Object" in fields.get("resources.type", {}).get("Equals", []):
            ro = fields.get("readOnly", {}).get("Equals")
            want = "false" if kind == "WriteOnly" else "true"
            if not ro or want in ro:
                return True
    return False


def good_trails(ctx):
    return [(t, st, sel) for t, st, sel in trails(ctx)
            if t.get("IsMultiRegionTrail") and st.get("IsLogging") and _mgmt_all(sel)]


@check(id="aws.cloudtrail.multi_region", cloud="aws", service="CloudTrail",
       title="At least one multi region trail logs all read and write management events", severity="high",
       benchmarks=[(FOUNDATIONS, "3.1")], calls=TRAILS,
       remediation="Create a multi region trail with management events set to All, and start logging.")
def multi_region(ctx):
    good = good_trails(ctx)
    if good:
        return [(PASS, "global", t["TrailARN"], "Multi region, logging, all management events") for t, _, _ in good]
    return [(FAIL, "global", ctx.account_id, "No logging multi region trail captures all management events")]


@check(id="aws.cloudtrail.log_validation", cloud="aws", service="CloudTrail",
       title="CloudTrail log file validation is enabled", severity="medium",
       benchmarks=[(FOUNDATIONS, "3.2")], calls=TRAILS,
       remediation="Enable log file validation on each trail.")
def log_validation(ctx):
    out = [(PASS if t.get("LogFileValidationEnabled") else FAIL, t.get("HomeRegion", "global"), t["TrailARN"],
            "Validation on" if t.get("LogFileValidationEnabled") else "Validation off") for t, _, _ in trails(ctx)]
    return out or [(FAIL, "global", ctx.account_id, "No trails found")]


@check(id="aws.config.enabled", cloud="aws", service="Config",
       title="AWS Config is recording all resources in every assessed region", severity="medium",
       benchmarks=[(FOUNDATIONS, "3.3")],
       calls=["config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus"],
       remediation="Enable AWS Config with all resource types recorded in each region.")
def config_enabled(ctx):
    out = []
    for region in ctx.regions:
        recs = ctx.call("config", "DescribeConfigurationRecorders", region).get("ConfigurationRecorders", [])
        stats = ctx.call("config", "DescribeConfigurationRecorderStatus", region).get("ConfigurationRecordersStatus", [])
        recording = any(s.get("recording") for s in stats)
        all_res = any(r.get("recordingGroup", {}).get("allSupported") for r in recs)
        ok = recording and all_res
        out.append((PASS if ok else FAIL, region, f"config/{region}",
                    f"Recorder present {bool(recs)}, recording {recording}, all resources {all_res}"))
    return out


@check(id="aws.cloudtrail.bucket_access_logging", cloud="aws", service="CloudTrail",
       title="Server access logging is enabled on the CloudTrail S3 bucket", severity="low",
       benchmarks=[(FOUNDATIONS, "3.4")], calls=TRAILS + ["s3:GetBucketLogging"],
       remediation="Enable server access logging on the bucket that stores CloudTrail logs.")
def trail_bucket_logging(ctx):
    out = []
    for t, _, _ in trails(ctx):
        b = t.get("S3BucketName")
        if not b:
            continue
        try:
            lg = ctx.call("s3", "GetBucketLogging", t.get("HomeRegion"), Bucket=b)
        except AccessProblem as exc:
            warn_handled(ctx, exc)
            out.append((MANUAL, "global", f"s3://{b}", "Bucket is not readable from this account. Check it where it lives."))
            continue
        ok = bool(lg.get("LoggingEnabled"))
        out.append((PASS if ok else FAIL, "global", f"s3://{b}", "Access logging on" if ok else "Access logging off"))
    return out or [(FAIL, "global", ctx.account_id, "No trails found")]


@check(id="aws.cloudtrail.kms_encryption", cloud="aws", service="CloudTrail",
       title="CloudTrail logs are encrypted at rest with KMS", severity="medium",
       benchmarks=[(FOUNDATIONS, "3.5")], calls=TRAILS,
       remediation="Configure each trail to use SSE-KMS with a customer managed key.")
def trail_kms(ctx):
    out = [(PASS if t.get("KmsKeyId") else FAIL, t.get("HomeRegion", "global"), t["TrailARN"],
            "Uses KMS" if t.get("KmsKeyId") else "No KMS key") for t, _, _ in trails(ctx)]
    return out or [(FAIL, "global", ctx.account_id, "No trails found")]


@check(id="aws.kms.rotation", cloud="aws", service="KMS",
       title="Rotation is enabled for customer managed symmetric KMS keys", severity="medium",
       benchmarks=[(FOUNDATIONS, "3.6")], calls=["kms:ListKeys", "kms:DescribeKey", "kms:GetKeyRotationStatus"],
       remediation="Enable automatic key rotation on each listed key.")
def kms_rotation(ctx):
    out = []
    for region in ctx.regions:
        for k in ctx.paginate("kms", "ListKeys", region, "Keys"):
            try:
                meta = ctx.call("kms", "DescribeKey", region, KeyId=k["KeyId"])["KeyMetadata"]
            except AccessProblem as exc:
                warn_handled(ctx, exc)
                out.append((MANUAL, region, k["KeyArn"], "Key policy does not allow DescribeKey for the assessor"))
                continue
            if meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") != "Enabled":
                continue
            if meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT" or meta.get("Origin") != "AWS_KMS":
                continue
            rot = ctx.call("kms", "GetKeyRotationStatus", region, KeyId=k["KeyId"]).get("KeyRotationEnabled")
            out.append((PASS if rot else FAIL, region, k["KeyArn"], "Rotation on" if rot else "Rotation off"))
    return out


@check(id="aws.vpc.flow_logs", cloud="aws", service="VPC",
       title="VPC flow logging is enabled in all VPCs", severity="medium",
       benchmarks=[(FOUNDATIONS, "3.7")], calls=["ec2:DescribeVpcs", "ec2:DescribeFlowLogs"],
       remediation="Create a flow log for each VPC, capturing at least rejected traffic.")
def flow_logs(ctx):
    out = []
    for region in ctx.regions:
        logs = ctx.paginate("ec2", "DescribeFlowLogs", region, "FlowLogs")
        covered = {f["ResourceId"] for f in logs if f.get("FlowLogStatus") == "ACTIVE"}
        for v in ctx.paginate("ec2", "DescribeVpcs", region, "Vpcs"):
            ok = v["VpcId"] in covered
            out.append((PASS if ok else FAIL, region, v["VpcId"], "Flow logs active" if ok else "No active flow log"))
    return out


@check(id="aws.cloudtrail.s3_write_events", cloud="aws", service="CloudTrail",
       title="Object level logging for S3 write events is enabled", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=TRAILS,
       remediation="Add S3 data events (write) to a multi region trail.")
def s3_write(ctx):
    ok = any(_s3_object_logging(sel, "WriteOnly") for t, st, sel in trails(ctx) if t.get("IsMultiRegionTrail"))
    return [(PASS if ok else FAIL, "global", ctx.account_id, "S3 write data events logged" if ok else "Not logged")]


@check(id="aws.cloudtrail.s3_read_events", cloud="aws", service="CloudTrail",
       title="Object level logging for S3 read events is enabled", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=TRAILS,
       remediation="Add S3 data events (read) to a multi region trail.")
def s3_read(ctx):
    ok = any(_s3_object_logging(sel, "ReadOnly") for t, st, sel in trails(ctx) if t.get("IsMultiRegionTrail"))
    return [(PASS if ok else FAIL, "global", ctx.account_id, "S3 read data events logged" if ok else "Not logged")]


# Section 4. Metric filters and alarms -------------------------------------------------

MONITORING = [
    ("4.1", "unauthorized_api", "Unauthorised API calls are monitored",
     ["errorcode=*unauthorizedoperation", "errorcode=accessdenied*"]),
    ("4.2", "console_no_mfa", "Console sign in without MFA is monitored",
     ["eventname=consolelogin", "additionaleventdata.mfaused!=yes"]),
    ("4.3", "root_usage", "Use of the root user is monitored",
     ["useridentity.type=root", "useridentity.invokedbynotexists", "eventtype!=awsserviceevent"]),
    ("4.4", "iam_policy_changes", "IAM policy changes are monitored",
     ["eventname=deletegrouppolicy", "eventname=putuserpolicy", "eventname=createpolicy",
      "eventname=attachrolepolicy", "eventname=detachrolepolicy"]),
    ("4.5", "cloudtrail_changes", "CloudTrail configuration changes are monitored",
     ["eventname=createtrail", "eventname=updatetrail", "eventname=deletetrail", "eventname=stoplogging"]),
    ("4.6", "console_auth_failures", "Console authentication failures are monitored",
     ["eventname=consolelogin", "errormessage=failedauthentication"]),
    ("4.7", "cmk_disable_delete", "Disabling or scheduled deletion of customer managed keys is monitored",
     ["eventsource=kms.amazonaws.com", "eventname=disablekey", "eventname=schedulekeydeletion"]),
    ("4.8", "s3_policy_changes", "S3 bucket policy changes are monitored",
     ["eventsource=s3.amazonaws.com", "eventname=putbucketpolicy", "eventname=deletebucketpolicy"]),
    ("4.9", "config_changes", "AWS Config configuration changes are monitored",
     ["eventsource=config.amazonaws.com", "eventname=stopconfigurationrecorder"]),
    ("4.10", "security_group_changes", "Security group changes are monitored",
     ["eventname=authorizesecuritygroupingress", "eventname=createsecuritygroup", "eventname=deletesecuritygroup"]),
    ("4.11", "nacl_changes", "Network ACL changes are monitored",
     ["eventname=createnetworkacl", "eventname=createnetworkaclentry", "eventname=deletenetworkacl"]),
    ("4.12", "gateway_changes", "Network gateway changes are monitored",
     ["eventname=createcustomergateway", "eventname=createinternetgateway", "eventname=attachinternetgateway"]),
    ("4.13", "route_table_changes", "Route table changes are monitored",
     ["eventname=createroute", "eventname=createroutetable", "eventname=replaceroute", "eventname=deleteroutetable"]),
    ("4.14", "vpc_changes", "VPC changes are monitored",
     ["eventname=createvpc", "eventname=deletevpc", "eventname=modifyvpcattribute"]),
    ("4.15", "organizations_changes", "AWS Organizations changes are monitored",
     ["eventsource=organizations.amazonaws.com"]),
]

MON_CALLS = TRAILS + ["logs:DescribeMetricFilters", "cloudwatch:DescribeAlarms", "sns:ListSubscriptionsByTopic"]


def _norm(pattern: str) -> str:
    p = pattern.lower().replace('"', "").replace("'", "")
    p = re.sub(r"\s+", "", p)
    return p


def _monitored(ctx, tokens) -> tuple[bool, str]:
    for t, _st, _sel in good_trails(ctx):
        arn = t.get("CloudWatchLogsLogGroupArn")
        if not arn:
            continue
        # arn:aws:logs:region:acct:log-group:NAME:*
        parts = arn.split(":")
        region, group = parts[3], parts[6]
        for f in ctx.paginate("logs", "DescribeMetricFilters", region, "metricFilters", logGroupName=group):
            pat = _norm(f.get("filterPattern", ""))
            if not all(tok in pat for tok in tokens):
                continue
            for mt in f.get("metricTransformations", []):
                alarms = ctx.paginate("cloudwatch", "DescribeAlarms", region, "MetricAlarms",
                                      AlarmTypes=["MetricAlarm"])
                for a in alarms:
                    if a.get("MetricName") != mt["metricName"] or a.get("Namespace") != mt["metricNamespace"]:
                        continue
                    for action in a.get("AlarmActions", []):
                        if ":sns:" not in action:
                            continue
                        subs = ctx.paginate("sns", "ListSubscriptionsByTopic", region, "Subscriptions", TopicArn=action)
                        if any(s.get("SubscriptionArn", "").startswith("arn:") for s in subs):
                            return True, f"Filter {f['filterName']} with alarm {a['AlarmName']}"
    return False, ("No matching metric filter, alarm and subscribed SNS topic on a multi region trail log group. "
                   "If you monitor this with EventBridge or a SIEM instead, confirm manually.")


def _make_monitor_check(ref, slug, title, tokens):
    @check(id=f"aws.monitoring.{slug}", cloud="aws", service="CloudWatch", title=title, severity="low",
           benchmarks=[(FOUNDATIONS, ref)], calls=MON_CALLS,
           remediation="Create a CloudWatch Logs metric filter on the CloudTrail log group with an alarm to a subscribed SNS topic.")
    def _f(ctx):
        ok, detail = _monitored(ctx, tokens)
        return [(PASS if ok else FAIL, "global", ctx.account_id, detail)]
    return _f


for _ref, _slug, _title, _tokens in MONITORING:
    _make_monitor_check(_ref, _slug, _title, _tokens)


@check(id="aws.securityhub.enabled", cloud="aws", service="Security Hub",
       title="AWS Security Hub is enabled in every assessed region", severity="medium",
       benchmarks=[(FOUNDATIONS, "4.16")], calls=["securityhub:DescribeHub"],
       remediation="Enable Security Hub in each region, ideally through a delegated administrator.")
def securityhub(ctx):
    out = []
    for region in ctx.regions:
        hub = ctx.call("securityhub", "DescribeHub", region, ok_codes=("InvalidAccessException", "ResourceNotFoundException"))
        out.append((PASS if hub else FAIL, region, f"securityhub/{region}", "Enabled" if hub else "Not enabled"))
    return out
