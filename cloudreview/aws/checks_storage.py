# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""S3, EFS and EBS checks (CIS AWS Foundations section 2 and 5.1, AWS Storage and Compute Services)."""

from __future__ import annotations

import json

from ..engine import check
from .util import COMPUTE, FAIL, FOUNDATIONS, PASS, STORAGE

LIST = ["s3:ListBuckets", "s3:GetBucketLocation"]


def buckets(ctx):
    """Buckets in scope. A bucket is in scope when its region is in the region list."""
    out = []
    for b in ctx.paginate("s3", "ListBuckets", None, "Buckets"):
        region = b.get("BucketRegion")
        if not region:
            loc = ctx.call("s3", "GetBucketLocation", Bucket=b["Name"])
            region = loc.get("LocationConstraint") or "us-east-1"
            region = "eu-west-1" if region == "EU" else region
        if region in ctx.regions:
            out.append((b["Name"], region))
    return out


def _policy(ctx, name, region):
    got = ctx.call("s3", "GetBucketPolicy", region, ok_codes=("NoSuchBucketPolicy",), Bucket=name)
    return json.loads(got["Policy"]) if got else None


def _denies_http(policy):
    if not policy:
        return False
    sts = policy.get("Statement", [])
    sts = sts if isinstance(sts, list) else [sts]
    for s in sts:
        if s.get("Effect") != "Deny":
            continue
        cond = s.get("Condition", {})
        val = cond.get("Bool", {}).get("aws:SecureTransport")
        if str(val).lower() == "false" or val == ["false"]:
            return True
        tls = cond.get("NumericLessThan", {}).get("s3:TlsVersion")
        if tls:
            return True
    return False


@check(id="aws.s3.deny_http", cloud="aws", service="S3",
       title="S3 bucket policies deny requests that do not use TLS", severity="medium",
       benchmarks=[(FOUNDATIONS, "2.1.1"), (STORAGE, None)], calls=LIST + ["s3:GetBucketPolicy"],
       remediation="Add a Deny statement with condition aws:SecureTransport false to the bucket policy.")
def deny_http(ctx):
    out = []
    for name, region in buckets(ctx):
        ok = _denies_http(_policy(ctx, name, region))
        out.append((PASS if ok else FAIL, region, f"s3://{name}", "Denies plain HTTP" if ok else "Plain HTTP is not denied"))
    return out


@check(id="aws.s3.mfa_delete", cloud="aws", service="S3",
       title="MFA Delete is enabled on S3 buckets", severity="low",
       benchmarks=[(FOUNDATIONS, "2.1.2"), (STORAGE, None)], calls=LIST + ["s3:GetBucketVersioning"],
       remediation="As root, enable versioning with MFA Delete using the CLI.")
def mfa_delete(ctx):
    out = []
    for name, region in buckets(ctx):
        v = ctx.call("s3", "GetBucketVersioning", region, Bucket=name)
        ok = v.get("MFADelete") == "Enabled"
        out.append((PASS if ok else FAIL, region, f"s3://{name}",
                    f"Versioning {v.get('Status', 'off')}, MFA Delete {v.get('MFADelete', 'Disabled')}"))
    return out


def _all_blocked(cfg):
    keys = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    return bool(cfg) and all(cfg.get(k) for k in keys)


@check(id="aws.s3.block_public_access", cloud="aws", service="S3",
       title="S3 Block Public Access is enabled at account or bucket level", severity="high",
       benchmarks=[(FOUNDATIONS, "2.1.4"), (STORAGE, None)],
       calls=LIST + ["s3control:GetPublicAccessBlock", "s3:GetPublicAccessBlock"],
       remediation="Turn on all four Block Public Access settings for the account.")
def block_public(ctx):
    acct = ctx.call("s3control", "GetPublicAccessBlock", ctx.regions[0],
                    ok_codes=("NoSuchPublicAccessBlockConfiguration",), AccountId=ctx.account_id)
    if acct and _all_blocked(acct.get("PublicAccessBlockConfiguration")):
        return [(PASS, "global", ctx.account_id, "Account level Block Public Access is fully enabled")]
    out = []
    for name, region in buckets(ctx):
        b = ctx.call("s3", "GetPublicAccessBlock", region,
                     ok_codes=("NoSuchPublicAccessBlockConfiguration",), Bucket=name)
        ok = b and _all_blocked(b.get("PublicAccessBlockConfiguration"))
        out.append((PASS if ok else FAIL, region, f"s3://{name}",
                    "Bucket level Block Public Access fully on" if ok else "Block Public Access not fully enabled"))
    return out or [(FAIL, "global", ctx.account_id, "Account level Block Public Access is not fully enabled")]


@check(id="aws.s3.policy_not_public", cloud="aws", service="S3",
       title="No S3 bucket policy makes the bucket public", severity="critical",
       benchmarks=[(STORAGE, None)], calls=LIST + ["s3:GetBucketPolicyStatus"],
       remediation="Remove the public principal from the bucket policy.")
def policy_public(ctx):
    out = []
    for name, region in buckets(ctx):
        st = ctx.call("s3", "GetBucketPolicyStatus", region, ok_codes=("NoSuchBucketPolicy",), Bucket=name)
        public = bool(st and st["PolicyStatus"].get("IsPublic"))
        out.append((FAIL if public else PASS, region, f"s3://{name}", "Bucket policy is public" if public else "Not public"))
    return out


@check(id="aws.s3.versioning", cloud="aws", service="S3",
       title="Versioning is enabled on S3 buckets", severity="low",
       benchmarks=[(STORAGE, None)], calls=LIST + ["s3:GetBucketVersioning"],
       remediation="Enable versioning so objects can be recovered after deletion or overwrite.")
def versioning(ctx):
    out = []
    for name, region in buckets(ctx):
        v = ctx.call("s3", "GetBucketVersioning", region, Bucket=name)
        ok = v.get("Status") == "Enabled"
        out.append((PASS if ok else FAIL, region, f"s3://{name}", f"Versioning {v.get('Status', 'never enabled')}"))
    return out


@check(id="aws.efs.encrypted", cloud="aws", service="EFS",
       title="EFS file systems are encrypted at rest", severity="medium",
       benchmarks=[(FOUNDATIONS, "2.3.1"), (STORAGE, None)], calls=["efs:DescribeFileSystems"],
       remediation="EFS encryption is set at creation. Create an encrypted file system and migrate the data.")
def efs(ctx):
    out = []
    for region in ctx.regions:
        for fs in ctx.paginate("efs", "DescribeFileSystems", region, "FileSystems"):
            ok = fs.get("Encrypted")
            out.append((PASS if ok else FAIL, region, fs["FileSystemArn"], "Encrypted" if ok else "Not encrypted"))
    return out


@check(id="aws.ebs.default_encryption", cloud="aws", service="EC2",
       title="EBS encryption by default is enabled in every assessed region", severity="medium",
       benchmarks=[(FOUNDATIONS, "5.1.1"), (STORAGE, None), (COMPUTE, None)],
       calls=["ec2:GetEbsEncryptionByDefault"],
       remediation="EC2 console, Settings, EBS encryption, always encrypt new volumes.")
def ebs_default(ctx):
    out = []
    for region in ctx.regions:
        ok = ctx.call("ec2", "GetEbsEncryptionByDefault", region)["EbsEncryptionByDefault"]
        out.append((PASS if ok else FAIL, region, f"ebs-default/{region}", "Enabled" if ok else "Disabled"))
    return out


@check(id="aws.ebs.volumes_encrypted", cloud="aws", service="EC2",
       title="Attached and unattached EBS volumes are encrypted", severity="medium",
       benchmarks=[(COMPUTE, None), (STORAGE, None)], calls=["ec2:DescribeVolumes"],
       remediation="Snapshot the volume, copy the snapshot with encryption, and restore from it.")
def ebs_volumes(ctx):
    out = []
    for region in ctx.regions:
        for v in ctx.paginate("ec2", "DescribeVolumes", region, "Volumes"):
            ok = v.get("Encrypted")
            out.append((PASS if ok else FAIL, region, v["VolumeId"], "Encrypted" if ok else "Not encrypted"))
    return out


@check(id="aws.ebs.snapshots_not_public", cloud="aws", service="EC2",
       title="EBS snapshots owned by the account are not public", severity="critical",
       benchmarks=[(COMPUTE, None), (STORAGE, None)], calls=["ec2:DescribeSnapshots"],
       remediation="Modify the snapshot permissions to remove the 'all' group.")
def ebs_public(ctx):
    out = []
    for region in ctx.regions:
        pub = ctx.paginate("ec2", "DescribeSnapshots", region, "Snapshots",
                           OwnerIds=["self"], RestorableByUserIds=["all"])
        pub = [s for s in pub if s.get("OwnerId") in (None, ctx.account_id)]
        for s in pub:
            out.append((FAIL, region, s["SnapshotId"], "Snapshot is publicly restorable"))
        if not pub:
            out.append((PASS, region, f"snapshots/{region}", "No public snapshots"))
    return out
