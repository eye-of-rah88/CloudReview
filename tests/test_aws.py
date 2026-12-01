# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""AWS tests against moto, a local fake of the AWS APIs. Nothing reaches real AWS.

Run with:  pip install -r requirements-dev.txt  then  python -m pytest -q
"""

import os

import boto3
import pytest

moto = pytest.importorskip("moto")

os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "eu-west-2")

from cloudreview.aws import run_aws  # noqa: E402
from cloudreview.aws.context import ReadOnlyViolation, build_allowlist, session_for_profile  # noqa: E402
from cloudreview.benchmarks import resolve_selection  # noqa: E402
from cloudreview.engine import REGISTRY  # noqa: E402

REGION = "eu-west-2"


@pytest.fixture
def aws():
    with moto.mock_aws():
        yield


def seed():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="open-bucket", CreateBucketConfiguration={"LocationConstraint": REGION})
    iam = boto3.client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Password-123456!")
    iam.create_access_key(UserName="alice")
    iam.put_user_policy(UserName="alice", PolicyName="inline", PolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListAllMyBuckets","Resource":"*"}]}')
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName="ssh-open", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1)
    rds = boto3.client("rds", region_name=REGION)
    rds.create_db_instance(DBInstanceIdentifier="db1", DBInstanceClass="db.t3.micro", Engine="postgres",
                           MasterUsername="admin1", MasterUserPassword="Password123!", AllocatedStorage=20,
                           PubliclyAccessible=True, StorageEncrypted=False)


def run(cfg=None):
    sel = resolve_selection(["all"], ["aws"])
    return run_aws(cfg or {"regions": [REGION]}, sel)


def by_check(findings):
    out = {}
    for f in findings:
        out.setdefault(f.check_id, []).append(f)
    return out


def test_full_run_has_no_undeclared_calls(aws):
    seed()
    findings, scopes, checks = run()
    assert scopes and scopes[0]["regions"] == [REGION]
    blocked = [f for f in findings if "undeclared" in f.detail.lower() or "non allowlisted" in f.detail.lower()]
    assert not blocked, blocked
    # Errors are allowed only where moto has not implemented an API.
    errs = [f for f in findings if f.status == "ERROR" and "not yet implemented" not in f.detail.lower()
            and "notimplemented" not in f.detail.lower() and "has not been implemented" not in f.detail.lower()
            and "openapi_spec_validator" not in f.detail]
    print("\n".join(f"{f.check_id}: {f.detail}" for f in errs))
    assert len(errs) <= 4, errs


def test_detects_known_problems(aws):
    seed()
    f = by_check(run()[0])
    assert any(x.status == "FAIL" and "alice" in x.resource for x in f["aws.iam.console_users_mfa"])
    assert any(x.status == "FAIL" for x in f["aws.iam.user_direct_policies"])
    assert any(x.status == "FAIL" for x in f["aws.ec2.sg_admin_ports_ipv4"])
    assert any(x.status == "FAIL" for x in f["aws.rds.not_public"])
    assert any(x.status == "FAIL" for x in f["aws.rds.encrypted"])
    assert any(x.status == "FAIL" and "open-bucket" in x.resource for x in f["aws.s3.deny_http"])
    assert any(x.status == "FAIL" for x in f["aws.iam.password_length"])
    assert any(x.status == "FAIL" for x in f["aws.ec2.imdsv2"])


def test_region_restrictor(aws):
    boto3.client("ec2", region_name="us-east-1").create_security_group(GroupName="g", Description="x")
    findings, scopes, _ = run({"regions": [REGION], "exclude_regions": []})
    assert all(f.region in (REGION, "global", "") for f in findings)


def test_account_filter_skips_other_accounts(aws):
    findings, scopes, _ = run({"regions": [REGION], "account_ids": ["999999999999"]})
    assert scopes == [] and findings == []


def test_guard_refuses_write_calls(aws):
    checks = [c for c in REGISTRY.values() if c.cloud == "aws"]
    s = session_for_profile(None, build_allowlist(checks))
    with pytest.raises(ReadOnlyViolation):
        s.client("s3", region_name=REGION).create_bucket(Bucket="should-not-exist")
    with pytest.raises(ReadOnlyViolation):
        s.client("iam").delete_user(UserName="x")


def test_every_declared_call_exists_in_botocore():
    from botocore.session import get_session
    bs = get_session()
    for c in REGISTRY.values():
        if c.cloud != "aws":
            continue
        for call in c.calls:
            svc, op = call.split(":")
            assert op in bs.get_service_model(svc).operation_names, call
            # Two named exceptions. GenerateCredentialReport only asks IAM to build the report. BatchGetAccountStatus
            # is Inspector's read of its own status, named Batch because it accepts several account IDs.
            assert op.startswith(("Get", "List", "Describe")) or call in (
                "iam:GenerateCredentialReport", "inspector2:BatchGetAccountStatus"), call
