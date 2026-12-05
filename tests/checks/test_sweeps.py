# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Sweeps that run every registered check, built in and from packs, on its own.

These need no per check setup, so a new check is covered the moment it is
registered.

* Access denied. Every call the check makes is refused. The check must not
  report PASS or FAIL, because it has not seen anything, and each error must
  carry a hint that tells the assessor what to fix.
* Read only. The check runs against a small populated scope. Every call it
  sends must be one it declared, and a read (Get, List or Describe for AWS, a
  GET to Azure Resource Manager or Microsoft Graph v1.0 for Azure and Entra).
  The real guards stay on, so any attempt to go further also fails the test.
"""

import pytest

from cloudreview.azure.client import ENDPOINTS
from cloudreview.engine import ERROR, FAIL, PASS, REGISTRY
from tests.harness.aws import AwsHarness
from tests.harness.azure import RG, RecordedHttp, run_azure_check, run_entra_check

ALL = sorted(REGISTRY)
BY_CLOUD = {cloud: [c for c in ALL if REGISTRY[c].cloud == cloud] for cloud in ("aws", "azure", "entra")}

# Checks whose API moto has not implemented yet. They still get the access denied sweep.
MOTO_GAPS = {"aws.ec2.account_public_sharing_blocked", "aws.ec2.imds_default_v2", "aws.ssm.instances_managed",
             "aws.iam.access_analyzer"}


@pytest.fixture(scope="module")
def moto_account():
    """One moto account for the whole module, seeded once. Checks only read, and each run
    gets a fresh context and cache, so sharing it is safe and saves seeding 120 times."""
    moto = pytest.importorskip("moto")
    with moto.mock_aws():
        seed_aws(AwsHarness())
        yield


# Access denied ---------------------------------------------------------------------------
@pytest.mark.parametrize("check_id", ALL)
def test_access_denied_is_never_a_pass_or_fail(check_id, request):
    check = REGISTRY[check_id]
    if check.cloud == "aws":
        request.getfixturevalue("moto_account")
        result = AwsHarness().deny("*").run(check_id)
    else:
        http = RecordedHttp(allow_keyvault=check.opt_in == "keyvault_items").deny("*")
        runner = run_azure_check if check.cloud == "azure" else run_entra_check
        result = runner(check_id, http=http)
    result.assert_no_crash()
    assert result.findings, f"no findings at all when access is denied\n{result.describe()}"
    assert not result.statuses & {PASS, FAIL}, f"reported a result without being able to read\n{result.describe()}"
    for f in result.findings:
        if f.status == ERROR:
            assert "Hint:" in f.detail, f"error without a hint\n{result.describe()}"
    for e in result.errors:
        assert e["code"] in ("AccessDenied", "AuthorizationFailed") and e["hint"], result.describe()


# Read only ---------------------------------------------------------------------------------
def seed_aws(h):
    """A small account: a bucket, a user with a key, an open security group, an instance,
    a database, a key, a queue, a topic, a table and a trail."""
    loc = {"LocationConstraint": h.region}
    s3 = h.client("s3")
    s3.create_bucket(Bucket="data", CreateBucketConfiguration=loc)
    iam = h.client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Password-123456!")
    iam.create_access_key(UserName="alice")
    ec2 = h.client("ec2")
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName="ssh-open", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1)
    ec2.create_volume(AvailabilityZone=f"{h.region}a", Size=8)
    h.client("rds").create_db_instance(DBInstanceIdentifier="db1", DBInstanceClass="db.t3.micro", Engine="postgres",
                                       MasterUsername="admin1", MasterUserPassword="Password123!", AllocatedStorage=20)
    h.client("kms").create_key()
    h.client("sqs").create_queue(QueueName="q1")
    h.client("sns").create_topic(Name="t1")
    h.client("dynamodb").create_table(TableName="t1", BillingMode="PAY_PER_REQUEST",
                                      KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                                      AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}])
    s3.create_bucket(Bucket="trail", CreateBucketConfiguration=loc)
    h.client("cloudtrail").create_trail(Name="main", S3BucketName="trail", IsMultiRegionTrail=True)


def generic_scope():
    """One plain resource behind every list endpoint, so checks that read a child of a
    resource (a blob service, a SQL server's firewall, a role holder) make those reads too."""
    out = {}
    for key, (_base, path, _ver, _desc) in ENDPOINTS.items():
        if "{id}" in path or "{vault}" in path:
            continue
        out[key] = [{"id": f"{RG}/providers/Test/{key}/r1", "name": "r1", "location": "uksouth",
                     "properties": {"vaultUri": "https://kv1.vault.azure.net/"}}]
    for check in REGISTRY.values():   # pack rules have their own endpoint keys
        for key in check.calls:
            if key.startswith("rule:") and "{id}" not in ENDPOINTS[key][1]:
                out[key] = [{"id": f"{RG}/providers/Test/rule/r1", "location": "uksouth", "properties": {}}]
    return out


@pytest.mark.parametrize("check_id", [c for c in BY_CLOUD["aws"] if c not in MOTO_GAPS])
def test_aws_check_reads_only_what_it_declares(check_id, moto_account):
    AwsHarness().run(check_id).assert_no_crash()     # run() asserts read only and declared calls


@pytest.mark.parametrize("check_id", BY_CLOUD["azure"] + BY_CLOUD["entra"])
def test_azure_and_entra_checks_read_only_what_they_declare(check_id):
    check = REGISTRY[check_id]
    http = RecordedHttp(generic_scope(), allow_keyvault=check.opt_in == "keyvault_items")
    runner = run_azure_check if check.cloud == "azure" else run_entra_check
    result = runner(check_id, http=http)            # the runner asserts GET only and declared endpoints
    result.assert_no_crash()
    if check.calls != ["graph_organization"]:     # entra.hybrid_identity reuses the tenant read made at sign in
        assert result.calls, f"{check_id} made no calls at all"


def test_moto_gaps_are_still_gaps():
    """When moto implements one of these APIs, move the check back into the read only sweep."""
    import moto
    still = set()
    with moto.mock_aws():
        for check_id in MOTO_GAPS:
            r = AwsHarness().run(check_id)
            if any("not been implemented" in e["message"].lower() or "not yet implemented" in e["message"].lower()
                   for e in r.errors):
                still.add(check_id)
    assert still == MOTO_GAPS, f"moto now supports {sorted(MOTO_GAPS - still)}. Remove them from MOTO_GAPS."
