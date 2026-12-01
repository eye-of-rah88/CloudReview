# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Moto tests for the CloudReview 2.0 AWS checks and pack rules."""

import json
import os

import boto3
import pytest

moto = pytest.importorskip("moto")

os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "eu-west-2")

from cloudreview.aws import run_aws  # noqa: E402
from cloudreview.aws.checks_extended import public_statements, secret_hits  # noqa: E402
from cloudreview.benchmarks import resolve_selection  # noqa: E402

REGION = "eu-west-2"


def doc(st):
    return json.dumps({"Version": "2012-10-17", "Statement": st})


def seed():
    iam = boto3.client("iam")
    iam.create_role(RoleName="open-trust", AssumeRolePolicyDocument=doc([{"Effect": "Allow", "Principal": {"AWS": "*"},
                                                                         "Action": "sts:AssumeRole"}]))
    iam.create_role(RoleName="gh-deploy", AssumeRolePolicyDocument=doc([{
        "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
        "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
        "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}}]))
    pol = iam.create_policy(PolicyName="escalate", PolicyDocument=doc([{"Effect": "Allow", "Action": ["iam:Attach*"],
                                                                         "Resource": "*"}]))["Policy"]["Arn"]
    iam.create_role(RoleName="ec2-admin", AssumeRolePolicyDocument=doc([{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                                                       "Action": "sts:AssumeRole"}]))
    iam.attach_role_policy(RoleName="ec2-admin", PolicyArn=pol)
    iam.create_instance_profile(InstanceProfileName="ec2-admin")
    iam.add_role_to_instance_profile(InstanceProfileName="ec2-admin", RoleName="ec2-admin")
    ec2 = boto3.client("ec2", region_name=REGION)
    ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, IamInstanceProfile={"Name": "ec2-admin"})
    ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1)
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName="db-open", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    sqs = boto3.client("sqs", region_name=REGION)
    url = sqs.create_queue(QueueName="q1")["QueueUrl"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": doc([{"Effect": "Allow", "Principal": "*",
                                                                       "Action": "sqs:SendMessage", "Resource": "*"}])})
    boto3.client("secretsmanager", region_name=REGION).create_secret(Name="s1", SecretString="x")


def by_check(findings):
    out = {}
    for f in findings:
        out.setdefault(f.check_id, []).append(f)
    return out


@pytest.fixture
def findings():
    with moto.mock_aws():
        seed()
        f, _, _ = run_aws({"regions": [REGION]}, resolve_selection(["all"], ["aws"]))
        yield by_check(f)


def test_trust_and_escalation(findings):
    f = findings
    assert any(x.status == "FAIL" and x.resource == "open-trust" for x in f["aws.iam.role_trust_public"])
    assert any(x.status == "FAIL" and x.resource == "gh-deploy" for x in f["aws.iam.oidc_trust_restricted"])
    assert any(x.status == "FAIL" and x.resource == "escalate" for x in f["aws.iam.privilege_escalation"])
    assert any(x.status == "FAIL" for x in f["aws.ec2.instance_admin_role"])


def test_exposure_and_pack_rules(findings):
    f = findings
    assert any(x.status == "FAIL" and "3306" in x.detail for x in f["aws.ec2.sg_high_risk_ports"])
    assert any(x.status == "FAIL" for x in f["aws.sqs.not_public"])
    assert any(x.status == "FAIL" for x in f["aws.secretsmanager.rotation"])        # aws-extended pack rule
    roles = f["aws.ec2.instance_roles"]                                              # aws-foundations 6.0.0 pack rule
    assert {x.status for x in roles} == {"PASS", "FAIL"}
    assert "aws.ec2.userdata_secrets" not in f                                       # opt in only


def test_policy_helpers():
    assert public_statements({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]})
    assert not public_statements({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                                 "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}}]})
    assert secret_hits("export AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP") == ["AWS access key ID"]
    assert secret_hits("nothing to see") == []
