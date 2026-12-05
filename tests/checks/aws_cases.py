# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Pass and fail cases for AWS checks, seeded into moto.

Each case is a function that sets up moto through h.client(...) and is
registered with @case(check_id, kind, expect). The harness then runs only that
check, with the real read only guard, and compares what it reports.

* kind is "pass" or "fail". It labels the case for the coverage report.
* expect is a status that every finding must have, or a dict of resource ->
  status when moto's defaults (the default VPC, its security group and so on)
  add findings the case does not care about. A resource key can be part of the
  reported resource, for example a bucket name or a user name. When the
  resource ID is only known after seeding, the seed function can return the
  dict instead.

Every check also gets an access denied case and a read only case for free from
test_sweeps.py, so only pass and fail cases are written here.
"""

from cloudreview.engine import FAIL, PASS

from .cases import case

REGION = "eu-west-2"
LOC = {"LocationConstraint": REGION}
TRUST_EC2 = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'


# S3 ---------------------------------------------------------------------------------
@case("aws.s3.versioning", "pass", PASS)
def _(h):
    s3 = h.client("s3")
    s3.create_bucket(Bucket="kept", CreateBucketConfiguration=LOC)
    s3.put_bucket_versioning(Bucket="kept", VersioningConfiguration={"Status": "Enabled"})


@case("aws.s3.versioning", "fail", {"s3://suspended": FAIL, "s3://never": FAIL})
def _(h):
    s3 = h.client("s3")
    for b in ("suspended", "never"):
        s3.create_bucket(Bucket=b, CreateBucketConfiguration=LOC)
    s3.put_bucket_versioning(Bucket="suspended", VersioningConfiguration={"Status": "Suspended"})


@case("aws.s3.deny_http", "pass", PASS)
def _(h):
    s3 = h.client("s3")
    s3.create_bucket(Bucket="tls-only", CreateBucketConfiguration=LOC)
    s3.put_bucket_policy(Bucket="tls-only", Policy='{"Version":"2012-10-17","Statement":[{"Effect":"Deny",'
                         '"Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::tls-only","arn:aws:s3:::tls-only/*"],'
                         '"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}')


@case("aws.s3.deny_http", "fail", FAIL)
def _(h):
    h.client("s3").create_bucket(Bucket="no-policy", CreateBucketConfiguration=LOC)


# EC2 and EBS -------------------------------------------------------------------------
@case("aws.ebs.default_encryption", "pass", PASS)
def _(h):
    h.client("ec2").enable_ebs_encryption_by_default()


@case("aws.ebs.default_encryption", "fail", FAIL)
def _(h):
    pass   # moto starts with default encryption off, as a new account does


@case("aws.ebs.volumes_encrypted", "pass", PASS)
def _(h):
    h.client("ec2").create_volume(AvailabilityZone=f"{REGION}a", Size=8, Encrypted=True)


@case("aws.ebs.volumes_encrypted", "fail", FAIL)
def _(h):
    h.client("ec2").create_volume(AvailabilityZone=f"{REGION}a", Size=8, Encrypted=False)


def _sg(h, name, cidr, port):
    ec2 = h.client("ec2")
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}])
    return sg


@case("aws.ec2.sg_admin_ports_ipv4", "pass")
def _(h):
    return {_sg(h, "office-ssh", "203.0.113.0/24", 22): PASS}


@case("aws.ec2.sg_admin_ports_ipv4", "fail")
def _(h):
    return {_sg(h, "world-rdp", "0.0.0.0/0", 3389): FAIL}


@case("aws.ec2.imdsv2", "pass", PASS)
def _(h):
    h.client("ec2").run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1,
                                  MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"})


@case("aws.ec2.imdsv2", "fail", FAIL)
def _(h):
    h.client("ec2").run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1,
                                  MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"})


@case("aws.ec2.instance_roles", "pass", PASS)          # declarative rule from the aws-foundations pack
def _(h):
    iam = h.client("iam")
    iam.create_role(RoleName="app", AssumeRolePolicyDocument=TRUST_EC2)
    iam.create_instance_profile(InstanceProfileName="app")
    iam.add_role_to_instance_profile(InstanceProfileName="app", RoleName="app")
    h.client("ec2").run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1,
                                  IamInstanceProfile={"Name": "app"})


@case("aws.ec2.instance_roles", "fail", FAIL)
def _(h):
    h.client("ec2").run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1)


@case("aws.ec2.subnet_no_auto_public_ip", "pass", {"subnet-": PASS})   # aws-extended pack rule
def _(h):
    ec2 = h.client("ec2")
    for s in ec2.describe_subnets()["Subnets"]:     # moto's default subnets map public IPs, like AWS's do
        ec2.modify_subnet_attribute(SubnetId=s["SubnetId"], MapPublicIpOnLaunch={"Value": False})


@case("aws.ec2.subnet_no_auto_public_ip", "fail", {"subnet-": FAIL})
def _(h):
    pass   # the default subnets give instances a public IP


# IAM ---------------------------------------------------------------------------------
@case("aws.iam.password_length", "pass", PASS)
def _(h):
    h.client("iam").update_account_password_policy(MinimumPasswordLength=14)


@case("aws.iam.password_length", "fail", FAIL)
def _(h):
    h.client("iam").update_account_password_policy(MinimumPasswordLength=8)


@case("aws.iam.password_length", "fail", FAIL, name="no policy")
def _(h):
    pass


@case("aws.iam.user_direct_policies", "pass", PASS)
def _(h):
    iam = h.client("iam")
    iam.create_group(GroupName="readers")
    iam.create_user(UserName="reader-user")
    iam.add_user_to_group(GroupName="readers", UserName="reader-user")


@case("aws.iam.user_direct_policies", "fail", {"user/direct-user": FAIL, "user/group-user": PASS})
def _(h):
    iam = h.client("iam")
    iam.create_user(UserName="direct-user")
    iam.create_user(UserName="group-user")
    arn = iam.create_policy(PolicyName="read", PolicyDocument='{"Version":"2012-10-17","Statement":['
                            '{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}')["Policy"]["Arn"]
    iam.attach_user_policy(UserName="direct-user", PolicyArn=arn)


# KMS, RDS, DynamoDB, SQS, VPC ---------------------------------------------------------
@case("aws.kms.rotation", "pass", PASS)
def _(h):
    kms = h.client("kms")
    kms.enable_key_rotation(KeyId=kms.create_key()["KeyMetadata"]["KeyId"])


@case("aws.kms.rotation", "fail", FAIL)
def _(h):
    h.client("kms").create_key()


def _db(h, name, **kw):
    h.client("rds").create_db_instance(DBInstanceIdentifier=name, DBInstanceClass="db.t3.micro", Engine="postgres",
                                       MasterUsername="admin1", MasterUserPassword="Password123!",
                                       AllocatedStorage=20, **kw)


@case("aws.rds.encrypted", "pass", PASS)
def _(h):
    _db(h, "enc", StorageEncrypted=True)


@case("aws.rds.encrypted", "fail", FAIL)
def _(h):
    _db(h, "plain", StorageEncrypted=False)


@case("aws.rds.not_public", "pass", PASS)
def _(h):
    _db(h, "private", PubliclyAccessible=False)


@case("aws.rds.not_public", "fail", FAIL)
def _(h):
    _db(h, "public", PubliclyAccessible=True)


def _table(h, name):
    h.client("dynamodb").create_table(TableName=name, BillingMode="PAY_PER_REQUEST",
                                      KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                                      AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}])


@case("aws.dynamodb.pitr", "pass", PASS)
def _(h):
    _table(h, "orders")
    h.client("dynamodb").update_continuous_backups(
        TableName="orders", PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True})


@case("aws.dynamodb.pitr", "fail", FAIL)
def _(h):
    _table(h, "orders")


@case("aws.sqs.not_public", "pass", PASS)
def _(h):
    h.client("sqs").create_queue(QueueName="private")


@case("aws.sqs.not_public", "fail", FAIL)
def _(h):
    h.client("sqs").create_queue(QueueName="open", Attributes={"Policy": (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sqs:SendMessage",'
        '"Resource":"arn:aws:sqs:eu-west-2:123456789012:open"}]}')})


@case("aws.vpc.flow_logs", "pass", PASS)
def _(h):
    h.client("s3").create_bucket(Bucket="flow-log-bucket", CreateBucketConfiguration=LOC)
    ec2 = h.client("ec2")
    vpcs = [v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"]]
    ec2.create_flow_logs(ResourceIds=vpcs, ResourceType="VPC", TrafficType="ALL", LogDestinationType="s3",
                         LogDestination="arn:aws:s3:::flow-log-bucket")


@case("aws.vpc.flow_logs", "fail", FAIL)
def _(h):
    pass   # the default VPC has no flow log


# CloudTrail ---------------------------------------------------------------------------
def _trail(h, **kw):
    h.client("s3").create_bucket(Bucket="trail-logs", CreateBucketConfiguration=LOC)
    ct = h.client("cloudtrail")
    ct.create_trail(Name="main", S3BucketName="trail-logs", IsMultiRegionTrail=True, **kw)
    ct.start_logging(Name="main")


@case("aws.cloudtrail.log_validation", "pass", PASS)
def _(h):
    _trail(h, EnableLogFileValidation=True)


@case("aws.cloudtrail.log_validation", "fail", FAIL)
def _(h):
    _trail(h, EnableLogFileValidation=False)


@case("aws.cloudtrail.log_validation", "fail", FAIL, name="no trail")
def _(h):
    pass
