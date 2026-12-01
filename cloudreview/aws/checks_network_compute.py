# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Networking (CIS AWS Foundations section 5) and compute checks (CIS AWS Compute Services)."""

from __future__ import annotations

import json

from ..engine import check
from .util import ADMIN_PORTS, COMPUTE, FAIL, FOUNDATIONS, PASS, is_world, port_range_covers


@check(id="aws.ec2.nacl_admin_ports", cloud="aws", service="VPC",
       title="No network ACL allows ingress from 0.0.0.0/0 or ::/0 to remote administration ports", severity="medium",
       benchmarks=[(FOUNDATIONS, "5.2")], calls=["ec2:DescribeNetworkAcls"],
       remediation="Restrict the NACL entry to known source ranges, or remove it.")
def nacl_admin(ctx):
    out = []
    for region in ctx.regions:
        for acl in ctx.paginate("ec2", "DescribeNetworkAcls", region, "NetworkAcls"):
            bad = []
            for e in acl.get("Entries", []):
                if e.get("Egress") or e.get("RuleAction") != "allow":
                    continue
                cidr = e.get("CidrBlock") or e.get("Ipv6CidrBlock") or ""
                if not is_world(cidr):
                    continue
                pr = e.get("PortRange", {})
                for port in ADMIN_PORTS:
                    if port_range_covers(pr.get("From"), pr.get("To"), e.get("Protocol"), port):
                        bad.append(f"rule {e['RuleNumber']} {cidr} port {port}")
            out.append((FAIL if bad else PASS, region, acl["NetworkAclId"],
                        "; ".join(bad) if bad else "No open admin ports"))
    return out


def _sg_open(sg, v6: bool):
    hits = []
    for p in sg.get("IpPermissions", []):
        ranges = [r.get("CidrIpv6") for r in p.get("Ipv6Ranges", [])] if v6 else [r.get("CidrIp") for r in p.get("IpRanges", [])]
        if not any(is_world(c or "") for c in ranges):
            continue
        for port in ADMIN_PORTS:
            if port_range_covers(p.get("FromPort"), p.get("ToPort"), p.get("IpProtocol"), port):
                hits.append(port)
    return sorted(set(hits))


def _sg_check(ctx, v6):
    out = []
    for region in ctx.regions:
        for sg in ctx.paginate("ec2", "DescribeSecurityGroups", region, "SecurityGroups"):
            hits = _sg_open(sg, v6)
            out.append((FAIL if hits else PASS, region, sg["GroupId"],
                        f"Open to {'::/0' if v6 else '0.0.0.0/0'} on {hits}" if hits else "No open admin ports"))
    return out


@check(id="aws.ec2.sg_admin_ports_ipv4", cloud="aws", service="EC2",
       title="No security group allows ingress from 0.0.0.0/0 to remote administration ports", severity="high",
       benchmarks=[(FOUNDATIONS, "5.3"), (COMPUTE, None)], calls=["ec2:DescribeSecurityGroups"],
       remediation="Limit SSH and RDP to known ranges, or use Systems Manager Session Manager.")
def sg_v4(ctx):
    return _sg_check(ctx, False)


@check(id="aws.ec2.sg_admin_ports_ipv6", cloud="aws", service="EC2",
       title="No security group allows ingress from ::/0 to remote administration ports", severity="high",
       benchmarks=[(FOUNDATIONS, "5.4"), (COMPUTE, None)], calls=["ec2:DescribeSecurityGroups"],
       remediation="Limit SSH and RDP to known ranges, or use Systems Manager Session Manager.")
def sg_v6(ctx):
    return _sg_check(ctx, True)


@check(id="aws.ec2.default_sg_restricted", cloud="aws", service="EC2",
       title="The default security group of every VPC restricts all traffic", severity="medium",
       benchmarks=[(FOUNDATIONS, "5.5")], calls=["ec2:DescribeSecurityGroups"],
       remediation="Remove all inbound and outbound rules from default security groups.")
def default_sg(ctx):
    out = []
    for region in ctx.regions:
        for sg in ctx.paginate("ec2", "DescribeSecurityGroups", region, "SecurityGroups"):
            if sg.get("GroupName") != "default":
                continue
            n_in, n_out = len(sg.get("IpPermissions", [])), len(sg.get("IpPermissionsEgress", []))
            ok = n_in == 0 and n_out == 0
            out.append((PASS if ok else FAIL, region, sg["GroupId"], f"{n_in} inbound and {n_out} outbound rules"))
    return out


def instances(ctx, region):
    res = ctx.paginate("ec2", "DescribeInstances", region, "Reservations")
    return [i for r in res for i in r.get("Instances", []) if i.get("State", {}).get("Name") != "terminated"]


@check(id="aws.ec2.imdsv2", cloud="aws", service="EC2",
       title="EC2 instances require IMDSv2", severity="high",
       benchmarks=[(FOUNDATIONS, "5.7"), (COMPUTE, None)], calls=["ec2:DescribeInstances"],
       remediation="Set HttpTokens to required on each instance and in launch templates.")
def imdsv2(ctx):
    out = []
    for region in ctx.regions:
        for i in instances(ctx, region):
            md = i.get("MetadataOptions", {})
            ok = md.get("HttpTokens") == "required" or md.get("HttpEndpoint") == "disabled"
            out.append((PASS if ok else FAIL, region, i["InstanceId"], f"HttpTokens {md.get('HttpTokens')}"))
    return out


@check(id="aws.ec2.public_ip_instances", cloud="aws", service="EC2",
       title="EC2 instances with a public IP address are reviewed", severity="info",
       benchmarks=[(COMPUTE, None)], calls=["ec2:DescribeInstances"], manual=True,
       remediation="Confirm each public instance needs to be directly reachable from the internet.")
def public_instances(ctx):
    out = []
    for region in ctx.regions:
        for i in instances(ctx, region):
            if i.get("PublicIpAddress"):
                out.append(("MANUAL", region, i["InstanceId"], f"Public IP {i['PublicIpAddress']}"))
    return out


@check(id="aws.ec2.amis_not_public", cloud="aws", service="EC2",
       title="AMIs owned by the account are not public", severity="critical",
       benchmarks=[(COMPUTE, None)], calls=["ec2:DescribeImages"],
       remediation="Modify the AMI launch permissions to remove public access.")
def amis(ctx):
    out = []
    for region in ctx.regions:
        for img in ctx.paginate("ec2", "DescribeImages", region, "Images", Owners=["self"]):
            pub = img.get("Public")
            out.append((FAIL if pub else PASS, region, img["ImageId"], "Public" if pub else "Private"))
    return out


@check(id="aws.lambda.not_public", cloud="aws", service="Lambda",
       title="Lambda function resource policies do not allow public invocation", severity="high",
       benchmarks=[(COMPUTE, None)], calls=["lambda:ListFunctions", "lambda:GetPolicy"],
       remediation="Remove the '*' principal or add a source account or ARN condition.")
def lambda_public(ctx):
    out = []
    for region in ctx.regions:
        for fn in ctx.paginate("lambda", "ListFunctions", region, "Functions"):
            got = ctx.call("lambda", "GetPolicy", region, ok_codes=("ResourceNotFoundException",),
                           FunctionName=fn["FunctionArn"])
            public = False
            if got:
                for s in json.loads(got["Policy"]).get("Statement", []):
                    p = s.get("Principal")
                    star = p == "*" or (isinstance(p, dict) and p.get("AWS") == "*")
                    if s.get("Effect") == "Allow" and star and not s.get("Condition"):
                        public = True
            out.append((FAIL if public else PASS, region, fn["FunctionArn"], "Public" if public else "Not public"))
    return out


@check(id="aws.lambda.url_auth", cloud="aws", service="Lambda",
       title="Lambda function URLs require IAM authentication", severity="medium",
       benchmarks=[(COMPUTE, None)], calls=["lambda:ListFunctions", "lambda:ListFunctionUrlConfigs"],
       remediation="Set the function URL AuthType to AWS_IAM, or put it behind an authenticated front end.")
def lambda_url(ctx):
    out = []
    for region in ctx.regions:
        for fn in ctx.paginate("lambda", "ListFunctions", region, "Functions"):
            urls = ctx.paginate("lambda", "ListFunctionUrlConfigs", region, "FunctionUrlConfigs",
                                FunctionName=fn["FunctionName"])
            for u in urls:
                ok = u.get("AuthType") == "AWS_IAM"
                out.append((PASS if ok else FAIL, region, u["FunctionUrl"], f"AuthType {u.get('AuthType')}"))
    return out


# Runtimes AWS lists as deprecated, taken from the Lambda runtime support policy
# on 1 December 2026. Edit this set when AWS publishes new dates.
# Source: https://docs.aws.amazon.com/lambda/latest/dg/runtime-support-policy.html
DEPRECATED_RUNTIMES = {
    "dotnet8", "dotnet9", "python3.10", "provided.al2", "nodejs20.x", "ruby3.2", "python3.9",
    "nodejs18.x", "dotnet6", "python3.8", "nodejs16.x", "dotnet7", "java8", "go1.x", "provided",
    "ruby2.7", "nodejs14.x", "python3.7", "dotnetcore3.1", "nodejs12.x", "python3.6", "dotnet5.0",
    "dotnetcore2.1", "nodejs10.x", "ruby2.5", "python2.7", "nodejs8.10", "nodejs4.3", "nodejs4.3-edge",
    "nodejs6.10", "dotnetcore1.0", "dotnetcore2.0", "nodejs",
}


@check(id="aws.lambda.supported_runtime", cloud="aws", service="Lambda",
       title="Lambda functions use a supported runtime", severity="medium",
       benchmarks=[(COMPUTE, None)], calls=["lambda:ListFunctions"],
       remediation="Upgrade the function to a supported runtime.")
def lambda_runtime(ctx):
    out = []
    for region in ctx.regions:
        for fn in ctx.paginate("lambda", "ListFunctions", region, "Functions"):
            rt = fn.get("Runtime")
            if not rt:
                continue  # container image functions have no managed runtime
            bad = rt in DEPRECATED_RUNTIMES
            out.append((FAIL if bad else PASS, region, fn["FunctionArn"], f"Runtime {rt}"))
    return out
