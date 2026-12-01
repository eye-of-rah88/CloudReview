# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""CIS AWS Foundations 6.0.0 additions and CloudReview extended AWS checks.

The extended checks cover what other cloud review tools look at beyond CIS, and
what attackers use to get in, move and escalate: threat detection coverage,
exposed services, resource policies open to anyone, role trust policies, IAM
privilege escalation paths and compute roles with administrator rights.
"""

from __future__ import annotations

import base64
import fnmatch
import json
import re
import urllib.parse

from ..engine import check
from .util import COMPUTE, DATABASE, EXTENDED, FAIL, FOUNDATIONS, INFO, MANUAL, PASS, STORAGE, days_since, is_world, \
    port_range_covers

# Policy helpers ----------------------------------------------------------------------


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def load_doc(doc):
    if isinstance(doc, dict):
        return doc
    if not doc:
        return {}
    try:
        return json.loads(doc)
    except ValueError:
        return json.loads(urllib.parse.unquote(doc))


def statements(doc):
    return as_list(load_doc(doc).get("Statement"))


def public_principal(st) -> bool:
    p = st.get("Principal")
    if p == "*":
        return True
    if isinstance(p, dict):
        return any(v == "*" or (isinstance(v, list) and "*" in v) for v in p.values())
    return False


LIMITING_KEYS = ("aws:sourcearn", "aws:sourceaccount", "aws:sourceowner", "aws:principalorgid", "aws:principalaccount",
                 "aws:sourcevpc", "aws:sourcevpce", "aws:sourceip", "aws:principalarn", "aws:sourceorgid",
                 "kms:calleraccount", "kms:viaservice", "aws:userid", "aws:principalorgpaths")


def limited_by_condition(st) -> bool:
    for _op, kv in (st.get("Condition") or {}).items():
        for k in kv:
            if k.lower() in LIMITING_KEYS:
                return True
    return False


def public_statements(doc):
    """Allow statements open to any AWS principal with no condition that limits who."""
    return [s for s in statements(doc) if s.get("Effect") == "Allow" and public_principal(s) and not limited_by_condition(s)]


def action_matches(patterns, action) -> bool:
    return any(fnmatch.fnmatchcase(action.lower(), p.lower()) for p in patterns)


# Account wide IAM data from one paginated call per entity type ------------------------

GAAD = "iam:GetAccountAuthorizationDetails"


def gaad(ctx, kind):
    key = {"Role": "RoleDetailList", "User": "UserDetailList", "Group": "GroupDetailList",
           "LocalManagedPolicy": "Policies"}[kind]
    return ctx.paginate("iam", "GetAccountAuthorizationDetails", None, key, Filter=[kind])


def _default_doc(policy):
    for v in policy.get("PolicyVersionList", []):
        if v.get("IsDefaultVersion"):
            return load_doc(v.get("Document"))
    return {}


def local_policy_docs(ctx):
    return {p["Arn"]: (p.get("PolicyName") or p["Arn"].rsplit("/", 1)[-1], _default_doc(p)) for p in gaad(ctx, "LocalManagedPolicy")}


ADMIN_POLICY_ARN_SUFFIX = ":iam::aws:policy/AdministratorAccess"

ESCALATION_ACTIONS = [
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AttachUserPolicy", "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy", "iam:PutRolePolicy", "iam:AddUserToGroup",
    "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:UpdateAssumeRolePolicy",
    "iam:PassRole", "iam:CreateServiceLinkedRole", "lambda:UpdateFunctionCode", "lambda:CreateFunction",
    "ec2:RunInstances", "ssm:SendCommand", "ssm:StartSession", "ec2-instance-connect:SendSSHPublicKey",
    "cloudformation:CreateStack", "glue:CreateDevEndpoint", "glue:UpdateDevEndpoint", "codebuild:CreateProject",
    "sts:AssumeRole",
]
# The two that matter alone. Most of the others need iam:PassRole or an existing privileged target.
SELF_ESCALATION = {"iam:createpolicyversion", "iam:setdefaultpolicyversion", "iam:attachuserpolicy",
                   "iam:attachgrouppolicy", "iam:attachrolepolicy", "iam:putuserpolicy", "iam:putgrouppolicy",
                   "iam:putrolepolicy", "iam:addusertogroup", "iam:createaccesskey", "iam:createloginprofile",
                   "iam:updateloginprofile", "iam:updateassumerolepolicy"}


def doc_grants(doc, star_resource_only=True):
    """Return (full_admin, escalation actions granted) for a policy document."""
    full, esc = False, set()
    for st in statements(doc):
        if st.get("Effect") != "Allow" or "NotAction" in st:
            continue
        res = as_list(st.get("Resource"))
        if star_resource_only and "*" not in res and not any(r.endswith(":*") for r in res):
            continue
        acts = as_list(st.get("Action"))
        if "*" in acts:
            full = True
        for a in ESCALATION_ACTIONS:
            if action_matches(acts, a):
                esc.add(a)
    return full, esc


def principal_power(ctx):
    """For every role ARN: whether it is an administrator and which escalation actions it has."""
    if ("power",) in ctx._cache:
        return ctx._cache[("power",)]
    local = local_policy_docs(ctx)
    out = {}
    for r in gaad(ctx, "Role"):
        admin, esc = False, set()
        for ap in r.get("AttachedManagedPolicies", []):
            if ap["PolicyArn"].endswith(ADMIN_POLICY_ARN_SUFFIX):
                admin = True
            elif ap["PolicyArn"] in local:
                f, e = doc_grants(local[ap["PolicyArn"]][1])
                admin, esc = admin or f, esc | e
        for ip in r.get("RolePolicyList", []):
            f, e = doc_grants(ip.get("PolicyDocument"))
            admin, esc = admin or f, esc | e
        out[r["Arn"]] = {"admin": admin, "escalation": esc, "name": r["RoleName"],
                         "profiles": [p["Arn"] for p in r.get("InstanceProfileList", [])]}
    ctx._cache[("power",)] = out
    return out


# CIS AWS Foundations 6.0.0 additions ---------------------------------------------------

CRED = ["iam:GenerateCredentialReport", "iam:GetCredentialReport"]


@check(id="aws.iam.keys_at_setup", cloud="aws", service="IAM",
       title="Access keys were not created during initial setup for users with a console password", severity="low",
       benchmarks=[(FOUNDATIONS, None)], calls=CRED,
       remediation="Delete access keys that have never been used. Create keys only when a user needs programmatic access.")
def keys_at_setup(ctx):
    out = []
    for row in ctx.credential_report():
        if row.get("user") == "<root_account>" or row.get("password_enabled") != "true":
            continue
        unused = [n for n in ("1", "2") if row.get(f"access_key_{n}_active") == "true"
                  and row.get(f"access_key_{n}_last_used_date") in ("N/A", "", None)]
        out.append((FAIL if unused else PASS, "global", row["user"],
                    f"Active key(s) {', '.join(unused)} never used" if unused else "No unused keys"))
    return out


@check(id="aws.ec2.cifs_restricted", cloud="aws", service="EC2",
       title="No security group allows CIFS or SMB (port 445) from the internet", severity="high",
       benchmarks=[(FOUNDATIONS, None), (COMPUTE, None)], calls=["ec2:DescribeSecurityGroups"],
       remediation="Remove the rule or restrict port 445 to trusted internal ranges.")
def cifs(ctx):
    return _sg_ports(ctx, {445: "CIFS/SMB"})


@check(id="aws.macie.enabled", cloud="aws", service="Macie",
       title="Amazon Macie is enabled to find sensitive data in S3", severity="low",
       benchmarks=[(FOUNDATIONS, None), (STORAGE, None)], calls=["macie2:GetMacieSession"], manual=True,
       remediation="Enable Amazon Macie, or record the other means used to discover and classify sensitive data.")
def macie(ctx):
    out = []
    for region in ctx.regions:
        got = ctx.call("macie2", "GetMacieSession", region, ok_codes=("AccessDeniedException", "ResourceNotFoundException"))
        st = (got or {}).get("status")
        if st == "ENABLED":
            out.append((PASS, region, ctx.account_id, "Macie is enabled"))
        else:
            out.append((MANUAL, region, ctx.account_id, "Macie is not enabled (or the identity cannot read it). "
                        "Confirm how sensitive data in S3 is discovered."))
    return out


# Security groups ---------------------------------------------------------------------

HIGH_RISK_PORTS = {20: "FTP data", 21: "FTP", 23: "Telnet", 25: "SMTP", 135: "MS RPC", 137: "NetBIOS",
                   139: "NetBIOS", 445: "SMB", 1433: "SQL Server", 1521: "Oracle", 2049: "NFS",
                   2375: "Docker API", 2376: "Docker API TLS", 2379: "etcd", 3306: "MySQL", 3389: "RDP",
                   4333: "mSQL", 5432: "PostgreSQL", 5601: "Kibana", 5900: "VNC", 5984: "CouchDB",
                   5985: "WinRM", 5986: "WinRM HTTPS", 6379: "Redis", 7001: "WebLogic", 8020: "Hadoop",
                   9042: "Cassandra", 9092: "Kafka", 9200: "Elasticsearch", 9300: "Elasticsearch",
                   10250: "Kubelet", 11211: "Memcached", 22: "SSH", 27017: "MongoDB", 50070: "Hadoop"}


def _sg_ports(ctx, ports):
    out = []
    for region in ctx.regions:
        for sg in ctx.paginate("ec2", "DescribeSecurityGroups", region, "SecurityGroups"):
            hits = set()
            for p in sg.get("IpPermissions", []):
                cidrs = [r.get("CidrIp") for r in p.get("IpRanges", [])] + [r.get("CidrIpv6") for r in p.get("Ipv6Ranges", [])]
                if not any(is_world(c or "") for c in cidrs):
                    continue
                for port, label in ports.items():
                    if port_range_covers(p.get("FromPort"), p.get("ToPort"), p.get("IpProtocol"), port):
                        hits.add(f"{port} {label}")
            out.append((FAIL if hits else PASS, region, sg["GroupId"],
                        f"Open to the internet on {', '.join(sorted(hits))}" if hits else "No high risk ports open to the internet"))
    return out


@check(id="aws.ec2.sg_high_risk_ports", cloud="aws", service="EC2",
       title="No security group exposes database, file sharing or management ports to the internet", severity="high",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["ec2:DescribeSecurityGroups"],
       remediation="Restrict these ports to known source ranges or security groups. Put databases and caches in "
                   "private subnets.")
def sg_high_risk(ctx):
    return _sg_ports(ctx, HIGH_RISK_PORTS)


@check(id="aws.ec2.sg_all_ports_open", cloud="aws", service="EC2",
       title="No security group allows all traffic from the internet", severity="critical",
       benchmarks=[(EXTENDED, None)], calls=["ec2:DescribeSecurityGroups"],
       remediation="Replace 'All traffic' rules from 0.0.0.0/0 or ::/0 with the specific ports that are needed.")
def sg_all(ctx):
    out = []
    for region in ctx.regions:
        for sg in ctx.paginate("ec2", "DescribeSecurityGroups", region, "SecurityGroups"):
            bad = False
            for p in sg.get("IpPermissions", []):
                cidrs = [r.get("CidrIp") for r in p.get("IpRanges", [])] + [r.get("CidrIpv6") for r in p.get("Ipv6Ranges", [])]
                wide = p.get("IpProtocol") == "-1" or (p.get("FromPort") == 0 and p.get("ToPort") == 65535)
                if wide and any(is_world(c or "") for c in cidrs):
                    bad = True
            out.append((FAIL if bad else PASS, region, sg["GroupId"], "All ports open to the internet" if bad else "No all ports rule"))
    return out


# Threat detection --------------------------------------------------------------------

@check(id="aws.guardduty.enabled", cloud="aws", service="GuardDuty",
       title="GuardDuty is enabled in every region", severity="high",
       benchmarks=[(EXTENDED, None)], calls=["guardduty:ListDetectors", "guardduty:GetDetector"],
       remediation="Enable GuardDuty in every region, ideally for the whole organisation from a delegated admin account.")
def guardduty(ctx):
    out = []
    for region in ctx.regions:
        ids = ctx.paginate("guardduty", "ListDetectors", region, "DetectorIds")
        on = [d for d in ids if ctx.call("guardduty", "GetDetector", region, DetectorId=d).get("Status") == "ENABLED"]
        out.append((PASS if on else FAIL, region, on[0] if on else ctx.account_id,
                    "GuardDuty enabled" if on else "No enabled GuardDuty detector"))
    return out


GD_FEATURES = {"S3_DATA_EVENTS": "S3 protection", "EKS_AUDIT_LOGS": "EKS audit log monitoring",
               "EBS_MALWARE_PROTECTION": "malware protection for EC2", "RDS_LOGIN_EVENTS": "RDS protection",
               "LAMBDA_NETWORK_LOGS": "Lambda protection", "RUNTIME_MONITORING": "runtime monitoring"}


@check(id="aws.guardduty.protection_plans", cloud="aws", service="GuardDuty",
       title="GuardDuty protection plans are enabled", severity="medium",
       benchmarks=[(EXTENDED, None)], calls=["guardduty:ListDetectors", "guardduty:GetDetector"],
       remediation="Turn on the GuardDuty protection plans that match the services in use.")
def guardduty_features(ctx):
    out = []
    for region in ctx.regions:
        for d in ctx.paginate("guardduty", "ListDetectors", region, "DetectorIds"):
            det = ctx.call("guardduty", "GetDetector", region, DetectorId=d)
            if det.get("Status") != "ENABLED":
                continue
            feats = {f.get("Name"): f.get("Status") for f in det.get("Features", [])}
            off = [label for name, label in GD_FEATURES.items() if feats.get(name) != "ENABLED"]
            out.append((MANUAL if off else PASS, region, d, f"Not enabled: {', '.join(off)}" if off else "All protection plans on"))
    return out


@check(id="aws.inspector.enabled", cloud="aws", service="Inspector",
       title="Amazon Inspector scans EC2, ECR and Lambda for vulnerabilities", severity="medium",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["inspector2:BatchGetAccountStatus"],
       remediation="Activate Amazon Inspector for EC2, ECR and Lambda in each region.")
def inspector(ctx):
    out = []
    for region in ctx.regions:
        got = ctx.call("inspector2", "BatchGetAccountStatus", region, ok_codes=("AccessDeniedException",),
                       accountIds=[ctx.account_id])
        accts = (got or {}).get("accounts", [])
        rs = accts[0].get("resourceState", {}) if accts else {}
        on = [k for k in ("ec2", "ecr", "lambda") if (rs.get(k) or {}).get("status") == "ENABLED"]
        out.append((PASS if len(on) == 3 else FAIL, region, ctx.account_id,
                    f"Scanning enabled for: {', '.join(on) or 'nothing'}"))
    return out


# EKS ---------------------------------------------------------------------------------

def _clusters(ctx):
    for region in ctx.regions:
        for name in ctx.paginate("eks", "ListClusters", region, "clusters"):
            yield region, ctx.call("eks", "DescribeCluster", region, name=name)["cluster"]


EKS = ["eks:ListClusters", "eks:DescribeCluster"]


@check(id="aws.eks.endpoint_not_public", cloud="aws", service="EKS",
       title="EKS cluster API endpoints are private or limited to known addresses", severity="high",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=EKS,
       remediation="Turn off public endpoint access, or restrict publicAccessCidrs to known ranges.")
def eks_public(ctx):
    out = []
    for region, c in _clusters(ctx):
        v = c.get("resourcesVpcConfig", {})
        cidrs = v.get("publicAccessCidrs") or []
        bad = v.get("endpointPublicAccess") and (not cidrs or "0.0.0.0/0" in cidrs)
        out.append((FAIL if bad else PASS, region, c["name"],
                    f"Public endpoint {v.get('endpointPublicAccess')}, allowed {', '.join(cidrs) or '-'}"))
    return out


@check(id="aws.eks.audit_logging", cloud="aws", service="EKS",
       title="EKS control plane audit and authenticator logs are enabled", severity="medium",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=EKS,
       remediation="Enable the audit and authenticator control plane log types.")
def eks_logs(ctx):
    out = []
    for region, c in _clusters(ctx):
        on = {t for lg in c.get("logging", {}).get("clusterLogging", []) if lg.get("enabled") for t in lg.get("types", [])}
        ok = {"audit", "authenticator"} <= on
        out.append((PASS if ok else FAIL, region, c["name"], f"Enabled log types: {', '.join(sorted(on)) or 'none'}"))
    return out


@check(id="aws.eks.secrets_encryption", cloud="aws", service="EKS",
       title="EKS clusters encrypt Kubernetes secrets with KMS", severity="medium",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=EKS,
       remediation="Associate a KMS key for envelope encryption of secrets.")
def eks_secrets(ctx):
    out = []
    for region, c in _clusters(ctx):
        ok = any("secrets" in e.get("resources", []) for e in c.get("encryptionConfig") or [])
        out.append((PASS if ok else FAIL, region, c["name"], "Secrets encrypted with KMS" if ok else "No envelope encryption"))
    return out


# Load balancers and CloudFront -------------------------------------------------------

ELB = ["elbv2:DescribeLoadBalancers", "elbv2:DescribeListeners"]
STRONG_TLS = ("TLS13", "TLS-1-2", "FS-1-2")


def _lbs(ctx):
    for region in ctx.regions:
        for lb in ctx.paginate("elbv2", "DescribeLoadBalancers", region, "LoadBalancers"):
            yield region, lb


def _listeners(ctx, region, lb):
    return ctx.paginate("elbv2", "DescribeListeners", region, "Listeners", LoadBalancerArn=lb["LoadBalancerArn"])


@check(id="aws.elbv2.https_only", cloud="aws", service="ELB",
       title="Internet facing Application Load Balancers redirect HTTP to HTTPS", severity="medium",
       benchmarks=[(EXTENDED, None)], calls=ELB,
       remediation="Change HTTP listeners to a redirect to HTTPS, or remove them.")
def alb_https(ctx):
    out = []
    for region, lb in _lbs(ctx):
        if lb.get("Type") != "application" or lb.get("Scheme") != "internet-facing":
            continue
        plain = [ls for ls in _listeners(ctx, region, lb) if ls.get("Protocol") == "HTTP"
                 and not all(a.get("Type") == "redirect" and (a.get("RedirectConfig") or {}).get("Protocol") == "HTTPS"
                             for a in ls.get("DefaultActions", []))]
        out.append((FAIL if plain else PASS, region, lb["LoadBalancerName"],
                    f"{len(plain)} HTTP listener(s) serve traffic without redirecting" if plain else "HTTPS only"))
    return out


@check(id="aws.elbv2.tls_policy", cloud="aws", service="ELB",
       title="Load balancer TLS listeners use a policy that allows only TLS 1.2 or later", severity="medium",
       benchmarks=[(EXTENDED, None)], calls=ELB,
       remediation="Use a security policy such as ELBSecurityPolicy-TLS13-1-2-2021-06 or newer.")
def alb_tls(ctx):
    out = []
    for region, lb in _lbs(ctx):
        for ls in _listeners(ctx, region, lb):
            if ls.get("Protocol") not in ("HTTPS", "TLS"):
                continue
            pol = ls.get("SslPolicy") or ""
            ok = any(s in pol for s in STRONG_TLS)
            out.append((PASS if ok else FAIL, region, f"{lb['LoadBalancerName']}:{ls.get('Port')}", f"Policy {pol}"))
    return out


@check(id="aws.elbv2.hardening", cloud="aws", service="ELB",
       title="Application Load Balancers drop invalid headers, log access and are protected from deletion",
       severity="low", benchmarks=[(EXTENDED, None)],
       calls=["elbv2:DescribeLoadBalancers", "elbv2:DescribeLoadBalancerAttributes"],
       remediation="Turn on routing.http.drop_invalid_header_fields.enabled, access_logs.s3.enabled and "
                   "deletion_protection.enabled.")
def alb_attrs(ctx):
    out = []
    for region, lb in _lbs(ctx):
        if lb.get("Type") != "application":
            continue
        attrs = {a["Key"]: a.get("Value") for a in ctx.call("elbv2", "DescribeLoadBalancerAttributes", region,
                                                             LoadBalancerArn=lb["LoadBalancerArn"]).get("Attributes", [])}
        off = [k for k in ("routing.http.drop_invalid_header_fields.enabled", "access_logs.s3.enabled",
                           "deletion_protection.enabled") if attrs.get(k) != "true"]
        out.append((FAIL if off else PASS, region, lb["LoadBalancerName"], f"Off: {', '.join(off)}" if off else "All on"))
    return out


def _distributions(ctx):
    items, marker = [], None
    while True:
        got = ctx.call("cloudfront", "ListDistributions", **({"Marker": marker} if marker else {}))
        dl = got.get("DistributionList", {})
        items.extend(dl.get("Items", []))
        marker = dl.get("NextMarker")
        if not dl.get("IsTruncated") or not marker:
            return items


CF = ["cloudfront:ListDistributions"]


@check(id="aws.cloudfront.https_only", cloud="aws", service="CloudFront",
       title="CloudFront distributions require HTTPS and TLS 1.2 or later", severity="medium",
       benchmarks=[(EXTENDED, None)], calls=CF,
       remediation="Set viewer protocol policy to redirect-to-https or https-only, and the minimum protocol to TLSv1.2_2021.")
def cf_https(ctx):
    out = []
    for d in _distributions(ctx):
        policies = [d.get("DefaultCacheBehavior", {}).get("ViewerProtocolPolicy")] + \
                   [b.get("ViewerProtocolPolicy") for b in (d.get("CacheBehaviors") or {}).get("Items", [])]
        minp = (d.get("ViewerCertificate") or {}).get("MinimumProtocolVersion", "")
        bad = "allow-all" in policies or (minp and not minp.startswith(("TLSv1.2", "TLSv1.3")))
        out.append((FAIL if bad else PASS, "global", d["Id"], f"Viewer policies {sorted(set(filter(None, policies)))}, minimum {minp}"))
    return out


@check(id="aws.cloudfront.waf", cloud="aws", service="CloudFront",
       title="CloudFront distributions are protected by AWS WAF", severity="medium",
       benchmarks=[(EXTENDED, None)], calls=CF,
       remediation="Associate an AWS WAF web ACL with the distribution.")
def cf_waf(ctx):
    return [(PASS if d.get("WebACLId") else FAIL, "global", d["Id"], "WAF attached" if d.get("WebACLId") else "No WAF")
            for d in _distributions(ctx)]


@check(id="aws.cloudfront.s3_origin_access", cloud="aws", service="CloudFront",
       title="CloudFront S3 origins use origin access control", severity="medium",
       benchmarks=[(EXTENDED, None), (STORAGE, None)], calls=CF,
       remediation="Use origin access control (OAC) and a bucket policy that only allows the distribution.")
def cf_oac(ctx):
    out = []
    for d in _distributions(ctx):
        for o in (d.get("Origins") or {}).get("Items", []):
            if ".s3" not in o.get("DomainName", "") or "s3-website" in o.get("DomainName", ""):
                continue
            ok = bool(o.get("OriginAccessControlId"))
            legacy = bool((o.get("S3OriginConfig") or {}).get("OriginAccessIdentity"))
            out.append((PASS if ok else (MANUAL if legacy else FAIL), "global", f"{d['Id']} {o.get('Id')}",
                        "Origin access control" if ok else ("Legacy origin access identity" if legacy else "No origin access control")))
    return out


# Containers --------------------------------------------------------------------------

@check(id="aws.ecr.scan_on_push", cloud="aws", service="ECR",
       title="ECR images are scanned for vulnerabilities", severity="medium",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)],
       calls=["ecr:DescribeRepositories", "ecr:GetRegistryScanningConfiguration"],
       remediation="Turn on enhanced scanning (Amazon Inspector) for the registry, or scan on push for each repository.")
def ecr_scan(ctx):
    out = []
    for region in ctx.regions:
        cfg = ctx.call("ecr", "GetRegistryScanningConfiguration", region).get("scanningConfiguration", {})
        enhanced = cfg.get("scanType") == "ENHANCED"
        for r in ctx.paginate("ecr", "DescribeRepositories", region, "repositories"):
            ok = enhanced or (r.get("imageScanningConfiguration") or {}).get("scanOnPush")
            out.append((PASS if ok else FAIL, region, r["repositoryName"],
                        "Enhanced scanning" if enhanced else f"Scan on push {bool(ok)}"))
    return out


@check(id="aws.ecr.not_public", cloud="aws", service="ECR",
       title="ECR repository policies do not allow access by anyone", severity="high",
       benchmarks=[(EXTENDED, None)], calls=["ecr:DescribeRepositories", "ecr:GetRepositoryPolicy"],
       remediation="Remove Principal * statements, or limit them with aws:PrincipalOrgID.")
def ecr_public(ctx):
    out = []
    for region in ctx.regions:
        for r in ctx.paginate("ecr", "DescribeRepositories", region, "repositories"):
            got = ctx.call("ecr", "GetRepositoryPolicy", region, ok_codes=("RepositoryPolicyNotFoundException",),
                           repositoryName=r["repositoryName"])
            pub = public_statements(got.get("policyText")) if got else []
            out.append((FAIL if pub else PASS, region, r["repositoryName"], "Open to anyone" if pub else "Not public"))
    return out


# API Gateway -------------------------------------------------------------------------

@check(id="aws.apigateway.logging_and_waf", cloud="aws", service="API Gateway",
       title="API Gateway REST stages have execution logging and AWS WAF", severity="low",
       benchmarks=[(EXTENDED, None)], calls=["apigateway:GetRestApis", "apigateway:GetStages"],
       remediation="Turn on CloudWatch execution logging for all methods and associate a WAF web ACL with the stage.")
def apigw(ctx):
    out = []
    for region in ctx.regions:
        for api in ctx.paginate("apigateway", "GetRestApis", region, "items"):
            for st in ctx.call("apigateway", "GetStages", region, restApiId=api["id"]).get("item", []):
                lvl = ((st.get("methodSettings") or {}).get("*/*") or {}).get("loggingLevel", "OFF")
                missing = ([] if lvl in ("INFO", "ERROR") else ["logging"]) + ([] if st.get("webAclArn") else ["WAF"])
                out.append((FAIL if missing else PASS, region, f"{api.get('name')}/{st.get('stageName')}",
                            f"Missing {', '.join(missing)}" if missing else "Logging and WAF on"))
    return out


# Resource policies open to anyone ----------------------------------------------------

@check(id="aws.sns.not_public", cloud="aws", service="SNS",
       title="SNS topic policies do not allow access by anyone", severity="high",
       benchmarks=[(EXTENDED, None)], calls=["sns:ListTopics", "sns:GetTopicAttributes"],
       remediation="Limit topic policy principals to named accounts, or add aws:SourceArn or aws:SourceAccount conditions.")
def sns_public(ctx):
    out = []
    for region in ctx.regions:
        for t in ctx.paginate("sns", "ListTopics", region, "Topics"):
            a = ctx.call("sns", "GetTopicAttributes", region, TopicArn=t["TopicArn"]).get("Attributes", {})
            pub = public_statements(a.get("Policy"))
            out.append((FAIL if pub else PASS, region, t["TopicArn"].split(":")[-1], "Open to anyone" if pub else "Not public"))
    return out


@check(id="aws.sqs.not_public", cloud="aws", service="SQS",
       title="SQS queue policies do not allow access by anyone", severity="high",
       benchmarks=[(EXTENDED, None)], calls=["sqs:ListQueues", "sqs:GetQueueAttributes"],
       remediation="Limit queue policy principals to named accounts, or add aws:SourceArn or aws:SourceAccount conditions.")
def sqs_public(ctx):
    out = []
    for region in ctx.regions:
        for url in ctx.paginate("sqs", "ListQueues", region, "QueueUrls"):
            a = ctx.call("sqs", "GetQueueAttributes", region, QueueUrl=url, AttributeNames=["Policy", "KmsMasterKeyId",
                                                                                            "SqsManagedSseEnabled"]).get("Attributes", {})
            pub = public_statements(a.get("Policy"))
            out.append((FAIL if pub else PASS, region, url.rsplit("/", 1)[-1], "Open to anyone" if pub else "Not public"))
    return out


@check(id="aws.sqs_sns.encrypted", cloud="aws", service="SQS",
       title="SQS queues and SNS topics are encrypted at rest", severity="low",
       benchmarks=[(EXTENDED, None)],
       calls=["sqs:ListQueues", "sqs:GetQueueAttributes", "sns:ListTopics", "sns:GetTopicAttributes"],
       remediation="Turn on SSE with an SQS managed key or a KMS key for queues, and a KMS key for topics.")
def msg_encryption(ctx):
    out = []
    for region in ctx.regions:
        for url in ctx.paginate("sqs", "ListQueues", region, "QueueUrls"):
            a = ctx.call("sqs", "GetQueueAttributes", region, QueueUrl=url, AttributeNames=["Policy", "KmsMasterKeyId",
                                                                                            "SqsManagedSseEnabled"]).get("Attributes", {})
            ok = a.get("KmsMasterKeyId") or a.get("SqsManagedSseEnabled") == "true"
            out.append((PASS if ok else FAIL, region, url.rsplit("/", 1)[-1], "Encrypted" if ok else "Not encrypted"))
        for t in ctx.paginate("sns", "ListTopics", region, "Topics"):
            a = ctx.call("sns", "GetTopicAttributes", region, TopicArn=t["TopicArn"]).get("Attributes", {})
            ok = bool(a.get("KmsMasterKeyId"))
            out.append((PASS if ok else FAIL, region, t["TopicArn"].split(":")[-1], "KMS encrypted" if ok else "Not encrypted"))
    return out


KMS = ["kms:ListKeys", "kms:DescribeKey"]


def _cmks(ctx):
    for region in ctx.regions:
        for k in ctx.paginate("kms", "ListKeys", region, "Keys"):
            md = ctx.call("kms", "DescribeKey", region, KeyId=k["KeyId"]).get("KeyMetadata", {})
            if md.get("KeyManager") == "CUSTOMER":
                yield region, md


@check(id="aws.kms.not_public", cloud="aws", service="KMS",
       title="KMS key policies do not allow use by anyone", severity="critical",
       benchmarks=[(EXTENDED, None)], calls=KMS + ["kms:GetKeyPolicy"],
       remediation="Remove Principal * statements from the key policy, or limit them with kms:CallerAccount or aws:PrincipalOrgID.")
def kms_public(ctx):
    out = []
    for region, md in _cmks(ctx):
        if md.get("KeyState") == "PendingDeletion":
            continue
        pol = ctx.call("kms", "GetKeyPolicy", region, KeyId=md["KeyId"], PolicyName="default").get("Policy")
        pub = public_statements(pol)
        out.append((FAIL if pub else PASS, region, md["KeyId"], "Usable by anyone" if pub else "Not public"))
    return out


@check(id="aws.kms.pending_deletion", cloud="aws", service="KMS",
       title="No customer managed KMS key is unexpectedly scheduled for deletion", severity="medium",
       benchmarks=[(EXTENDED, None)], calls=KMS, manual=True,
       remediation="Cancel deletion if the key still protects data. Deleting a key makes its data unrecoverable, "
                   "which attackers use for ransom.")
def kms_deletion(ctx):
    out = [(MANUAL, region, md["KeyId"], f"Scheduled for deletion on {md.get('DeletionDate')}")
           for region, md in _cmks(ctx) if md.get("KeyState") == "PendingDeletion"]
    return out or [(PASS, "global", ctx.account_id, "No customer managed key is pending deletion")]


# IAM trust and privilege escalation -----------------------------------------------------

@check(id="aws.iam.role_trust_public", cloud="aws", service="IAM",
       title="No IAM role can be assumed by any AWS account", severity="critical",
       benchmarks=[(EXTENDED, None)], calls=[GAAD],
       remediation="Name the trusted accounts or roles in the trust policy, and add aws:PrincipalOrgID or sts:ExternalId conditions.")
def role_public(ctx):
    out = []
    for r in gaad(ctx, "Role"):
        pub = public_statements(r.get("AssumeRolePolicyDocument"))
        if pub:
            out.append((FAIL, "global", r["RoleName"], "Trust policy allows any AWS principal"))
    return out or [(PASS, "global", ctx.account_id, "No role trusts every AWS account")]


@check(id="aws.iam.role_cross_account_external_id", cloud="aws", service="IAM",
       title="Roles trusted by other AWS accounts require an external ID or organisation condition", severity="medium",
       benchmarks=[(EXTENDED, None)], calls=[GAAD], manual=True,
       remediation="Add an sts:ExternalId condition for third parties (confused deputy protection), or aws:PrincipalOrgID "
                   "for accounts in your organisation. Remove trust for accounts you no longer use.")
def role_cross_account(ctx):
    out = []
    for r in gaad(ctx, "Role"):
        for st in statements(r.get("AssumeRolePolicyDocument")):
            if st.get("Effect") != "Allow":
                continue
            aws_p = as_list((st.get("Principal") or {}).get("AWS") if isinstance(st.get("Principal"), dict) else None)
            others = sorted({re.sub(r"^arn:[^:]+:iam::(\d{12}):.*$", r"\1", p) for p in aws_p
                             if ctx.account_id not in p and p != "*"})
            if not others:
                continue
            conds = {k.lower() for kv in (st.get("Condition") or {}).values() for k in kv}
            ok = "sts:externalid" in conds or "aws:principalorgid" in conds
            out.append((PASS if ok else MANUAL, "global", r["RoleName"],
                        f"Trusted by {', '.join(others)}" + ("" if ok else " with no external ID or organisation condition")))
    return out or [(PASS, "global", ctx.account_id, "No role trusts another account")]


@check(id="aws.iam.oidc_trust_restricted", cloud="aws", service="IAM",
       title="Roles trusted by GitHub Actions or other OIDC providers are limited to specific repositories or subjects",
       severity="critical", benchmarks=[(EXTENDED, None)], calls=[GAAD],
       remediation="Add a StringEquals or StringLike condition on token.actions.githubusercontent.com:sub naming the "
                   "repository and branch or environment, and on :aud set to sts.amazonaws.com.")
def oidc_trust(ctx):
    out = []
    for r in gaad(ctx, "Role"):
        for st in statements(r.get("AssumeRolePolicyDocument")):
            fed = as_list((st.get("Principal") or {}).get("Federated") if isinstance(st.get("Principal"), dict) else None)
            fed = [f for f in fed if "oidc-provider/" in f]
            if st.get("Effect") != "Allow" or not fed:
                continue
            host = fed[0].split("oidc-provider/", 1)[1]
            subs = []
            for kv in (st.get("Condition") or {}).values():
                for k, v in kv.items():
                    if k.lower().endswith(":sub"):
                        subs += as_list(v)
            weak = not subs or any(s in ("*", "repo:*") or re.match(r"^repo:[^/]+/\*", s) or s.endswith(":*:*") for s in subs)
            if "githubusercontent" in host and any(re.match(r"^repo:\*", s) for s in subs):
                weak = True
            out.append((FAIL if weak else PASS, "global", r["RoleName"],
                        f"Trusts {host} with subject {', '.join(subs) or 'unrestricted'}"))
    return out or [(PASS, "global", ctx.account_id, "No role trusts an OIDC provider")]


@check(id="aws.iam.privilege_escalation", cloud="aws", service="IAM",
       title="No customer policy lets a user or role escalate its own privileges", severity="high",
       benchmarks=[(EXTENDED, None)], calls=[GAAD],
       remediation="Remove the listed actions, or scope them to specific resources and add permissions boundaries. "
                   "Each one lets the holder grant itself more access.")
def privesc(ctx):
    out = []
    local = local_policy_docs(ctx)
    for arn, (name, doc) in local.items():
        _full, esc = doc_grants(doc)
        selfesc = sorted(a for a in esc if a.lower() in SELF_ESCALATION)
        passrole = "iam:PassRole" in esc and esc & {"lambda:CreateFunction", "ec2:RunInstances", "cloudformation:CreateStack",
                                                    "glue:CreateDevEndpoint", "codebuild:CreateProject"}
        if selfesc or passrole:
            detail = ", ".join(selfesc + (["iam:PassRole with " + ", ".join(sorted(passrole))] if passrole else []))
            out.append((FAIL, "global", name, f"Grants on all resources: {detail}"))
    for kind, key in (("User", "UserPolicyList"), ("Role", "RolePolicyList"), ("Group", "GroupPolicyList")):
        for ent in gaad(ctx, kind):
            for ip in ent.get(key, []):
                _full, esc = doc_grants(ip.get("PolicyDocument"))
                selfesc = sorted(a for a in esc if a.lower() in SELF_ESCALATION)
                if selfesc:
                    who = ent.get("UserName") or ent.get("RoleName") or ent.get("GroupName")
                    out.append((FAIL, "global", f"{who}/{ip.get('PolicyName')}", f"Inline policy grants {', '.join(selfesc)}"))
    return out or [(PASS, "global", ctx.account_id, "No customer policy grants self escalation actions on all resources")]


@check(id="aws.iam.no_notaction_allow", cloud="aws", service="IAM",
       title="No customer policy uses Allow with NotAction", severity="medium",
       benchmarks=[(EXTENDED, None)], calls=[GAAD],
       remediation="Rewrite the statement with an explicit Action list. Allow with NotAction grants every action "
                   "not listed, including ones AWS adds later.")
def notaction(ctx):
    out = []
    for _arn, (name, doc) in local_policy_docs(ctx).items():
        if any(s.get("Effect") == "Allow" and "NotAction" in s for s in statements(doc)):
            out.append((FAIL, "global", name, "Allow with NotAction"))
    return out or [(PASS, "global", ctx.account_id, "No Allow with NotAction")]


def _instances(ctx, region):
    return [i for r in ctx.paginate("ec2", "DescribeInstances", region, "Reservations") for i in r.get("Instances", [])]


@check(id="aws.ec2.instance_admin_role", cloud="aws", service="EC2",
       title="No EC2 instance runs with an administrator or privilege escalation role", severity="high",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=[GAAD, "ec2:DescribeInstances"],
       remediation="Give the instance a role with only the permissions it needs. Anyone who can run code on the "
                   "instance, or reach its metadata service through SSRF, gets the role's credentials.")
def instance_admin(ctx):
    power = principal_power(ctx)
    by_profile = {p: v for v in power.values() for p in v["profiles"]}
    out = []
    for region in ctx.regions:
        for i in _instances(ctx, region):
            prof = (i.get("IamInstanceProfile") or {}).get("Arn")
            if not prof or prof not in by_profile:
                continue
            v = by_profile[prof]
            bad = v["admin"] or any(a.lower() in SELF_ESCALATION for a in v["escalation"])
            imds = (i.get("MetadataOptions") or {}).get("HttpTokens")
            detail = f"Role {v['name']}" + (" is an administrator" if v["admin"] else
                                            f" can escalate ({', '.join(sorted(v['escalation']))})" if bad else " is limited")
            detail += f". IMDS tokens {imds}, public IP {i.get('PublicIpAddress') or 'none'}"
            out.append((FAIL if bad else PASS, region, i["InstanceId"], detail))
    return out


@check(id="aws.lambda.admin_role", cloud="aws", service="Lambda",
       title="No Lambda function runs with an administrator or privilege escalation role", severity="high",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=[GAAD, "lambda:ListFunctions"],
       remediation="Give each function its own role with only the permissions it needs.")
def lambda_admin(ctx):
    power = principal_power(ctx)
    out = []
    for region in ctx.regions:
        for f in ctx.paginate("lambda", "ListFunctions", region, "Functions"):
            v = power.get(f.get("Role"))
            if not v:
                continue
            bad = v["admin"] or any(a.lower() in SELF_ESCALATION for a in v["escalation"])
            out.append((FAIL if bad else PASS, region, f["FunctionName"],
                        f"Role {v['name']}" + (" is an administrator" if v["admin"] else " can escalate" if bad else " is limited")))
    return out


# Databases ---------------------------------------------------------------------------

@check(id="aws.rds.snapshots_not_public", cloud="aws", service="RDS",
       title="RDS and Aurora snapshots are not shared publicly", severity="critical",
       benchmarks=[(EXTENDED, None), (DATABASE, None)],
       calls=["rds:DescribeDBSnapshots", "rds:DescribeDBSnapshotAttributes", "rds:DescribeDBClusterSnapshots",
              "rds:DescribeDBClusterSnapshotAttributes"],
       remediation="Remove 'all' from the snapshot's restore attribute. A public snapshot lets anyone copy the database.")
def rds_snap_public(ctx):
    out = []
    for region in ctx.regions:
        for s in ctx.paginate("rds", "DescribeDBSnapshots", region, "DBSnapshots", SnapshotType="manual"):
            attrs = ctx.call("rds", "DescribeDBSnapshotAttributes", region, DBSnapshotIdentifier=s["DBSnapshotIdentifier"])
            vals = [v for a in attrs.get("DBSnapshotAttributesResult", {}).get("DBSnapshotAttributes", [])
                    if a.get("AttributeName") == "restore" for v in a.get("AttributeValues", [])]
            out.append((FAIL if "all" in vals else PASS, region, s["DBSnapshotIdentifier"], "Public" if "all" in vals else "Not public"))
        for s in ctx.paginate("rds", "DescribeDBClusterSnapshots", region, "DBClusterSnapshots", SnapshotType="manual"):
            attrs = ctx.call("rds", "DescribeDBClusterSnapshotAttributes", region,
                             DBClusterSnapshotIdentifier=s["DBClusterSnapshotIdentifier"])
            vals = [v for a in attrs.get("DBClusterSnapshotAttributesResult", {}).get("DBClusterSnapshotAttributes", [])
                    if a.get("AttributeName") == "restore" for v in a.get("AttributeValues", [])]
            out.append((FAIL if "all" in vals else PASS, region, s["DBClusterSnapshotIdentifier"], "Public" if "all" in vals else "Not public"))
    return out


@check(id="aws.dynamodb.kms", cloud="aws", service="DynamoDB",
       title="DynamoDB tables use a KMS key you can audit", severity="low",
       benchmarks=[(EXTENDED, None), (DATABASE, None)], calls=["dynamodb:ListTables", "dynamodb:DescribeTable"],
       remediation="Switch table encryption to the AWS managed key or a customer managed KMS key.")
def ddb_kms(ctx):
    out = []
    for region in ctx.regions:
        for name in ctx.paginate("dynamodb", "ListTables", region, "TableNames"):
            sse = ctx.call("dynamodb", "DescribeTable", region, TableName=name).get("Table", {}).get("SSEDescription") or {}
            ok = sse.get("SSEType") == "KMS" and sse.get("Status") in ("ENABLED", "UPDATING")
            out.append((PASS if ok else FAIL, region, name, "KMS key" if ok else "AWS owned key"))
    return out


@check(id="aws.redshift.audit_logging", cloud="aws", service="Redshift",
       title="Redshift clusters have audit logging enabled", severity="medium",
       benchmarks=[(EXTENDED, None), (DATABASE, None)], calls=["redshift:DescribeClusters", "redshift:DescribeLoggingStatus"],
       remediation="Turn on audit logging to S3 or CloudWatch.")
def redshift_logs(ctx):
    out = []
    for region in ctx.regions:
        for c in ctx.paginate("redshift", "DescribeClusters", region, "Clusters"):
            ok = ctx.call("redshift", "DescribeLoggingStatus", region, ClusterIdentifier=c["ClusterIdentifier"]).get("LoggingEnabled")
            out.append((PASS if ok else FAIL, region, c["ClusterIdentifier"], "Audit logging on" if ok else "Audit logging off"))
    return out


# Certificates, backup, organisation -------------------------------------------------------

@check(id="aws.acm.expiring", cloud="aws", service="ACM",
       title="ACM certificates in use are not about to expire", severity="medium",
       benchmarks=[(EXTENDED, None)], calls=["acm:ListCertificates"],
       remediation="Renew or replace certificates that expire within 30 days. Check DNS validation records for managed renewal.")
def acm_expiring(ctx):
    out = []
    for region in ctx.regions:
        for c in ctx.paginate("acm", "ListCertificates", region, "CertificateSummaryList"):
            left = -days_since(c["NotAfter"]) if c.get("NotAfter") else None
            if left is None:
                continue
            bad = left < 30 and c.get("InUse", True)
            out.append((FAIL if bad else PASS, region, c.get("DomainName", c["CertificateArn"]), f"Expires in {left} day(s)"))
    return out


@check(id="aws.backup.plans", cloud="aws", service="Backup",
       title="AWS Backup plans exist in each region", severity="medium",
       benchmarks=[(EXTENDED, None)], calls=["backup:ListBackupPlans"], manual=True,
       remediation="Create backup plans covering critical resources, and copy backups to a separate account.")
def backup_plans(ctx):
    out = []
    for region in ctx.regions:
        plans = ctx.paginate("backup", "ListBackupPlans", region, "BackupPlansList")
        out.append((PASS if plans else MANUAL, region, ctx.account_id,
                    f"{len(plans)} backup plan(s)" if plans else "No AWS Backup plans. Confirm another backup method is used."))
    return out


@check(id="aws.organizations.member", cloud="aws", service="Organizations",
       title="The account belongs to an AWS Organization with all features", severity="info",
       benchmarks=[(EXTENDED, None)], calls=["organizations:DescribeOrganization"],
       remediation="Use AWS Organizations with all features so SCPs and delegated security services can be used.")
def org_info(ctx):
    got = ctx.call("organizations", "DescribeOrganization", ok_codes=("AWSOrganizationsNotInUseException",))
    if not got:
        return [(INFO, "global", ctx.account_id, "Not part of an AWS Organization")]
    o = got["Organization"]
    return [(INFO, "global", o.get("Id", ctx.account_id), f"Feature set {o.get('FeatureSet')}, management account "
             f"{o.get('MasterAccountId')}{' (this account)' if o.get('MasterAccountId') == ctx.account_id else ''}")]


# EC2 account defaults and hygiene ----------------------------------------------------------

@check(id="aws.ec2.account_public_sharing_blocked", cloud="aws", service="EC2",
       title="Account level block public access is on for EBS snapshots and AMIs", severity="high",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)],
       calls=["ec2:GetSnapshotBlockPublicAccessState", "ec2:GetImageBlockPublicAccessState"],
       remediation="Turn on block public access for EBS snapshots (block-all-sharing) and for AMIs in each region.")
def block_public_sharing(ctx):
    out = []
    for region in ctx.regions:
        s = ctx.call("ec2", "GetSnapshotBlockPublicAccessState", region).get("State")
        i = ctx.call("ec2", "GetImageBlockPublicAccessState", region).get("ImageBlockPublicAccessState")
        ok = s in ("block-all-sharing", "block-new-sharing") and i == "block-new-sharing"
        out.append((PASS if ok else FAIL, region, ctx.account_id, f"Snapshots {s}, AMIs {i}"))
    return out


@check(id="aws.ec2.imds_default_v2", cloud="aws", service="EC2",
       title="The account default for new instances requires IMDSv2", severity="medium",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["ec2:GetInstanceMetadataDefaults"],
       remediation="Set the account level instance metadata default HttpTokens to required in each region.")
def imds_default(ctx):
    out = []
    for region in ctx.regions:
        v = (ctx.call("ec2", "GetInstanceMetadataDefaults", region).get("AccountLevel") or {}).get("HttpTokens")
        out.append((PASS if v == "required" else FAIL, region, ctx.account_id, f"Default HttpTokens {v or 'not set'}"))
    return out


@check(id="aws.ec2.amis_encrypted", cloud="aws", service="EC2",
       title="AMIs owned by the account have encrypted volumes", severity="low",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["ec2:DescribeImages"],
       remediation="Copy the AMI with encryption turned on and deregister the unencrypted one.")
def ami_encrypted(ctx):
    out = []
    for region in ctx.regions:
        for img in ctx.paginate("ec2", "DescribeImages", region, "Images", Owners=["self"]):
            vols = [b["Ebs"] for b in img.get("BlockDeviceMappings", []) if "Ebs" in b]
            ok = all(v.get("Encrypted") for v in vols)
            out.append((PASS if ok else FAIL, region, img["ImageId"], "Encrypted" if ok else "Unencrypted volume(s)"))
    return out


@check(id="aws.ec2.unused_volumes", cloud="aws", service="EC2",
       title="Unattached EBS volumes are reviewed", severity="low",
       benchmarks=[(EXTENDED, None)], calls=["ec2:DescribeVolumes"], manual=True,
       remediation="Snapshot and delete volumes that are no longer needed. Old volumes often hold forgotten data.")
def unused_volumes(ctx):
    out = []
    for region in ctx.regions:
        vols = ctx.paginate("ec2", "DescribeVolumes", region, "Volumes", Filters=[{"Name": "status", "Values": ["available"]}])
        out += [(MANUAL, region, v["VolumeId"], f"Unattached, {v.get('Size')} GiB, encrypted {v.get('Encrypted')}") for v in vols]
    return out or [(PASS, "global", ctx.account_id, "No unattached volumes")]


@check(id="aws.ssm.instances_managed", cloud="aws", service="Systems Manager",
       title="Running EC2 instances are managed by Systems Manager", severity="low",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["ec2:DescribeInstances", "ssm:DescribeInstanceInformation"],
       remediation="Install the SSM Agent and attach an instance profile that allows Systems Manager, so instances can "
                   "be patched and reached without opening SSH or RDP.")
def ssm_managed(ctx):
    out = []
    for region in ctx.regions:
        managed = {i["InstanceId"] for i in ctx.paginate("ssm", "DescribeInstanceInformation", region, "InstanceInformationList")}
        for i in _instances(ctx, region):
            if (i.get("State") or {}).get("Name") != "running":
                continue
            ok = i["InstanceId"] in managed
            out.append((PASS if ok else FAIL, region, i["InstanceId"], "Managed" if ok else "Not managed by Systems Manager"))
    return out


# Opt in secret scanning ----------------------------------------------------------------------

SECRET_PATTERNS = {
    "AWS access key ID": re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),
    "private key": re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "GitHub token": re.compile(r"\b(ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "connection string with password": re.compile(r"(?i)(password|pwd)\s*=\s*[^;\s]{4,}"),
    "Azure storage key": re.compile(r"AccountKey=[A-Za-z0-9+/=]{40,}"),
    "JSON web token": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+"),
    "password or secret assignment": re.compile(r"(?i)\b(passwd|password|secret|api[_-]?key|token)\b\s*[=:]\s*['\"]?[^\s'\"]{8,}"),
}
SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential)")


def secret_hits(text: str) -> list[str]:
    """Names of the patterns found. The matched values are never returned, stored or logged."""
    return [name for name, pat in SECRET_PATTERNS.items() if pat.search(text or "")]


@check(id="aws.lambda.env_secrets", cloud="aws", service="Lambda",
       title="Lambda environment variables do not hold plain text secrets", severity="high",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["lambda:ListFunctions"], opt_in="scan_for_secrets",
       remediation="Move secrets to Secrets Manager or Parameter Store and read them at runtime.")
def lambda_env(ctx):
    out = []
    for region in ctx.regions:
        for f in ctx.paginate("lambda", "ListFunctions", region, "Functions"):
            env = (f.get("Environment") or {}).get("Variables") or {}
            flagged = sorted({k for k, v in env.items() if secret_hits(str(v)) or (SECRET_NAME.search(k) and len(str(v)) >= 8)})
            out.append((FAIL if flagged else PASS, region, f["FunctionName"],
                        f"Possible secrets in variables: {', '.join(flagged)} (values not recorded)" if flagged else "No secrets found"))
    return out


@check(id="aws.ec2.userdata_secrets", cloud="aws", service="EC2",
       title="EC2 user data does not hold plain text secrets", severity="high",
       benchmarks=[(EXTENDED, None), (COMPUTE, None)], calls=["ec2:DescribeInstances", "ec2:DescribeInstanceAttribute"],
       opt_in="scan_for_secrets",
       remediation="Remove secrets from user data. Anyone with ec2:DescribeInstanceAttribute, or code on the instance, "
                   "can read it. Use Secrets Manager and an instance role.")
def userdata(ctx):
    out = []
    for region in ctx.regions:
        for i in _instances(ctx, region):
            got = ctx.call("ec2", "DescribeInstanceAttribute", region, InstanceId=i["InstanceId"], Attribute="userData")
            raw = ((got or {}).get("UserData") or {}).get("Value")
            if not raw:
                continue
            try:
                text = base64.b64decode(raw).decode("utf-8", "ignore")
            except ValueError:
                text = ""
            hits = secret_hits(text)
            ctx._cache.pop(("call", "ec2", "DescribeInstanceAttribute", region,
                            json.dumps({"Attribute": "userData", "InstanceId": i["InstanceId"]}, sort_keys=True)), None)
            del text, raw
            out.append((FAIL if hits else PASS, region, i["InstanceId"],
                        f"User data matches: {', '.join(hits)} (values not recorded)" if hits else "No secrets found"))
    return out
