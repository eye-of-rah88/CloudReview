# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""AWS session handling with two layers of read only protection.

Layer 1. A botocore 'before-call' hook on every session refuses any API
operation that is not in the allowlist built from the checks' declared calls
(plus the handful of setup calls listed in SETUP_CALLS). This runs before the
request is signed, so a refused call never leaves the machine.

Layer 2. AwsContext.call() refuses any operation the currently running check
did not declare, so each check can only do what the documentation says.

Results are cached per account, region and parameters so that checks which
share data (for example the bucket list) do not repeat calls.
"""

from __future__ import annotations

import json
import logging
import time

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, EndpointConnectionError, NoCredentialsError

from ..engine import AccessProblem, CallError, UndeclaredCall

log = logging.getLogger("cloudreview")

# Calls used by the tool itself rather than by a specific check.
SETUP_CALLS = {
    "sts:GetCallerIdentity",   # confirm which account the credentials belong to
    "sts:AssumeRole",          # only used when assume_role_name is configured
    "ec2:DescribeRegions",     # discover enabled regions when none are given
}

# Botocore retry settings. Adaptive mode backs off on throttling.
BOTO_CONFIG = Config(retries={"max_attempts": 10, "mode": "adaptive"},
                     user_agent_extra="cloudreview-readonly")

GLOBAL_SERVICE_REGION = "us-east-1"


class ReadOnlyViolation(Exception):
    pass


def build_allowlist(checks) -> set[str]:
    allowed = set(SETUP_CALLS)
    for c in checks:
        allowed.update(c.calls)
    return allowed


def install_guard(session: boto3.Session, allowed: set[str]) -> None:
    def guard(model, **_kwargs):
        name = f"{model.service_model.service_name}:{model.name}"
        if name not in allowed:
            raise ReadOnlyViolation(f"refused non allowlisted AWS call {name}")
    session.events.register("before-call", guard)


ACCESS_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError",
                "UnauthorizedAccess", "Forbidden", "AuthorizationErrorException"}
CREDENTIAL_CODES = {"UnrecognizedClientException", "InvalidClientTokenId", "ExpiredToken",
                    "ExpiredTokenException", "InvalidAccessKeyId", "SignatureDoesNotMatch", "RequestExpired"}
REGION_CODES = {"OptInRequired", "AuthFailure", "InvalidAction", "SubscriptionRequiredException"}
THROTTLE_CODES = {"Throttling", "ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded",
                  "SlowDown", "RequestThrottled"}


def aws_hint(code: str, call: str) -> str:
    from ..permissions import iam_action
    action = iam_action(call) if ":" in call else call
    if code in ACCESS_CODES:
        return (f"The identity is missing {action}. Add it (see policies/aws-cloudreview-readonly-policy.json "
                "or attach SecurityAudit). An SCP, permissions boundary or resource policy can also deny it.")
    if code in CREDENTIAL_CODES:
        return "The credentials are invalid or have expired. Sign in again, for example with aws sso login."
    if code in REGION_CODES:
        return "The region or service is not enabled for this account. Add the region to exclude_regions."
    if code in THROTTLE_CODES:
        return "AWS kept throttling the request after retries. Re-run later or assess fewer regions at once."
    return ""


def to_call_error(exc: Exception, call: str, region: str | None) -> CallError:
    """Turn a botocore exception into a CallError with code, request ID and a hint.
    Only the error response is used. Request headers and credentials are never included."""
    where = region or "global"
    if isinstance(exc, ClientError):
        err = exc.response.get("Error", {})
        meta = exc.response.get("ResponseMetadata", {})
        code = err.get("Code", "")
        cls = AccessProblem if code in ACCESS_CODES else CallError
        return cls(f"{call} failed in {where}. {code}. {err.get('Message', '')}".strip(), call=call, region=where,
                   code=code, http_status=meta.get("HTTPStatusCode"), request_id=meta.get("RequestId", ""),
                   hint=aws_hint(code, call))
    if isinstance(exc, NoCredentialsError):
        return CallError(f"{call} failed. No AWS credentials found.", call=call, region=where,
                         code="NoCredentials", hint="Set a profile in scope.toml or sign in with the AWS CLI first.")
    if isinstance(exc, EndpointConnectionError):
        return CallError(f"{call} failed. Could not connect to the endpoint in {where}.", call=call, region=where,
                         code="EndpointConnectionError",
                         hint="Check network or proxy access to AWS, and that the service exists in this region.")
    return CallError(f"{call} failed in {where}. {type(exc).__name__}. {exc}", call=call, region=where,
                     code=type(exc).__name__)


class AwsContext:
    def __init__(self, session: boto3.Session, account_id: str, regions: list[str],
                 generate_credential_report: bool = True):
        self.session = session
        self.account_id = account_id
        self.regions = regions
        self.generate_credential_report = generate_credential_report
        self.current_check = None
        self._clients = {}
        self._cache = {}
        partition = session.get_partition_for_region(regions[0]) if regions else "aws"
        self.partition = partition

    # Clients -----------------------------------------------------------------
    def client(self, service: str, region: str | None):
        region = region or GLOBAL_SERVICE_REGION
        key = (service, region)
        if key not in self._clients:
            self._clients[key] = self.session.client(service, region_name=region, config=BOTO_CONFIG)
        return self._clients[key]

    def _declared(self, service: str, op: str) -> None:
        name = f"{service}:{op}"
        if self.current_check is None or name not in self.current_check.calls:
            raise UndeclaredCall(name)

    # Calls -------------------------------------------------------------------
    def call(self, service: str, op: str, region: str | None = None, *, ok_codes=(), **params):
        """One API call, cached. ok_codes lists error codes that mean 'not configured'
        rather than a real failure. In that case None is returned."""
        self._declared(service, op)
        key = ("call", service, op, region, json.dumps(params, sort_keys=True, default=str))
        if key in self._cache:
            return self._cache[key]
        client = self.client(service, region)
        method = getattr(client, _snake(op))
        log.debug("CALL %s:%s region=%s params=%s", service, op, region or "global", _safe_params(params))
        try:
            result = method(**params)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code not in ok_codes:
                raise to_call_error(exc, f"{service}:{op}", region) from exc
            log.debug("  %s:%s returned %s, treated as not configured", service, op, code)
            result = None
        except BotoCoreError as exc:
            raise to_call_error(exc, f"{service}:{op}", region) from exc
        self._cache[key] = result
        return result

    def paginate(self, service: str, op: str, region: str | None, result_key: str, **params) -> list:
        """Return every item for result_key across all pages, cached."""
        self._declared(service, op)
        key = ("pages", service, op, region, result_key, json.dumps(params, sort_keys=True, default=str))
        if key in self._cache:
            return self._cache[key]
        client = self.client(service, region)
        items = []
        log.debug("CALL %s:%s region=%s params=%s (all pages)", service, op, region or "global", _safe_params(params))
        try:
            if client.can_paginate(_snake(op)):
                for page in client.get_paginator(_snake(op)).paginate(**params):
                    items.extend(page.get(result_key, []))
            else:
                items = getattr(client, _snake(op))(**params).get(result_key, [])
        except (ClientError, BotoCoreError) as exc:
            raise to_call_error(exc, f"{service}:{op}", region) from exc
        log.debug("  %s:%s returned %d item(s)", service, op, len(items))
        self._cache[key] = items
        return items

    # Shared helpers used by several checks ----------------------------------------
    def credential_report(self) -> list[dict]:
        """IAM credential report as a list of rows. GenerateCredentialReport only
        asks IAM to build the report, it changes no configuration."""
        if ("credreport",) in self._cache:
            return self._cache[("credreport",)]
        rows = None
        for _attempt in range(20):
            got = self.call("iam", "GetCredentialReport",
                            ok_codes=("ReportNotPresent", "ReportExpired", "ReportInProgress"))
            if got is not None:
                text = got["Content"].decode("utf-8")
                lines = text.splitlines()
                header = lines[0].split(",")
                rows = [dict(zip(header, ln.split(","))) for ln in lines[1:]]
                break
            if not self.generate_credential_report:
                raise CallError("No current IAM credential report and generation is turned off.", call="iam:GetCredentialReport",
                                region="global", code="ReportNotPresent",
                                hint="Set generate_credential_report = true, or run aws iam generate-credential-report first.")
            self._cache.pop(("call", "iam", "GetCredentialReport", None, "{}"), None)
            self.call("iam", "GenerateCredentialReport")
            self._cache.pop(("call", "iam", "GenerateCredentialReport", None, "{}"), None)
            time.sleep(3)
        if rows is None:
            raise CallError("IAM credential report was not ready after about a minute.", call="iam:GetCredentialReport",
                            region="global", code="ReportInProgress", hint="Re-run the assessment in a few minutes.")
        self._cache[("credreport",)] = rows
        return rows


def _safe_params(params: dict) -> str:
    """Parameters for the debug log. These are only names, IDs and ARNs, never secrets,
    but values are truncated to keep the log readable."""
    return ", ".join(f"{k}={str(v)[:120]}" for k, v in params.items()) or "-"


def _snake(op: str) -> str:
    from botocore import xform_name
    return xform_name(op)


def session_for_profile(profile: str | None, allowed: set[str]) -> boto3.Session:
    s = boto3.Session(profile_name=profile) if profile else boto3.Session()
    install_guard(s, allowed)
    return s


def assume_role_session(base: boto3.Session, account_id: str, role_name: str,
                        allowed: set[str], external_id: str | None = None,
                        partition: str = "aws") -> boto3.Session:
    sts = base.client("sts", config=BOTO_CONFIG)
    params = {"RoleArn": f"arn:{partition}:iam::{account_id}:role/{role_name}",
              "RoleSessionName": "cloudreview-readonly"}
    if external_id:
        params["ExternalId"] = external_id
    creds = sts.assume_role(**params)["Credentials"]
    s = boto3.Session(aws_access_key_id=creds["AccessKeyId"],
                      aws_secret_access_key=creds["SecretAccessKey"],
                      aws_session_token=creds["SessionToken"])
    install_guard(s, allowed)
    return s


def caller_account(session: boto3.Session) -> str:
    return session.client("sts", config=BOTO_CONFIG).get_caller_identity()["Account"]


def enabled_regions(session: boto3.Session) -> list[str]:
    ec2 = session.client("ec2", region_name=session.region_name or GLOBAL_SERVICE_REGION, config=BOTO_CONFIG)
    resp = ec2.describe_regions(Filters=[{"Name": "opt-in-status",
                                          "Values": ["opt-in-not-required", "opted-in"]}])
    return sorted(r["RegionName"] for r in resp["Regions"])
