# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""AWS side of the per check harness, built on moto. Nothing reaches real AWS.

Seed moto with ordinary boto3 calls through harness.client(), then run one
check with harness.run(check_id). The check gets a session with the real read
only guard installed, allowlisted for that check alone, exactly as run_aws
builds it. A spy on the same session records every operation the check sends
and refuses any that is not a read, even one the check declared. deny() makes
chosen operations fail as AWS would, before moto sees them.
"""

from __future__ import annotations

import fnmatch
import os

import boto3
from botocore.awsrequest import AWSResponse

from cloudreview.aws.context import AwsContext, ReadOnlyViolation, build_allowlist, install_guard

from .core import CheckResult, get_check, run_single

REGION = "eu-west-2"
ACCOUNT = "123456789012"   # moto's default account

# The only AWS operations a check may send that do not start with Get, List or Describe.
# GenerateCredentialReport asks IAM to build the report. BatchGetAccountStatus is a read
# with a batch name. Both are documented in docs/REVIEWER_NOTES.md.
READ_EXCEPTIONS = {"iam:GenerateCredentialReport", "inspector2:BatchGetAccountStatus"}
READ_PREFIXES = ("Get", "List", "Describe")


def fake_credentials():
    os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
    os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
    os.environ.setdefault("AWS_DEFAULT_REGION", REGION)


def is_read_call(name: str) -> bool:
    return name in READ_EXCEPTIONS or name.split(":", 1)[1].startswith(READ_PREFIXES)


class AwsHarness:
    """Use inside moto.mock_aws(). See the aws_harness fixture in tests/checks/conftest.py."""

    def __init__(self, region: str = REGION):
        self.region = region
        self.calls: list[str] = []
        self._deny: list[tuple[str, str, int]] = []

    # Seeding ----------------------------------------------------------------------
    def client(self, service: str, region: str | None = None):
        """An unguarded boto3 client for setting up moto. Never handed to a check."""
        return boto3.client(service, region_name=region or self.region)

    # Failure injection -------------------------------------------------------------
    def deny(self, *patterns: str, code: str = "AccessDenied", status: int = 403) -> "AwsHarness":
        """Make matching calls fail with this error code. Patterns are "service:Operation"
        names and may use * wildcards, so deny("*") refuses everything."""
        self._deny.extend((p, code, status) for p in patterns)
        return self

    def _denied(self, name):
        for pattern, code, status in self._deny:
            if fnmatch.fnmatchcase(name, pattern):
                return code, status
        return None

    # Running -----------------------------------------------------------------------
    def session_for(self, check) -> boto3.Session:
        session = boto3.Session(region_name=self.region)
        install_guard(session, build_allowlist([check]))      # the real guard, first in line

        def spy(model, **_kw):
            name = f"{model.service_model.service_name}:{model.name}"
            self.calls.append(name)
            if not is_read_call(name):
                # The real guard allows any declared call. In tests, a write is refused even when a
                # check declares it, so it never reaches moto and the run reports a guard trip.
                raise ReadOnlyViolation(f"refused AWS call that is not a read: {name}")
            hit = self._denied(name)
            if hit is None:
                return None
            code, status = hit
            # Returning a response from before-call short circuits the request, so moto never sees it.
            http = AWSResponse(url="https://denied.invalid", status_code=status, headers={}, raw=None)
            return http, {"Error": {"Code": code, "Message": f"User is not authorized to perform {name}"},
                          "ResponseMetadata": {"HTTPStatusCode": status, "RequestId": "harness-request-id"}}

        session.events.register("before-call", spy)
        return session

    def run(self, check_id: str, regions: list[str] | None = None) -> CheckResult:
        check = get_check(check_id)
        assert check.cloud == "aws", f"{check_id} is not an AWS check"
        ctx = AwsContext(self.session_for(check), ACCOUNT, regions or [self.region])
        result = run_single(check_id, ctx, ACCOUNT, self.calls)
        result.assert_no_guard_trips()
        undeclared = [c for c in result.calls if c not in check.calls]
        assert not undeclared, f"{check_id} sent calls it did not declare: {undeclared}"
        return result
