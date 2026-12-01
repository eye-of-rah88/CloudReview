# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Error logging, problem reporting and redaction."""

import json
import logging
import os

import pytest
from botocore.exceptions import ClientError

from cloudreview.aws.context import to_call_error
from cloudreview.azure.client import azure_hint
from cloudreview.cli import RedactFilter, main
from cloudreview.engine import AccessProblem

moto = pytest.importorskip("moto")


def _redact(msg):
    rec = logging.LogRecord("cloudreview", logging.INFO, __file__, 1, msg, None, None)
    RedactFilter().filter(rec)
    return rec.msg


def test_redaction():
    assert "abc.def" not in _redact("Authorization: Bearer abc.def")
    assert "AKIAABCDEFGHIJKLMNOP" not in _redact("key AKIAABCDEFGHIJKLMNOP used")
    assert "s3cr3t" not in _redact("aws_secret_access_key = s3cr3t")
    assert _redact("console password unused for 45+ days") == "console password unused for 45+ days"


def test_access_denied_gets_permission_hint():
    exc = ClientError({"Error": {"Code": "AccessDenied", "Message": "nope"},
                       "ResponseMetadata": {"RequestId": "req-1", "HTTPStatusCode": 403}}, "GetBucketPolicy")
    ce = to_call_error(exc, "s3:ListBuckets", None)
    assert isinstance(ce, AccessProblem)
    assert ce.request_id == "req-1" and ce.http_status == 403 and ce.code == "AccessDenied"
    assert "s3:ListAllMyBuckets" in ce.hint


def test_azure_hints():
    assert "Microsoft.Storage/storageAccounts/read" in azure_hint(403, "AuthorizationFailed", "storage_accounts", "management.azure.com")
    assert "Global Reader" in azure_hint(403, "Authorization_RequestDenied", "graph_authorization_policy", "graph.microsoft.com")


def test_run_writes_logs_and_problems(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "eu-west-2"}.items():
        monkeypatch.setenv(k, v)
    with moto.mock_aws():
        assert main(["run", "--cloud", "aws", "--regions", "eu-west-2", "--output", str(tmp_path / "out")]) == 0
    run_dir = next((tmp_path / "out").iterdir())
    log_text = (run_dir / "run.log").read_text()
    assert "CALL iam:GetAccountSummary" in log_text          # every API call is in the run log
    assert "testing" not in log_text                          # credentials never appear
    problems = json.loads((run_dir / "errors.json").read_text())
    aa = [p for p in problems if p["check_id"] == "aws.iam.access_analyzer"]
    assert aa and aa[0]["call"] == "accessanalyzer:ListAnalyzers" and aa[0]["region"] == "eu-west-2"
    assert "Run problems" in (run_dir / "report.html").read_text()


def test_bad_profile_is_explained(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "none"))
    main(["run", "--cloud", "aws", "--aws-profile", "does-not-exist", "--output", str(tmp_path / "out")])
    run_dir = next((tmp_path / "out").iterdir())
    problems = json.loads((run_dir / "errors.json").read_text())
    assert problems[0]["code"] == "ProfileNotFound" and "profile" in problems[0]["hint"].lower()
