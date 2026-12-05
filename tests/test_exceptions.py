# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Exceptions file: parsing, matching, expiry and how excepted results appear in every output."""

import csv
import json
from datetime import date
from pathlib import Path

import pytest

from cloudreview import exceptions as ex
from cloudreview.cli import main
from cloudreview.engine import FAIL, PASS, REGISTRY, Finding
from cloudreview.report import EXCEPTED, summarise, write_all

ROOT = Path(__file__).resolve().parent.parent
TODAY = date(2027, 1, 15)

GOOD = """
[[exception]]
id = "EX-1"
check = "aws.s3.block_public_access"
scope = "111111111111"
resource = "s3://public-*"
reason = "Public website"
owner = "Platform lead"
expires = 2027-06-30

[[exception]]
check = "aws.s3.versioning"
reason = "Logs bucket, replaced daily"
owner = "Platform lead"
expires = "2027-01-01"
"""


def test_parse_defaults_and_ids():
    rules = ex.parse(GOOD)
    assert [r.id for r in rules] == ["EX-1", "EX-002"]
    assert rules[1].scope == rules[1].region == rules[1].resource == "*"
    assert rules[1].expires == date(2027, 1, 1)


def test_example_file_is_valid():
    assert len(ex.load(ROOT / "exceptions.example.toml")) >= 2


@pytest.mark.parametrize("text, message", [
    ('[[exception]]\ncheck = "a"\nowner = "o"\nexpires = 2027-01-01', "missing reason"),
    ('[[exception]]\ncheck = "a"\nreason = "r"\nowner = "o"\nexpires = 2027-01-01\nresouce = "x"', "unknown field"),
    ('[[exception]]\ncheck = "*"\nreason = "r"\nowner = "o"\nexpires = 2027-01-01', "matches every finding"),
    ('[[exception]]\ncheck = "a"\nreason = "r"\nowner = "o"\nexpires = "soon"', "must be a date"),
    ('[[exception]]\nid = "X"\ncheck = "a"\nreason = "r"\nowner = "o"\nexpires = 2027-01-01\n'
     '[[exception]]\nid = "X"\ncheck = "b"\nreason = "r"\nowner = "o"\nexpires = 2027-01-01', "more than once"),
    ('[exception]\ncheck = "a"', "two pairs of brackets"),
    ('[exceptions]\ncheck = "a"', "unexpected section"),
    ('check = ', "not valid TOML"),
])
def test_parse_rejects_mistakes(text, message):
    with pytest.raises(ex.ExceptionsError, match=message):
        ex.parse(text)


def _findings():
    return [
        Finding("aws.s3.block_public_access", FAIL, "111111111111", "eu-west-2", "s3://public-site", "open"),
        Finding("aws.s3.block_public_access", FAIL, "111111111111", "eu-west-2", "s3://private-data", "open"),
        Finding("aws.s3.block_public_access", FAIL, "222222222222", "eu-west-2", "s3://public-site", "open"),
        Finding("aws.s3.block_public_access", PASS, "111111111111", "eu-west-2", "s3://public-ok", "ok"),
        Finding("aws.s3.versioning", FAIL, "111111111111", "eu-west-2", "s3://logs", "off"),
    ]


def test_apply_marks_only_matching_fails_and_skips_expired():
    rules = ex.parse(GOOD)
    fs = _findings()
    ex.apply(fs, rules, TODAY)
    assert fs[0].exception["id"] == "EX-1" and fs[0].exception["owner"] == "Platform lead"
    assert fs[1].exception is None          # other resource
    assert fs[2].exception is None          # other account
    assert fs[3].exception is None          # PASS is never excepted
    assert fs[4].exception is None          # EX-002 expired on 2027-01-01
    rows = {r["id"]: r for r in ex.summary(rules, TODAY)}
    assert rows["EX-1"]["matched"] == 1 and rows["EX-1"]["state"] == "active"
    assert rows["EX-002"]["state"] == "expired" and rows["EX-002"]["expired_matches"] == 1


def test_expiry_day_is_inclusive_and_case_is_ignored():
    rules = ex.parse('[[exception]]\ncheck = "azure.storage.*"\nresource = "/subscriptions/ABC/*"\n'
                     'reason = "r"\nowner = "o"\nexpires = 2027-01-15')
    f = {"check_id": "azure.storage.default_deny", "status": "FAIL", "scope": "abc", "region": "uksouth",
         "resource": "/subscriptions/abc/resourceGroups/rg/x", "detail": ""}
    ex.apply([f], rules, TODAY)
    assert f["exception"]["id"] == "EX-001"
    assert ex.summary(rules, TODAY)[0]["state"] == "expires soon"
    ex.apply([f], rules, date(2027, 1, 16))
    assert f["exception"] is None


def test_outputs_show_excepted_results(tmp_path):
    rules = ex.parse(GOOD)
    fs = _findings()
    ex.apply(fs, rules, TODAY)
    checks = [REGISTRY["aws.s3.block_public_access"], REGISTRY["aws.s3.versioning"]]
    rows = {r["check"].id: r for r in summarise(fs, checks)}
    assert rows["aws.s3.block_public_access"]["status"] == FAIL      # two failures are not excepted
    assert rows["aws.s3.block_public_access"]["excepted"] == 1
    assert rows["aws.s3.block_public_access"]["failed"] == 2

    meta = {"tool_version": "t", "finished": "now", "scopes": [], "attack_paths": False}
    write_all(tmp_path, meta, fs, checks, {"aws-foundations"}, [], ex.summary(rules, TODAY))
    data = json.loads((tmp_path / "findings.json").read_text())
    assert data["findings"][0]["status"] == "FAIL" and data["findings"][0]["exception"]["id"] == "EX-1"
    assert data["findings"][1]["exception"] is None
    assert {r["id"] for r in data["exceptions"]} == {"EX-1", "EX-002"}
    with (tmp_path / "findings.csv").open() as fh:
        csv_rows = list(csv.DictReader(fh))
    assert csv_rows[0]["status"] == "FAIL" and csv_rows[0]["exception_id"] == "EX-1"
    assert csv_rows[0]["exception_expires"] == "2027-06-30"
    page = (tmp_path / "report.html").read_text()
    assert "EXCEPTED EX-1" in page and "<h2>Exceptions</h2>" in page and "EXPIRED" in page


def test_check_with_only_excepted_failures_is_excepted():
    rules = ex.parse(GOOD)
    fs = [_findings()[0], _findings()[3]]
    ex.apply(fs, rules, TODAY)
    row = summarise(fs, [REGISTRY["aws.s3.block_public_access"]])[0]
    assert row["status"] == EXCEPTED and row["failed"] == 0


def test_report_without_exceptions_file_is_unchanged(tmp_path):
    meta = {"tool_version": "t", "finished": "now", "scopes": [], "attack_paths": False}
    write_all(tmp_path, meta, _findings(), [REGISTRY["aws.s3.block_public_access"]], {"aws-foundations"}, [])
    assert "exceptions" not in json.loads((tmp_path / "findings.json").read_text())
    assert "<h2>Exceptions</h2>" not in (tmp_path / "report.html").read_text()


def test_exceptions_command(tmp_path, capsys):
    assert main(["exceptions", str(ROOT / "exceptions.example.toml")]) == 0
    assert "no mistakes found" in capsys.readouterr().out
    bad = tmp_path / "bad.toml"
    bad.write_text('[[exception]]\ncheck = "a"\n')
    assert main(["exceptions", str(bad)]) == 1
    assert "missing reason, owner, expires" in capsys.readouterr().out


def test_run_stops_early_on_a_bad_exceptions_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    bad = tmp_path / "bad.toml"
    bad.write_text('[[exception]]\ncheck = "a"\n')
    with pytest.raises(SystemExit, match="missing reason"):
        main(["run", "--cloud", "aws", "--exceptions", str(bad), "--output", str(tmp_path / "out")])
    assert not (tmp_path / "out").exists()      # nothing collected, no run folder


def test_run_applies_exceptions(tmp_path, monkeypatch):
    moto = pytest.importorskip("moto")
    monkeypatch.chdir(tmp_path)
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "eu-west-2"}.items():
        monkeypatch.setenv(k, v)
    exc_file = tmp_path / "exceptions.toml"
    exc_file.write_text('[[exception]]\nid = "EX-PW"\ncheck = "aws.iam.password_*"\nreason = "SSO only, no IAM users"\n'
                        'owner = "Security lead"\nexpires = 2099-12-31\n')
    with moto.mock_aws():
        assert main(["run", "--cloud", "aws", "--regions", "eu-west-2", "--benchmarks", "aws-foundations",
                     "--no-attack-paths", "--exceptions", str(exc_file), "--output", str(tmp_path / "out")]) == 0
    run_dir = next((tmp_path / "out").iterdir())
    data = json.loads((run_dir / "findings.json").read_text())
    marked = [f for f in data["findings"] if f.get("exception")]
    assert marked and all(f["check_id"].startswith("aws.iam.password_") and f["status"] == "FAIL" for f in marked)
    assert data["exceptions"][0]["matched"] == len(marked)
    assert data["meta"]["exceptions"]["file"] == "exceptions.toml" and len(data["meta"]["exceptions"]["sha256"]) == 64
    assert (run_dir / "exceptions.toml").read_text() == exc_file.read_text()
