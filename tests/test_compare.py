# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Run comparison: every group, the guard against reporting gaps as fixes, and the outputs."""

import csv
import json
from datetime import date

import pytest

from cloudreview import exceptions as ex
from cloudreview.cli import main
from cloudreview.compare import CompareError, compare, load_run

A, B = "111111111111", "222222222222"
CHECKS = [{"id": "aws.s3.block_public_access", "title": "S3 Block Public Access", "severity": "high"},
          {"id": "aws.s3.versioning", "title": "Versioning", "severity": "low"},
          {"id": "aws.iam.root_mfa", "title": "Root MFA", "severity": "critical"},
          {"id": "aws.vpc.flow_logs", "title": "Flow logs", "severity": "medium"}]


def f(check, status, scope=A, resource="", region="eu-west-2", detail="d", exception=None):
    return {"check_id": check, "status": status, "scope": scope, "region": region, "resource": resource,
            "detail": detail, "exception": exception}


def run(findings, scopes=(A, B), started="2026-11-01T10:00:00+00:00", checks=CHECKS):
    return {"meta": {"started": started, "scopes": [{"cloud": "aws", "id": s, "label": s} for s in scopes],
                     "benchmarks_selected": ["aws-foundations"]},
            "checks": checks, "findings": findings}


OLD = run([
    f("aws.s3.block_public_access", "FAIL", resource="s3://a"),        # still failing -> unchanged
    f("aws.s3.block_public_access", "FAIL", resource="s3://b"),        # now passes -> fixed
    f("aws.s3.block_public_access", "FAIL", resource="s3://gone"),     # bucket deleted -> fixed
    f("aws.s3.block_public_access", "PASS", resource="s3://c"),        # now fails -> new
    f("aws.s3.versioning", "FAIL", resource="s3://site"),              # accepted -> excepted
    f("aws.iam.root_mfa", "FAIL", resource=A),                         # later run errors -> not retested
    f("aws.iam.root_mfa", "FAIL", scope=B, resource=B),                # scope missing later -> not retested
    f("aws.vpc.flow_logs", "FAIL", resource="vpc-1"),                  # later run found no VPCs -> fixed
], started="2026-11-01T10:00:00+00:00")

NEW = run([
    f("aws.s3.block_public_access", "FAIL", resource="s3://a"),
    f("aws.s3.block_public_access", "PASS", resource="s3://b"),
    f("aws.s3.block_public_access", "FAIL", resource="s3://c"),
    f("aws.s3.block_public_access", "FAIL", resource="s3://d"),        # new bucket -> new
    f("aws.s3.versioning", "FAIL", resource="s3://site",
      exception={"id": "EX-1", "reason": "Static site", "owner": "Ops", "expires": "2027-06-30"}),
    f("aws.iam.root_mfa", "ERROR", resource=""),
], scopes=(A,), started="2026-12-01T10:00:00+00:00")


def groups(result):
    return {(r["check_id"], r["scope"], r["resource"]): r["group"] for r in result["findings"]}


def test_every_group():
    res = compare(OLD, NEW)
    g = groups(res)
    assert g[("aws.s3.block_public_access", A, "s3://a")] == "unchanged"
    assert g[("aws.s3.block_public_access", A, "s3://b")] == "fixed"
    assert g[("aws.s3.block_public_access", A, "s3://gone")] == "fixed"
    assert g[("aws.s3.block_public_access", A, "s3://c")] == "new"
    assert g[("aws.s3.block_public_access", A, "s3://d")] == "new"
    assert g[("aws.s3.versioning", A, "s3://site")] == "excepted"
    assert g[("aws.iam.root_mfa", A, A)] == "not_retested"
    assert g[("aws.iam.root_mfa", B, B)] == "not_retested"
    assert g[("aws.vpc.flow_logs", A, "vpc-1")] == "fixed"
    assert res["counts"] == {"new": 2, "unchanged": 1, "excepted": 1, "not_retested": 2, "fixed": 3}
    assert any(B in w for w in res["warnings"])
    # the most severe and most urgent come first
    assert res["findings"][0]["group"] == "new"


def test_notes_explain_each_row():
    rows = {(r["check_id"], r["scope"], r["resource"]): r for r in compare(OLD, NEW)["findings"]}
    assert rows[("aws.s3.block_public_access", A, "s3://c")]["note"] == "Earlier result: PASS"
    assert rows[("aws.s3.block_public_access", A, "s3://d")]["note"] == "Earlier result: not assessed"
    assert rows[("aws.s3.block_public_access", A, "s3://gone")]["note"] == "Resource not found in the later run"
    assert rows[("aws.iam.root_mfa", A, A)]["note"] == "Later result: ERROR"
    assert rows[("aws.iam.root_mfa", B, B)]["note"] == "Scope not in the later run"


def test_check_not_run_is_not_a_fix():
    new = run([f("aws.s3.block_public_access", "PASS", resource="s3://x")], checks=CHECKS[:1])
    old = run([f("aws.vpc.flow_logs", "FAIL", resource="vpc-1")])
    row = compare(old, new)["findings"][0]
    assert row["group"] == "not_retested" and row["note"] == "Check not run in the later run"


def test_exceptions_file_overrides_saved_marks():
    rules = ex.parse('[[exception]]\nid = "EX-9"\ncheck = "aws.s3.block_public_access"\nresource = "s3://a"\n'
                     'reason = "r"\nowner = "o"\nexpires = 2027-06-30')
    res = compare(OLD, NEW, rules, date(2027, 1, 1))
    g = groups(res)
    assert g[("aws.s3.block_public_access", A, "s3://a")] == "excepted"
    assert g[("aws.s3.versioning", A, "s3://site")] == "unchanged"     # the saved EX-1 mark is replaced
    assert res["exceptions"][0]["matched"] == 1


def test_swapped_folders_warn():
    assert any("order" in w for w in compare(NEW, OLD)["warnings"])


def test_missing_folder(tmp_path):
    with pytest.raises(CompareError, match="not a run folder"):
        load_run(tmp_path)


def _write(folder, data):
    folder.mkdir()
    (folder / "findings.json").write_text(json.dumps(data))
    return folder


def test_diff_command_writes_outputs(tmp_path, capsys):
    old, new = _write(tmp_path / "old", OLD), _write(tmp_path / "new", NEW)
    assert main(["diff", str(old), str(new)]) == 0
    out = capsys.readouterr().out
    assert "New        2" in out and "Fixed      3" in out
    data = json.loads((new / "comparison.json").read_text())
    assert data["counts"]["excepted"] == 1 and data["before"]["folder"] == str(old)
    with (new / "comparison.csv").open() as fh:
        rows = list(csv.DictReader(fh))
    assert {r["change"] for r in rows} == {"new", "unchanged", "excepted", "not retested", "fixed"}
    assert next(r for r in rows if r["change"] == "excepted")["exception_id"] == "EX-1"
    page = (new / "comparison.html").read_text()
    assert "Not retested (2)" in page and "Accepted risk EX-1" in page


def test_diff_fail_on_new_and_output_folder(tmp_path):
    old, new = _write(tmp_path / "old", OLD), _write(tmp_path / "new", NEW)
    assert main(["diff", str(old), str(new), "--fail-on-new", "--output", str(tmp_path / "cmp")]) == 1
    assert (tmp_path / "cmp" / "comparison.html").exists()
    assert main(["diff", str(old), str(old), "--fail-on-new", "--output", str(tmp_path / "same")]) == 0


def test_diff_bad_folder(tmp_path):
    with pytest.raises(SystemExit, match="not a run folder"):
        main(["diff", str(tmp_path), str(tmp_path)])


def test_error_in_one_region_is_not_a_fix():
    old = run([f("aws.vpc.flow_logs", "FAIL", resource="vpc-9", region="us-east-1")])
    new = run([f("aws.vpc.flow_logs", "PASS", resource="vpc-1", region="eu-west-2"),
               f("aws.vpc.flow_logs", "ERROR", region="us-east-1")])
    row = compare(old, new)["findings"][0]
    assert row["group"] == "not_retested" and row["note"] == "Later result: ERROR"
