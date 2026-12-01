# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
from cloudreview.benchmarks import check_updates, parse_versions, resolve_selection

PAGE = ("Recent versions available for CIS Benchmark Amazon Web Services Foundations (7.1.0) "
        "AWS Compute Services (2.0.0) AWS Database Services (2.1.0) AWS Storage Services (1.0.1) "
        "AWS Networking Services (1.0.0)")


def test_parse_versions():
    v = parse_versions(PAGE)
    assert v["Amazon Web Services Foundations"] == "7.1.0"
    assert v["AWS Database Services"] == "2.1.0"


def test_check_updates_flags_newer_and_new():
    rows = {r["title"]: r for r in check_updates(clouds=("aws",), fetch=lambda u: PAGE)}
    assert rows["CIS AWS Database Services Benchmark"]["status"] == "NEWER VERSION AVAILABLE"
    # The newest shipped pack is 6.0.0, so the 7.1.0 on the CIS site is reported as newer.
    found = rows["CIS Amazon Web Services Foundations Benchmark"]
    assert found["status"] == "NEWER VERSION AVAILABLE"
    assert found["catalogue"] == "6.0.0"
    assert rows["CIS AWS Networking Services Benchmark"]["status"].startswith("new benchmark")


def test_selection():
    assert resolve_selection(["aws-foundations"], ["aws", "azure"]) == {"aws-foundations"}
    assert "azure-storage" in resolve_selection(["all"], ["azure"])
    assert not any(k.startswith("aws") for k in resolve_selection(["all"], ["azure"]))


def test_check_updates_up_to_date_when_pack_matches():
    page = PAGE.replace("(7.1.0)", "(6.0.0)")
    rows = {r["title"]: r for r in check_updates(clouds=("aws",), fetch=lambda u: page)}
    assert rows["CIS Amazon Web Services Foundations Benchmark"]["status"] == "up to date"
