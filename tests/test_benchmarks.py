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
    assert rows["CIS Amazon Web Services Foundations Benchmark"]["status"] == "up to date"
    assert rows["CIS AWS Networking Services Benchmark"]["status"].startswith("new benchmark")


def test_selection():
    assert resolve_selection(["aws-foundations"], ["aws", "azure"]) == {"aws-foundations"}
    assert "azure-storage" in resolve_selection(["all"], ["azure"])
    assert not any(k.startswith("aws") for k in resolve_selection(["all"], ["azure"]))
