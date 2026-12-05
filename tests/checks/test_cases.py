# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Runs every pass and fail case in aws_cases.py and recorded/<cloud>/*.json."""

import pytest

from cloudreview.engine import ERROR, REGISTRY
from tests.harness.azure import RecordedHttp, run_azure_check, run_entra_check

from .cases import all_cases

CASES = all_cases()


def run_case(c, request):
    if c.cloud == "aws":
        h = request.getfixturevalue("aws_harness")
        seeded = c.seed(h)
        return h.run(c.check_id, **c.options), seeded or c.expect
    runner = run_azure_check if c.cloud == "azure" else run_entra_check
    return runner(c.check_id, c.responses, **c.options), c.expect


@pytest.mark.parametrize("c", CASES, ids=[c.test_id for c in CASES])
def test_case(c, request):
    assert c.check_id in REGISTRY, f"{c.source}: unknown check {c.check_id}"
    result, expect = run_case(c, request)
    result.assert_no_crash()
    if c.kind != "error":
        assert ERROR not in result.statuses, f"{c.source}: unexpected ERROR\n{result.describe()}"
    result.expect(expect)


def test_recorded_cases_only_use_declared_endpoints():
    """A typo in a response key would make a case answer nothing and pass by accident."""
    from cloudreview.azure.client import ENDPOINTS
    for c in CASES:
        if c.cloud == "aws":
            continue
        declared = set(REGISTRY[c.check_id].calls)
        for key in c.responses:
            base = key.split("@", 1)[0]
            assert base in ENDPOINTS, f"{c.source}: {key} is not an endpoint key"
            assert base in declared, f"{c.source}: {c.check_id} does not declare {base}"


def test_recorded_http_keeps_the_host_allowlist():
    from cloudreview.azure.client import ReadOnlyViolation
    with pytest.raises(ReadOnlyViolation):
        RecordedHttp().get("https://example.com/v1.0/users", "graph_guests")


def test_every_covered_check_has_a_pass_and_a_fail_case():
    kinds = {}
    for c in CASES:
        kinds.setdefault(c.check_id, set()).add(c.kind)
    lacking = sorted(i for i, k in kinds.items() if not {"pass", "fail"} <= k)
    assert not lacking, f"add the missing pass or fail case for: {lacking}"


def test_cases_cover_all_three_clouds_and_pack_rules():
    covered = {c.check_id for c in CASES}
    for cloud in ("aws", "azure", "entra"):
        assert any(REGISTRY[i].cloud == cloud for i in covered), cloud
    assert any(REGISTRY[i].origin != "code" for i in covered if REGISTRY[i].cloud == "aws")
    assert any(REGISTRY[i].origin != "code" for i in covered if REGISTRY[i].cloud == "azure")
