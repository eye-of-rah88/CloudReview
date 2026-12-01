# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Attack path mapping from findings."""

from cloudreview.attackpaths import CHAINS, TECHNIQUES, analyse, html_section
from cloudreview.engine import REGISTRY


def F(check, status="FAIL", scope="111111111111", resource="r1"):
    return {"check_id": check, "status": status, "scope": scope, "region": "eu-west-2", "resource": resource, "detail": "d"}


def test_every_chain_uses_known_checks_and_techniques():
    for c in CHAINS:
        for cond in c["requires"]:
            for cid in cond:
                assert cid in REGISTRY, (c["id"], cid)
        for cid in c.get("optional", []):
            assert cid in REGISTRY, (c["id"], cid)
        for s in c["steps"]:
            assert s["technique"] in TECHNIQUES, (c["id"], s["technique"])


def test_chain_needs_every_condition():
    data = {"meta": {"scopes": [{"cloud": "aws", "id": "111111111111"}]}, "checks": [],
            "findings": [F("aws.ec2.sg_admin_ports_ipv4"), F("aws.ec2.imdsv2")]}
    assert not [p for p in analyse(data) if p["id"] == "AWS-01"]
    data["findings"].append(F("aws.ec2.instance_admin_role", resource="i-1"))
    p = [p for p in analyse(data) if p["id"] == "AWS-01"][0]
    assert p["status"] == "likely" and p["steps"][1]["technique"] == "T1552.005"
    assert p["break_the_chain"][0]["resources"] == 1
    assert "AWS-01" in html_section([p])


def test_manual_only_condition_needs_review_and_scopes_are_separate():
    data = {"meta": {"scopes": []}, "checks": [],
            "findings": [F("aws.iam.role_cross_account_external_id", status="MANUAL"),
                         F("aws.ec2.sg_admin_ports_ipv4", scope="222222222222"),
                         F("aws.ec2.imdsv2", scope="333333333333"),
                         F("aws.ec2.instance_admin_role", scope="333333333333")]}
    out = {p["id"]: p for p in analyse(data)}
    assert out["AWS-07"]["status"] == "review"
    assert "AWS-01" not in out


def test_tenant_chain_joins_entra_and_azure():
    data = {"meta": {"scopes": [{"cloud": "azure", "id": "sub1", "tenant": "t1"}, {"cloud": "entra", "id": "t1"}]},
            "checks": [], "findings": [F("entra.ca.mfa_admins", scope="t1"),
                                       F("azure.iam.user_access_admin_restricted", scope="sub1")]}
    assert [p for p in analyse(data) if p["id"] == "EN-09" and p["scope"] == "t1"]
