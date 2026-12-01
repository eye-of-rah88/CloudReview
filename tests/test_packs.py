# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Check packs and declarative rules."""

import hashlib
import json

import pytest

from cloudreview import packs as pk
from cloudreview.benchmarks import load_catalogue
from cloudreview.engine import REGISTRY
from cloudreview.rules import RuleError, evaluate, get_path, validate_rule

CAT = set(load_catalogue())


def rule(**over):
    r = {"id": "aws.test.rule", "cloud": "aws", "service": "EC2", "title": "t", "severity": "low",
         "benchmarks": [["aws-extended", None]], "source": {"call": "ec2:DescribeVolumes", "items": "Volumes"},
         "resource": "VolumeId", "pass_when": {"path": "Encrypted", "op": "truthy"}, "remediation": "r"}
    r.update(over)
    return r


def test_rule_validation_refuses_writes_and_secrets():
    validate_rule(rule(), CAT)
    with pytest.raises(RuleError):
        validate_rule(rule(source={"call": "ec2:DeleteVolume", "items": "x"}), CAT)
    with pytest.raises(RuleError):
        validate_rule(rule(source={"call": "ec2:DescribeNotARealThing", "items": "x"}), CAT)
    az = rule(id="azure.test.rule", cloud="azure", benchmarks=[["azure-extended", None]],
              source={"path": "/subscriptions/{sub}/providers/Microsoft.Storage/storageAccounts/listKeys",
                      "api_version": "2026-09-01", "rbac_action": "Microsoft.Storage/storageAccounts/read"})
    with pytest.raises(RuleError):
        validate_rule(az, CAT)
    az["source"]["path"] = "/subscriptions/{sub}/providers/Microsoft.Cache/redis"
    az["source"]["rbac_action"] = "Microsoft.Cache/redis/write"
    with pytest.raises(RuleError):
        validate_rule(az, CAT)
    en = rule(id="entra.test.rule", cloud="entra", benchmarks=[["entra-review", None]],
              source={"path": "/v1.0/users/x/messages", "graph_permission": "Mail.Read.All"})
    with pytest.raises(RuleError):
        validate_rule(en, CAT)


def test_conditions():
    item = {"a": {"b": [{"c": 1}, {"c": 2}]}, "s": "SMB3.1.1;"}
    assert get_path(item, "a.b[].c") == [1, 2]
    assert evaluate({"path": "a.b[].c", "op": "equals", "value": 2}, item)
    assert not evaluate({"path": "a.b[].c", "op": "all_equals", "value": 2}, item)
    assert evaluate({"all": [{"path": "s", "op": "contains", "value": "SMB3.1.1"},
                             {"path": "s", "op": "not_contains", "value": "SMB2.1"}]}, item)
    assert evaluate({"path": "missing", "op": "falsy"}, item)
    assert not evaluate({"path": "missing", "op": "truthy"}, item)


def test_shipped_packs_are_valid_and_trusted():
    trusted = pk.trusted_hashes()
    for bm, versions in pk.available().items():
        for ver, path in versions:
            assert pk.sha256(path) in trusted, path
            pack = pk.read_pack(path)
            assert not pk.validate_pack(pack, load_catalogue()), (bm, ver)


def test_active_pack_versions_and_rules_registered():
    cat = load_catalogue()
    assert cat["aws-foundations"]["pack_version"] == "6.0.0"
    assert cat["azure-foundations"]["pack_version"] == "5.0.0"
    assert dict(REGISTRY["aws.iam.root_mfa"].benchmarks)["aws-foundations"] == "2.4"
    assert REGISTRY["aws.ec2.instance_roles"].origin == "pack aws-foundations 6.0.0"
    assert dict(REGISTRY["azure.storage.min_tls"].benchmarks)["azure-foundations"] == "9.3.6"


def _pack(tmp_path, version="9.0.0", rules=()):
    pack = {"pack_format": 1, "benchmark": "aws-extended", "version": version, "title": "test",
            "references": {}, "manual": [], "rules": list(rules)}
    src = tmp_path / "in.json"
    src.write_text(json.dumps(pack))
    return src


def test_untrusted_pack_is_skipped_until_approved(tmp_path, monkeypatch):
    base = tmp_path / "packs"
    monkeypatch.setattr(pk, "PACK_DIR", base)
    monkeypatch.setattr(pk, "PENDING_DIR", base / "pending")
    monkeypatch.setattr(pk, "APPROVED_FILE", base / "APPROVED.json")
    monkeypatch.setattr(pk, "TRUSTED_FILE", tmp_path / "trusted.json")
    r = rule(id="aws.test.from_pack")
    dst = pk.install_file(_pack(tmp_path, rules=[r]))
    assert dst.parent.parent.name == "pending"
    assert pk.choose_active(base=base) == {}            # pending packs never run
    pk.approve("aws-extended", "9.0.0", load_catalogue(), who="tester")
    active = pk.choose_active(base=base)
    assert active["aws-extended"]["version"] == "9.0.0"
    # Tampering after approval is refused
    f = pk.pack_path("aws-extended", "9.0.0", base)
    f.write_text(f.read_text().replace('"test"', '"changed"'))
    assert pk.choose_active(base=base) == {}


def test_approve_refuses_invalid_rules(tmp_path, monkeypatch):
    base = tmp_path / "packs"
    monkeypatch.setattr(pk, "PACK_DIR", base)
    monkeypatch.setattr(pk, "PENDING_DIR", base / "pending")
    monkeypatch.setattr(pk, "APPROVED_FILE", base / "APPROVED.json")
    bad = rule(id="aws.test.bad", source={"call": "s3:PutBucketPolicy", "items": "x"})
    pk.install_file(_pack(tmp_path, rules=[bad]))
    with pytest.raises(pk.PackError):
        pk.approve("aws-extended", "9.0.0", load_catalogue())


def test_download_checks_index_hash(tmp_path, monkeypatch):
    base = tmp_path / "packs"
    monkeypatch.setattr(pk, "PENDING_DIR", base / "pending")
    site = tmp_path / "site"
    (site / "aws-extended").mkdir(parents=True)
    body = json.dumps({"pack_format": 1, "benchmark": "aws-extended", "version": "9.1.0", "rules": []}).encode()
    (site / "aws-extended" / "9.1.0.json").write_bytes(body)
    idx = {"pack_format": 1, "packs": [{"benchmark": "aws-extended", "version": "9.1.0", "file": "aws-extended/9.1.0.json",
                                        "sha256": hashlib.sha256(body).hexdigest()}]}
    (site / "index.json").write_text(json.dumps(idx))
    dst = pk.download("aws-extended", "9.1.0", str(site / "index.json"))
    assert dst.exists()
    idx["packs"][0]["sha256"] = "0" * 64
    (site / "index.json").write_text(json.dumps(idx))
    with pytest.raises(pk.PackError):
        pk.download("aws-extended", "9.1.0", str(site / "index.json"))
