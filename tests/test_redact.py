# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""The redaction tool removes client values from a run folder and keeps it readable."""

import csv
import importlib.util
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "sample-report"


def _load():
    spec = importlib.util.spec_from_file_location("redact_output", ROOT / "tools" / "redact_output.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_redacts_sample_and_keeps_structure(tmp_path):
    run = tmp_path / "cloudreview-20261203-101500"
    shutil.copytree(SAMPLE, run)
    (run / "run.log").write_text(
        "DEBUG   Scope {\"output_dir\": \"C:\\\\Users\\\\someone\\\\OneDrive - Example Org\\\\cr\"}\n"
        "DEBUG   GET management.azure.com/subscriptions/00000000-0000-0000-0000-000000000001/resourcegroups/"
        "rg-exampleco-prod/providers/Microsoft.Storage/storageAccounts/examplecoprodsa01?api-version=2023-01-01\n"
        "DEBUG   CALL s3:GetBucketPolicy region=eu-west-2 params=Bucket=exampleco-finance-backups\n"
        "WARNING scope=123456789012 | User: arn:aws:iam::123456789012:user/svc-deploy from 81.2.69.160, "
        "private 10.1.2.3, kv https://kv-secrets-01.vault.azure.net/ user jane.doe@exampleco.co.uk\n",
        encoding="utf-8")
    (run / "console.txt").write_text("Signed in to ExampleCo tenant\r\n", encoding="utf-16")
    out, mapfile = tmp_path / "redacted", tmp_path / "map.csv"

    rc = _load().main([str(run), "--out", str(out), "--map", str(mapfile), "--client", "ExampleCo"])
    assert rc == 0

    real = [row[2] for row in csv.reader(mapfile.open(encoding="utf-8-sig"))][1:]
    for p in out.rglob("*"):
        body = p.read_text(encoding="utf-8")
        for value in ("123456789012", "00000000-0000-0000-0000-000000000001", "admin@contoso.com", "open-bucket",
                      "svc-deploy", "81.2.69.160", "kv-secrets-01", "someone", "ExampleCo", "exampleco",
                      "jane.doe", "Mail Helper", "rg-exampleco-prod"):
            assert value not in body, (p.name, value)
    assert "123456789012" in real and "svc-deploy" in real
    assert not (out / "map.csv").exists()

    before = json.loads((SAMPLE / "findings.json").read_text(encoding="utf-8"))
    after = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert len(before["findings"]) == len(after["findings"])
    assert before["benchmarks"] == after["benchmarks"]
    assert before["manual_recommendations"] == after["manual_recommendations"]
    log = (out / "run.log").read_text(encoding="utf-8")
    assert "10.1.2.3" in log and "Microsoft.Storage/storageAccounts/" in log
    assert "v5.0.0 6.1.2.3" in (out / "report.html").read_text(encoding="utf-8")


def test_refuses_output_inside_input(tmp_path):
    run = tmp_path / "run"
    shutil.copytree(SAMPLE, run)
    try:
        _load().main([str(run), "--out", str(run / "x")])
    except SystemExit as exc:
        assert "inside" in str(exc)
    else:
        raise AssertionError("expected a refusal")
