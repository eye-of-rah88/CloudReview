# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
import pytest

from tests.harness.aws import AwsHarness, fake_credentials

fake_credentials()


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch):
    """The credential report loop sleeps between polls. moto answers at once."""
    import cloudreview.aws.context as context
    monkeypatch.setattr(context.time, "sleep", lambda _s: None)


@pytest.fixture
def aws_harness():
    moto = pytest.importorskip("moto")
    with moto.mock_aws():
        yield AwsHarness()
