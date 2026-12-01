# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from ..engine import ERROR, FAIL, INFO, MANUAL, PASS  # noqa: F401  (re-exported)

FOUNDATIONS = "aws-foundations"
COMPUTE = "aws-compute"
DATABASE = "aws-database"
STORAGE = "aws-storage"
EXTENDED = "aws-extended"

ADMIN_PORTS = (22, 3389)


def now():
    return datetime.now(timezone.utc)


def parse_ts(value):
    """Parse a credential report timestamp. Returns None for N/A style values."""
    if not value or value in ("N/A", "not_supported", "no_information"):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def days_since(value):
    ts = value if isinstance(value, datetime) else parse_ts(value)
    if ts is None:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return (now() - ts).days


def is_world(cidr: str) -> bool:
    try:
        return ipaddress.ip_network(cidr, strict=False).prefixlen == 0
    except ValueError:
        return False


def port_range_covers(from_port, to_port, protocol, port) -> bool:
    if protocol in ("-1", -1, "all"):
        return True
    if from_port is None or to_port is None:
        return True
    return int(from_port) <= port <= int(to_port)
