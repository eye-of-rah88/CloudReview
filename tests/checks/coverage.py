# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Which checks have pass and fail cases.

Run from the repository root:   python -m tests.checks.coverage
Add --missing to list the checks that still need cases.

Every check already has an access denied case and a read only case from
test_sweeps.py, so this report counts only the hand written pass and fail cases.
"""

from __future__ import annotations

import sys
from collections import defaultdict


def coverage():
    from cloudreview.benchmarks import activate
    from cloudreview.engine import REGISTRY
    activate()
    from tests.checks.cases import all_cases
    kinds = defaultdict(set)
    for c in all_cases():
        kinds[c.check_id].add(c.kind)
    return REGISTRY, kinds


def main(argv):
    registry, kinds = coverage()
    print(f"{'cloud':<8}{'checks':>8}{'pass':>8}{'fail':>8}{'both':>8}")
    for cloud in ("aws", "azure", "entra"):
        ids = [i for i, c in registry.items() if c.cloud == cloud]
        p = sum("pass" in kinds[i] for i in ids)
        f = sum("fail" in kinds[i] for i in ids)
        b = sum({"pass", "fail"} <= kinds[i] for i in ids)
        print(f"{cloud:<8}{len(ids):>8}{p:>8}{f:>8}{b:>8}")
    print(f"{'total':<8}{len(registry):>8}{'':>8}{'':>8}{sum({'pass', 'fail'} <= kinds[i] for i in registry):>8}")
    if "--missing" in argv:
        print("\nChecks without both a pass and a fail case:")
        for i in sorted(registry):
            if not {"pass", "fail"} <= kinds[i]:
                print(f"  {i}")


if __name__ == "__main__":
    main(sys.argv[1:])
