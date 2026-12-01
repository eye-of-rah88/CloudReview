# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
import sys

from .cli import main

if sys.version_info < (3, 11):
    sys.exit("CloudReview needs Python 3.11 or newer.")

sys.exit(main())
