import sys

from .cli import main

if sys.version_info < (3, 11):
    sys.exit("CloudReview needs Python 3.11 or newer.")

sys.exit(main())
