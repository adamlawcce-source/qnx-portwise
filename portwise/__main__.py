"""Entry point so `python3 -m portwise` works."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
