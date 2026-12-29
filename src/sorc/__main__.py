"""Allow python3 -m sorc as an entry point."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
