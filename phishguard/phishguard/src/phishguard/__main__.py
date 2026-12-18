"""Allow `python -m phishguard ...`."""
import sys

from phishguard.cli import main

if __name__ == "__main__":
    sys.exit(main())
