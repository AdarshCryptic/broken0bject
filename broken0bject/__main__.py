"""Allow `python -m broken0bject ...`."""
from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
