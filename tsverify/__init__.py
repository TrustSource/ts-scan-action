"""Verify that a ts-scan result satisfies the changes of a ts-autofix payload."""
from .check import (Failure, Result, ScanError, collect_components, load_scan,  # noqa: F401
                    verify)
