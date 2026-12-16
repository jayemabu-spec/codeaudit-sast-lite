"""codeaudit: SAST-lite scanning for hardcoded secrets and dangerous patterns.

Quick start::

    from codeaudit import scan_tree, meets_threshold

    findings = scan_tree("src/")
    risky = meets_threshold(findings, "high")
"""
from .scanner import meets_threshold, scan_file, scan_text, scan_tree

__version__ = "0.1.0"

__all__ = [
    "scan_text",
    "scan_file",
    "scan_tree",
    "meets_threshold",
    "__version__",
]
