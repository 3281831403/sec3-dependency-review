"""Dependency upgrade review package."""

from .review import (
    check_added,
    check_license_change,
    check_scripts,
    decide,
    parse_diff,
    review_batch,
    risk_level,
    validate_policy,
)

__all__ = [
    "parse_diff",
    "check_added",
    "check_scripts",
    "check_license_change",
    "risk_level",
    "decide",
    "validate_policy",
    "review_batch",
]