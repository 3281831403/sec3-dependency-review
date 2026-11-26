"""Dependency upgrade review primitives."""

from __future__ import annotations

TRUSTED_SOURCES = (
    "https://pypi.org/simple",
    "https://registry.npmjs.org",
)


def _direction(old_version: str, new_version: str) -> str:
    old_version = old_version or ""
    new_version = new_version or ""
    if new_version > old_version:
        return "upgrade"
    if new_version < old_version:
        return "downgrade"
    return "same"


def parse_diff(before: dict, after: dict) -> dict:
    added = []
    removed = []
    changed = []

    for name, dep in before.items():
        if name not in after:
            record = dict(dep)
            record["name"] = name
            removed.append(record)

    for name, old_dep in before.items():
        if name not in after:
            continue
        new_dep = after[name]
        old_version = old_dep.get("version", "")
        new_version = new_dep.get("version", "")
        if old_version == new_version:
            continue
        changed.append(
            {
                "name": name,
                "before": old_dep,
                "after": new_dep,
                "version_changed": True,
                "direction": _direction(old_version, new_version),
                "source_changed": old_dep.get("source") != new_dep.get("source"),
            }
        )

    return {"added": added, "removed": removed, "changed": changed}


def check_added(diff: dict) -> list:
    findings = []
    for item in diff.get("added", []):
        if item.get("direct") is False:
            continue
        findings.append(
            {
                "kind": "added",
                "dependency": item.get("name"),
                "version": item.get("version"),
                "direct": True,
                "severity": "low",
            }
        )
    return findings


def check_scripts(diff: dict) -> list:
    findings = []
    for item in diff.get("changed", []):
        old_scripts = item.get("before", {}).get("scripts", {}) or {}
        new_scripts = item.get("after", {}).get("scripts", {}) or {}
        previous = old_scripts.get("postinstall")
        current = new_scripts.get("postinstall")
        if previous == current:
            continue
        findings.append(
            {
                "kind": "script",
                "dependency": item.get("name"),
                "hook": "postinstall",
                "command": current,
                "severity": "high" if current else "medium",
            }
        )
    return findings


def check_license_change(diff: dict) -> list:
    findings = []
    for item in diff.get("changed", []):
        before = item.get("before", {})
        after = item.get("after", {})
        old_license = before.get("license")
        new_license = after.get("license")
        if new_license is None and old_license is not None:
            findings.append(
                {
                    "kind": "license",
                    "dependency": item.get("name"),
                    "before": old_license,
                    "after": new_license,
                    "severity": "high",
                }
            )
    return findings


def risk_level(findings: list) -> str:
    high_count = sum(
        1 for item in findings if item.get("severity") == "high"
    )
    if high_count >= 3:
        return "high"
    if high_count >= 2:
        return "medium"
    return "low"


def decide(findings: list, policy: dict) -> dict:
    issues = validate_policy(policy)
    return {
        "decision": "deny" if issues else "allow",
        "risk": risk_level(findings),
        "reasons": issues,
    }


def validate_policy(policy: dict) -> list:
    issues = []
    if not policy.get("license_whitelist"):
        issues.append("policy must provide a license whitelist")
    if not policy.get("risk_levels"):
        issues.append("policy must provide risk levels")
    return issues


def review_batch(requests: list, policy: dict) -> dict:
    results = []
    diff = None
    for request in requests:
        if diff is None:
            diff = parse_diff(
                request.get("before", {}),
                request.get("after", {}),
            )
        findings = []
        findings.extend(check_added(diff))
        findings.extend(check_scripts(diff))
        findings.extend(check_license_change(diff))
        verdict = decide(findings, policy)
        results.append(
            {
                "id": request.get("id"),
                "added": [
                    item.get("name") for item in diff.get("added", [])
                ],
                "removed": [
                    item.get("name") for item in diff.get("removed", [])
                ],
                "findings": findings,
                "risk": risk_level(findings),
                "decision": verdict["decision"],
                "merge": verdict["decision"] == "allow",
                "reasons": verdict["reasons"],
            }
        )
    return {"results": results}