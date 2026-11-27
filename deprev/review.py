"""Dependency upgrade review primitives."""

from __future__ import annotations

TRUSTED_SOURCES = (
    "https://pypi.org/simple",
    "https://registry.npmjs.org",
)


def _version_key(version: str) -> list:
    """Turn a dotted version into a list of numeric parts for comparison.

    Comparing versions as plain strings makes "2.10.0" sort below "2.9.0";
    each dotted chunk is reduced to its digits so ordering is numeric.
    """
    parts = []
    for chunk in str(version or "").split("."):
        digits = "".join(character for character in chunk if character.isdigit())
        parts.append(int(digits) if digits else 0)
    return parts


def _direction(old_version: str, new_version: str) -> str:
    old_key = _version_key(old_version)
    new_key = _version_key(new_version)
    width = max(len(old_key), len(new_key))
    old_key.extend([0] * (width - len(old_key)))
    new_key.extend([0] * (width - len(new_key)))
    if new_key > old_key:
        return "upgrade"
    if new_key < old_key:
        return "downgrade"
    return "same"


def parse_diff(before: dict, after: dict) -> dict:
    added = []
    removed = []
    changed = []

    for name, dep in after.items():
        if name not in before:
            record = dict(dep)
            record["name"] = name
            added.append(record)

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
        findings.append(
            {
                "kind": "added",
                "dependency": item.get("name"),
                "version": item.get("version"),
                "direct": item.get("direct", True),
                "severity": "low",
            }
        )
        source = item.get("source")
        if source and source not in TRUSTED_SOURCES:
            findings.append(
                {
                    "kind": "source",
                    "dependency": item.get("name"),
                    "source": source,
                    "severity": "high",
                }
            )

    for item in diff.get("changed", []):
        if not item.get("source_changed"):
            continue
        source = item.get("after", {}).get("source")
        if source and source not in TRUSTED_SOURCES:
            findings.append(
                {
                    "kind": "source",
                    "dependency": item.get("name"),
                    "source": source,
                    "severity": "high",
                }
            )
    return findings


def check_scripts(diff: dict) -> list:
    findings = []
    records = []
    for item in diff.get("changed", []):
        records.append(
            (item.get("name"), item.get("before", {}), item.get("after", {}))
        )
    for item in diff.get("added", []):
        records.append((item.get("name"), {}, item))

    for name, before, after in records:
        old_scripts = before.get("scripts", {}) or {}
        new_scripts = after.get("scripts", {}) or {}
        for hook, command in new_scripts.items():
            if old_scripts.get(hook) == command:
                continue
            findings.append(
                {
                    "kind": "script",
                    "dependency": name,
                    "hook": hook,
                    "command": command,
                    "severity": "high",
                }
            )
        for hook, command in old_scripts.items():
            if hook in new_scripts:
                continue
            findings.append(
                {
                    "kind": "script",
                    "dependency": name,
                    "hook": hook,
                    "command": None,
                    "previous": command,
                    "severity": "medium",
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
        if old_license == new_license:
            continue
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
    severities = {item.get("severity", "low") for item in findings}
    if "high" in severities:
        return "high"
    if "medium" in severities:
        return "medium"
    return "low"


def decide(findings: list, policy: dict) -> dict:
    issues = list(validate_policy(policy))
    level = risk_level(findings)
    if level not in policy.get("risk_levels", []):
        issues.append("risk level %s is not permitted" % level)
    if any(item.get("severity") == "high" for item in findings):
        issues.append("high severity finding requires rejection")
    return {
        "decision": "deny" if issues else "allow",
        "risk": level,
        "reasons": issues,
    }


def validate_policy(policy: dict) -> list:
    issues = []
    if policy.get("allow_scripts") is not False:
        issues.append("policy must not allow install scripts")
    if not policy.get("license_whitelist"):
        issues.append("policy must provide a license whitelist")
    if not policy.get("risk_levels"):
        issues.append("policy must provide risk levels")
    return issues


def review_batch(requests: list, policy: dict) -> dict:
    results = []
    for request in requests:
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
