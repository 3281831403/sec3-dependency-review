from deprev.review import (
    check_added,
    check_scripts,
    parse_diff,
    review_batch,
    risk_level,
)

POLICY = {
    "allow_scripts": False,
    "license_whitelist": ["MIT", "Apache-2.0", "BSD-3-Clause"],
    "risk_levels": ["low", "medium"],
}


def test_parse_diff_reports_add_remove_and_numeric_upgrade():
    before = {
        "alpha": {
            "version": "1.9.0",
            "license": "MIT",
            "scripts": {},
            "source": "https://pypi.org/simple",
            "direct": True,
        },
        "legacy": {
            "version": "0.4.0",
            "license": "BSD-3-Clause",
            "scripts": {},
            "source": "https://pypi.org/simple",
            "direct": True,
        },
    }
    after = {
        "alpha": {
            "version": "1.10.0",
            "license": "MIT",
            "scripts": {},
            "source": "https://pypi.org/simple",
            "direct": True,
        },
        "fresh": {
            "version": "2.0.0",
            "license": "Apache-2.0",
            "scripts": {},
            "source": "https://pypi.org/simple",
            "direct": True,
        },
    }

    diff = parse_diff(before, after)

    assert [item["name"] for item in diff["added"]] == ["fresh"]
    assert [item["name"] for item in diff["removed"]] == ["legacy"]
    assert len(diff["changed"]) == 1
    assert diff["changed"][0]["direction"] == "upgrade"


def test_check_added_includes_new_direct_dependency():
    before = {
        "alpha": {
            "version": "1.0.0",
            "license": "MIT",
            "scripts": {},
            "source": "https://pypi.org/simple",
            "direct": True,
        }
    }
    after = {
        "alpha": {
            "version": "1.0.0",
            "license": "MIT",
            "scripts": {},
            "source": "https://pypi.org/simple",
            "direct": True,
        },
        "fresh": {
            "version": "2.0.0",
            "license": "Apache-2.0",
            "scripts": {},
            "source": "https://pypi.org/simple",
            "direct": True,
        },
    }

    findings = check_added(parse_diff(before, after))

    assert [item["dependency"] for item in findings] == ["fresh"]


def test_check_scripts_detects_install_hook():
    before = {
        "beta": {
            "version": "1.0.0",
            "license": "MIT",
            "scripts": {},
            "source": "https://registry.npmjs.org",
            "direct": True,
        }
    }
    after = {
        "beta": {
            "version": "1.0.1",
            "license": "MIT",
            "scripts": {"install": "node build.js"},
            "source": "https://registry.npmjs.org",
            "direct": True,
        }
    }

    findings = check_scripts(parse_diff(before, after))

    assert len(findings) == 1
    assert findings[0]["dependency"] == "beta"
    assert findings[0]["hook"] == "install"


def test_risk_level_uses_high_severity():
    findings = [
        {
            "kind": "script",
            "dependency": "beta",
            "hook": "install",
            "severity": "high",
        }
    ]

    assert risk_level(findings) == "high"


def test_review_batch_keeps_requests_independent():
    requests = [
        {
            "id": "first",
            "before": {
                "one": {
                    "version": "1.0.0",
                    "license": "MIT",
                    "scripts": {},
                    "source": "https://pypi.org/simple",
                    "direct": True,
                }
            },
            "after": {
                "one": {
                    "version": "1.1.0",
                    "license": "MIT",
                    "scripts": {"postinstall": "node one.js"},
                    "source": "https://pypi.org/simple",
                    "direct": True,
                }
            },
        },
        {
            "id": "second",
            "before": {
                "two": {
                    "version": "1.0.0",
                    "license": "MIT",
                    "scripts": {},
                    "source": "https://pypi.org/simple",
                    "direct": True,
                }
            },
            "after": {
                "two": {
                    "version": "1.1.0",
                    "license": "MIT",
                    "scripts": {"postinstall": "node two.js"},
                    "source": "https://pypi.org/simple",
                    "direct": True,
                }
            },
        },
    ]

    result = review_batch(requests, POLICY)
    second = result["results"][1]
    script_dependencies = [
        item["dependency"]
        for item in second["findings"]
        if item["kind"] == "script"
    ]

    assert script_dependencies == ["two"]