"""Skip rules: action skip, with what to skip (cloudflare_skip) and logging."""

import json

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.cloudflare import CloudflareBackend
from sigma.backends.cloudflare.cloudflare import (
    SKIP_PHASES,
    SKIP_PRODUCTS,
    SKIP_TARGETS,
    skip_parameters,
)


def rule(title: str, action: str | None = None, **attributes) -> str:
    lines = [f"title: {title}"]
    if action is not None:
        lines.append(f"cloudflare_action: {action}")
    lines += [f"{name}: {json.dumps(value)}" for name, value in attributes.items()]
    lines += [
        "logsource:",
        "    category: webserver",
        "detection:",
        "    sel:",
        f"        c-useragent|contains: {json.dumps(title.lower())}",
        "    condition: sel",
    ]
    return "\n".join(lines)


def collection(*documents: str) -> SigmaCollection:
    return SigmaCollection.from_yaml("\n---\n".join(documents))


def rule_output(rules: SigmaCollection, **options) -> list[dict]:
    text = CloudflareBackend(**options).convert(rules, "rule")
    decoder, out, i = json.JSONDecoder(), [], 0
    while i < len(text):
        value, i = decoder.raw_decode(text, i)
        out.append(value)
        while i < len(text) and text[i].isspace():
            i += 1
    return out


def skip_rule(**attributes) -> SigmaCollection:
    return collection(rule("Allow", "skip", **attributes))


# ── What to skip ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("targets", "parameters"),
    [
        (["ruleset"], {"ruleset": "current"}),
        (["phase"], {"phase": "current"}),
        *[([p], {"phases": [p]}) for p in SKIP_PHASES],
        *[([p], {"products": [p]}) for p in SKIP_PRODUCTS],
        (
            ["waf", "http_request_firewall_managed", "ruleset", "bic", "http_ratelimit"],
            {
                "ruleset": "current",
                "phases": ["http_ratelimit", "http_request_firewall_managed"],
                "products": ["bic", "waf"],
            },
        ),
        (["BIC", " ZoneLockdown "], {"products": ["zoneLockdown", "bic"]}),
        (["ruleset", "ruleset"], {"ruleset": "current"}),
        ("ruleset,http_ratelimit", {"ruleset": "current", "phases": ["http_ratelimit"]}),
        ("bic", {"products": ["bic"]}),
    ],
)
def test_skip_parameters(targets, parameters):
    assert skip_parameters(targets, "cloudflare_skip") == parameters
    (output,) = rule_output(skip_rule(cloudflare_skip=targets))
    assert output["action"] == "skip"
    assert output["action_parameters"] == parameters
    assert "logging" not in output


@pytest.mark.parametrize(
    ("targets", "message"),
    [
        (["everything"], "can't skip 'everything'"),
        (["http_request_firewall_custom"], "can't skip"),
        (["ddos_l7"], "can't skip"),
        ([], "is empty"),
        ("", "can't skip ''"),
        (["ruleset", "phase"], "either ruleset"),
    ],
)
def test_invalid_skip_targets(targets, message):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match=message):
        CloudflareBackend().convert(skip_rule(cloudflare_skip=targets), "rule")


def test_every_target_is_documented():
    assert len(SKIP_TARGETS) == 2 + 3 + 7


def test_skip_needs_targets():
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="need to say what to skip"):
        CloudflareBackend().convert(skip_rule(), "rule")


def test_skip_option_is_the_default():
    rules = collection(
        rule("Default", "skip"),
        rule("Own", "skip", cloudflare_skip=["bic"]),
    )
    output = rule_output(rules, skip="ruleset,http_ratelimit")
    assert [r["action_parameters"] for r in output] == [
        {"ruleset": "current", "phases": ["http_ratelimit"]},
        {"products": ["bic"]},
    ]


def test_rule_action_skip_with_the_skip_option():
    output = rule_output(collection(rule("A"), rule("B")), rule_action="skip", skip="ruleset")
    assert [(r["action"], r["action_parameters"]) for r in output] == [
        ("skip", {"ruleset": "current"}),
        ("skip", {"ruleset": "current"}),
    ]


def test_invalid_skip_option():
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="skip: can't skip"):
        CloudflareBackend(skip="nothing")


@pytest.mark.parametrize("attribute", ["cloudflare_skip", "cloudflare_skip_logging"])
def test_skip_attributes_need_the_skip_action(attribute):
    value = ["bic"] if attribute == "cloudflare_skip" else False
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="only applies to skip"):
        CloudflareBackend().convert(collection(rule("A", "block", **{attribute: value})), "rule")


# ── Logging ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "enabled"), [(False, False), (True, True), ("no", False), ("yes", True)]
)
def test_skip_logging(value, enabled):
    (output,) = rule_output(skip_rule(cloudflare_skip=["bic"], cloudflare_skip_logging=value))
    assert output["logging"] == {"enabled": enabled}


def test_skip_logging_option():
    rules = collection(
        rule("Default", "skip", cloudflare_skip=["bic"]),
        rule("Own", "skip", cloudflare_skip=["bic"], cloudflare_skip_logging=True),
    )
    output = rule_output(rules, skip_logging="false")
    assert [r["logging"] for r in output] == [{"enabled": False}, {"enabled": True}]


def test_invalid_skip_logging():
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="must be true or false"):
        CloudflareBackend().convert(
            skip_rule(cloudflare_skip=["bic"], cloudflare_skip_logging="maybe"), "rule"
        )


# ── Output ────────────────────────────────────────────────────────────────────

MIXED = collection(
    rule("Block one", "block"),
    rule("Skip one", "skip", cloudflare_skip=["ruleset"]),
    rule("Log one", "log"),
    rule("Skip two", "skip", cloudflare_skip=["http_ratelimit"], cloudflare_skip_logging=False),
)


def test_rule_format_shape():
    (output,) = rule_output(skip_rule(cloudflare_skip=["ruleset"], cloudflare_skip_logging=False))
    assert output == {
        "action": "skip",
        "action_parameters": {"ruleset": "current"},
        "description": "Allow",
        "enabled": True,
        "expression": 'lower(http.user_agent) contains "allow"',
        "logging": {"enabled": False},
        "ref": "allow",
    }


def test_skip_rules_come_first():
    assert [r["ref"] for r in rule_output(MIXED)] == [
        "skip_one",
        "skip_two",
        "block_one",
        "log_one",
    ]
    text = CloudflareBackend().convert(MIXED, "terraform")
    refs = [line.split('"')[1] for line in text.splitlines() if line.strip().startswith("ref ")]
    assert refs == ["skip_one", "skip_two", "block_one", "log_one"]


def test_phase_is_not_supported_in_terraform():
    rules = skip_rule(cloudflare_skip=["phase"])
    assert rule_output(rules)[0]["action_parameters"] == {"phase": "current"}
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Terraform provider"):
        CloudflareBackend().convert(rules, "terraform")


@pytest.mark.parametrize("provider", [5, 4])
def test_terraform_rendering(provider):
    text = CloudflareBackend(terraform_provider=provider).convert(
        skip_rule(
            cloudflare_skip=["ruleset", "http_ratelimit", "bic", "waf"],
            cloudflare_skip_logging=False,
        ),
        "terraform",
    )
    opener = "action_parameters = {" if provider == 5 else "action_parameters {"
    assert opener in text
    assert 'ruleset  = "current"' in text
    assert 'phases   = ["http_ratelimit"]' in text
    assert 'products = ["bic", "waf"]' in text
    assert "enabled = false" in text


# ── Terraform validate ────────────────────────────────────────────────────────

SKIP_SETS = [
    ["ruleset"],
    list(SKIP_PHASES),
    list(SKIP_PRODUCTS),
    ["ruleset", *SKIP_PHASES, *SKIP_PRODUCTS],
]


@pytest.mark.parametrize("provider", [5, 4])
@pytest.mark.parametrize("targets", SKIP_SETS, ids=["ruleset", "phases", "products", "all"])
@pytest.mark.parametrize("logging", [None, False, True])
def test_skip_rules_validate(terraform, provider, targets, logging):
    attributes = {"cloudflare_skip": targets}
    if logging is not None:
        attributes["cloudflare_skip_logging"] = logging
    rules = collection(rule("Allow", "skip", **attributes), rule("Block", "block"))
    text = CloudflareBackend(terraform_provider=provider).convert(rules, "terraform")
    terraform.check(text, provider)


@pytest.mark.parametrize("provider", [5, 4])
def test_mixed_rules_validate(terraform, provider):
    text = CloudflareBackend(terraform_provider=provider).convert(MIXED, "terraform")
    terraform.check(text, provider)
