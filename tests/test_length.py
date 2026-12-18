"""Cloudflare's maximum expression length (4,096 characters)."""

import json

import pytest
from conftest import rule_yaml
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.cloudflare import CloudflareBackend
from sigma.backends.cloudflare.cloudflare import MAX_EXPRESSION_LENGTH


def contains_rule(n: int, value: str = "agent") -> SigmaCollection:
    values = ", ".join(json.dumps(f"{value}{i:04d}") for i in range(n))
    return SigmaCollection.from_yaml(
        rule_yaml(f"sel:\n    c-useragent|contains: [{values}]\ncondition: sel")
    )


def unlimited(rules: SigmaCollection, output_format: str = "default"):
    return CloudflareBackend(max_expression_length=0).convert(rules, output_format)


def length(expr: str) -> int:
    return len(expr.encode("utf-8"))


def test_default_limit_is_cloudflares():
    assert MAX_EXPRESSION_LENGTH == 4096
    assert CloudflareBackend().max_expression_length == 4096


@pytest.mark.parametrize("n", [1, 10, 50, 90, 95, 96, 97, 100, 150, 400])
def test_default_limit(n):
    expr = unlimited(contains_rule(n))[0]
    if length(expr) <= 4096:
        assert CloudflareBackend().convert(contains_rule(n)) == [expr]
    else:
        with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="at most 4096"):
            CloudflareBackend().convert(contains_rule(n))


@pytest.mark.parametrize(
    "detection",
    [
        "sel:\n    c-useragent|contains: [a, b, c]\ncondition: sel",
        "sel:\n    cs(X-A)|contains: [a, b]\ncondition: sel",
        "sel:\n    cs-method: [GET, POST, PUT]\ncondition: sel",
        "sel:\n    c-ip|cidr: ['10.0.0.0/8', '192.168.0.0/16']\ncondition: sel",
        "sel:\n    cs-uri-query|re: '^a.*b$'\ncondition: sel",
        "sel:\n    cs-uri-query|contains: 'ÄÖÜ€'\ncondition: sel",
    ],
)
def test_limit_is_inclusive(detection):
    rules = SigmaCollection.from_yaml(rule_yaml(detection))
    expr = unlimited(rules)[0]
    n = length(expr)
    assert CloudflareBackend(max_expression_length=n).convert(rules) == [expr]
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match=f"is {n} characters"):
        CloudflareBackend(max_expression_length=n - 1).convert(rules)


def test_length_counts_utf8_bytes():
    # 2,000 "€" are 2,000 characters but 6,000 bytes.
    rules = SigmaCollection.from_yaml(
        rule_yaml(f"sel:\n    cs-uri-query|contains: '{'€' * 2000}'\ncondition: sel")
    )
    expr = unlimited(rules)[0]
    assert len(expr) < 4096 < length(expr)
    with pytest.raises(SigmaFeatureNotSupportedByBackendError):
        CloudflareBackend().convert(rules)


@pytest.mark.parametrize("value", [0, -1, "0"])
def test_check_can_be_turned_off(value):
    assert CloudflareBackend(max_expression_length=value).convert(contains_rule(400))


@pytest.mark.parametrize(("value", "limit"), [("5000", 5000), (8192, 8192), ("100", 100)])
def test_option_accepts_strings_from_sigma_cli(value, limit):
    assert CloudflareBackend(max_expression_length=value).max_expression_length == limit


@pytest.mark.parametrize("value", ["abc", "4k", "1.5", None])
def test_invalid_option_values(value):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="whole number"):
        CloudflareBackend(max_expression_length=value)


def test_rule_format_is_checked_too():
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="at most 4096"):
        CloudflareBackend().convert(contains_rule(400), "rule")
    output = json.loads(unlimited(contains_rule(400), "rule"))
    assert length(output["expression"]) > 4096


def test_collect_errors_keeps_converting_other_rules():
    small = contains_rule(2)
    big = contains_rule(400)
    rules = SigmaCollection(list(small.rules) + list(big.rules))
    backend = CloudflareBackend(collect_errors=True)
    assert backend.convert(rules) == unlimited(small)
    assert len(backend.errors) == 1
    assert "Cloudflare allows at most 4096" in str(backend.errors[0][1])


def test_in_lists_keep_long_value_lists_under_the_limit():
    # 300 exact values fit as an in-list; as or-ed comparisons they would not.
    values = ", ".join(f"/p{i:03d}" for i in range(300))
    rules = SigmaCollection.from_yaml(
        rule_yaml(f"sel:\n    cs-uri-stem: [{values}]\ncondition: sel")
    )
    (expr,) = CloudflareBackend().convert(rules)
    assert expr.startswith("lower(http.request.uri.path) in {")
    assert length(expr) <= 4096
    assert 300 * len('lower(http.request.uri.path) eq "/p000" or ') > 4096
