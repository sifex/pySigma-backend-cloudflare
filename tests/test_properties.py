"""Property-based tests: random values and conditions, checked for validity and
compared with Sigma's own semantics by evaluating the Cloudflare expression."""

import ipaddress
import re

from conftest import validate
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st
from rules_language import check, decoded_literals, evaluate
from sigma.collection import SigmaCollection
from sigma.types import SigmaCasedString, SigmaString

from sigma.backends.cloudflare import CloudflareBackend
from sigma.backends.cloudflare.cloudflare import ascii_lower

SETTINGS = settings(
    max_examples=300,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)


def convert(detection: dict, wirefilter) -> str:
    rule = {
        "title": "Property",
        "status": "test",
        "logsource": {"category": "webserver"},
        "detection": detection,
    }
    (expr,) = CloudflareBackend().convert(SigmaCollection.from_dicts([rule]))
    validate(expr, wirefilter)
    return expr


def sigma_escape(text: str) -> str:
    """Escape text so Sigma reads every character literally."""
    return re.sub(r"([\\*?])", r"\\\1", text)


# Any text except surrogates (not valid UTF-8).
TEXT = st.text(st.characters(exclude_categories=("Cs",)), min_size=1, max_size=40)


@SETTINGS
@given(
    text=TEXT,
    modifier=st.sampled_from(["", "|contains", "|startswith", "|endswith"]),
    cased=st.booleans(),
)
def test_literals_round_trip(wirefilter, text, modifier, cased):
    """Whatever the text, the expression is valid and carries it exactly."""
    key = "http.request.uri.query" + modifier + ("|cased" if cased else "")
    expr = convert({"sel": {key: sigma_escape(text)}, "condition": "sel"}, wirefilter)
    assert decoded_literals(check(expr)) == [text if cased else ascii_lower(text)]


# Small alphabets so that random inputs actually match random patterns.
PATTERN = st.text(st.sampled_from("aAbB.-*?\\"), min_size=1, max_size=8)
INPUT = st.text(st.sampled_from("aAbB.-*?\\"), max_size=10)


def sigma_matches(pattern: SigmaString, value: str, cased: bool) -> bool:
    regex = str(pattern.to_regex().regexp)
    flags = re.S | (0 if cased else re.I | re.A)
    return re.fullmatch(regex, value, flags) is not None


@SETTINGS
@given(pattern=PATTERN, values=st.lists(INPUT, min_size=1, max_size=8), cased=st.booleans())
def test_wildcard_semantics_match_sigma(wirefilter, pattern, values, cased):
    """For random wildcard patterns, Cloudflare matches what Sigma matches."""
    sigma_value = SigmaString(pattern)
    assume(not (pattern.endswith("\\") and not pattern.endswith("\\\\")))
    key = "http.host" + ("|cased" if cased else "")
    expr = convert({"sel": {key: pattern}, "condition": "sel"}, wirefilter)
    ast = check(expr)
    if cased:
        sigma_value = SigmaCasedString.from_sigma_string(sigma_value)
    for value in values:
        assert evaluate(ast, {"http.host": value}) == sigma_matches(sigma_value, value, cased), (
            pattern,
            value,
            expr,
        )


@SETTINGS
@given(pattern=PATTERN, headers=st.lists(INPUT, max_size=4))
def test_header_array_semantics(wirefilter, pattern, headers):
    """On array fields, a value matches if any element matches."""
    assume(not (pattern.endswith("\\") and not pattern.endswith("\\\\")))
    expr = convert({"sel": {"cs(X-Test)": pattern}, "condition": "sel"}, wirefilter)
    expected = any(sigma_matches(SigmaString(pattern), h, False) for h in headers)
    assert evaluate(check(expr), {'http.request.headers["x-test"]': headers}) == expected


@SETTINGS
@given(address=st.ip_addresses(), other=st.ip_addresses())
def test_ip_equality(wirefilter, address, other):
    expr = convert({"sel": {"c-ip": str(address)}, "condition": "sel"}, wirefilter)
    ast = check(expr)
    assert evaluate(ast, {"ip.src": str(address)})
    assert evaluate(ast, {"ip.src": str(other)}) == (address == other)


@st.composite
def networks(draw):
    address = draw(st.ip_addresses())
    prefix = draw(st.integers(0, address.max_prefixlen))
    return ipaddress.ip_network(f"{address}/{prefix}", strict=False)


@SETTINGS
@given(network=networks(), probe=st.ip_addresses())
def test_cidr_membership(wirefilter, network, probe):
    expr = convert({"sel": {"c-ip|cidr": str(network)}, "condition": "sel"}, wirefilter)
    ast = check(expr)
    assert evaluate(ast, {"ip.src": str(network.network_address)})
    assert evaluate(ast, {"ip.src": str(probe)}) == (
        probe.version == network.version and probe in network
    )


INT32 = st.integers(-(2**31), 2**31 - 1)


@SETTINGS
@given(
    number=INT32,
    probe=INT32,
    modifier=st.sampled_from(["", "|lt", "|lte", "|gt", "|gte"]),
)
def test_integer_comparisons(wirefilter, number, probe, modifier):
    expr = convert({"sel": {"cf.waf.score" + modifier: number}, "condition": "sel"}, wirefilter)
    expected = {
        "": probe == number,
        "|lt": probe < number,
        "|lte": probe <= number,
        "|gt": probe > number,
        "|gte": probe >= number,
    }[modifier]
    assert evaluate(check(expr), {"cf.waf.score": probe}) == expected


@SETTINGS
@given(values=st.lists(INT32, min_size=1, max_size=20, unique=True), probe=INT32)
def test_integer_lists(wirefilter, values, probe):
    expr = convert({"sel": {"cf.waf.score": values}, "condition": "sel"}, wirefilter)
    assert evaluate(check(expr), {"cf.waf.score": probe}) == (probe in values)
    assert evaluate(check(expr), {"cf.waf.score": values[0]})


# ── Conditions ────────────────────────────────────────────────────────────────

LEAVES = st.sampled_from(["a", "b", "c", "d"])


def _combine(children):
    return st.one_of(
        children.map(lambda x: f"not {x}"),
        st.tuples(children, children).map(lambda t: f"({t[0]} and {t[1]})"),
        st.tuples(children, children).map(lambda t: f"({t[0]} or {t[1]})"),
        st.tuples(children, children).map(lambda t: f"{t[0]} and {t[1]}"),
        st.tuples(children, children).map(lambda t: f"{t[0]} or {t[1]}"),
    )


CONDITIONS = st.recursive(LEAVES, _combine, max_leaves=8)

SELECTIONS = {
    "a": ({"cs-method": "POST"}, ("http.request.method", "POST", "GET")),
    "b": ({"cs-uri-stem|contains": "/admin"}, ("http.request.uri.path", "/x/admin", "/")),
    "c": ({"sc-status": 404}, ("http.response.code", 404, 200)),
    "d": ({"cf.client.bot": True}, ("cf.client.bot", True, False)),
}


@SETTINGS
@given(condition=CONDITIONS, truth=st.fixed_dictionaries({k: st.booleans() for k in "abcd"}))
def test_conditions_keep_their_meaning(wirefilter, condition, truth):
    """Precedence and grouping survive conversion: same truth table as Sigma."""
    detection = {name: sel for name, (sel, _) in SELECTIONS.items()}
    detection["condition"] = condition
    expr = convert(detection, wirefilter)
    env = {}
    for name, (_, (field, yes, no)) in SELECTIONS.items():
        env[field] = yes if truth[name] else no
    expected = eval(condition, {}, dict(truth))  # Sigma's and/or/not are Python's
    assert evaluate(check(expr), env) == expected, (condition, expr)
