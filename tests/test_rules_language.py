"""Tests of the test-side Rules language checker, so its verdicts can be trusted."""

import pytest
from rules_language import RulesLanguageError, check, evaluate, to_wirefilter_06

VALID = [
    'http.host eq "a"',
    'http.host == "a"',
    'lower(http.host) eq "a"',
    'http.host contains "a" and not http.host contains "b"',
    'http.host contains "a" && !(http.host eq "b" || http.host eq "c")',
    'http.host eq "a" xor http.host eq "b"',
    'http.host in {"a" "b"}',
    'http.host in { "a"   "b" }',
    'lower(http.host) in {"a"}',
    "http.response.code in {401 403}",
    "http.response.code ge 400 and http.response.code lt 500",
    "ip.src in {10.0.0.0/8 192.0.2.1 2001:db8::/32}",
    "ip.src eq 192.0.2.1",
    "ip.src eq 2001:db8::1",
    "ssl",
    "not ssl and cf.client.bot",
    'http.host matches "^a.*$"',
    'http.host matches "[\\"]"',
    'http.host matches "a\\"b"',
    'http.host wildcard "*.example.com"',
    'http.host strict wildcard "A\\\\*B"',
    'starts_with(lower(http.host), "a")',
    'ends_with(http.request.uri.path, ".php")',
    'any(http.request.headers["x"][*] eq "a")',
    'any(lower(http.request.headers["x"][*])[*] contains "a")',
    'any(http.request.headers.names[*] wildcard "x-*")',
    'all(http.request.uri.args.values[*] matches "^\\d+$")',
    'len(http.request.headers["x"]) gt 0',
    "len(http.host) eq 0",
    'http.request.headers.names[0] eq "a"',
    'http.host eq "\\x41\\101\\\\\\""',
    '(((http.host eq "a")))',
]


@pytest.mark.parametrize("expr", VALID)
def test_valid_expressions(expr):
    check(expr)


INVALID = [
    ('http.host eq "a', "missing closing quote"),
    ('http.host eq "\\n"', "invalid character escape"),
    ('http.host eq "\\x4"', "invalid \\\\x escape"),
    ('http.host eq "\\18"', "invalid octal escape"),
    ('http.host eq "a\tb"', "unescaped control character"),
    ("http.host eq a", "invalid IP address 'a'"),
    ('http.host eq "a" and', "expected a field"),
    ('(http.host eq "a"', "expected ')'"),
    ('http.host eq "a")', "trailing input"),
    ('unknown.field eq "a"', "unknown field"),
    ('http.host wildcard "a**b"', "is not allowed in wildcard patterns"),
    ('http.host strict wildcard "**"', "is not allowed in wildcard patterns"),
    (" or ".join(['http.host matches "a"'] * 65), "more than 64 regular expressions"),
    ('Http.host eq "a"', "expected a field"),
    ('http.host gt "a"', "not valid for String"),
    ("http.host eq 1", "needs a string literal"),
    ('http.response.code eq "404"', "needs a int literal"),
    ("http.response.code eq 1.5", "invalid IP address"),
    ('http.response.code contains "4"', "not valid for Int"),
    ('ip.src eq "1.2.3.4"', "needs a ip literal"),
    ("ip.src eq 10.0.0.0/8", "trailing input"),
    ("ip.src eq 300.1.1.1", "invalid IP address"),
    ('ip.src in {"a"}', "list for Ip"),
    ('http.host in {"a" 1}', "list for String"),
    ("http.host in {}", "empty list"),
    ("http.host", "String used as a condition"),
    ('http.request.headers["x"] eq "a"', "not valid for Array"),
    ('http.request.headers["x"][*] eq "a"', "not a Bool"),
    ('any(http.request.headers["x"] eq "a")', "not valid for Array"),
    ('any(http.host eq "a")', "needs a comparison on unpacked"),
    ('http.host["x"] eq "a"', "not a map"),
    ('lower(http.request.headers["x"][*]) contains "a"', "not valid for Array"),
    ('starts_with(http.request.headers["x"][*], "a")', "needs a String"),
    ("starts_with(http.host, http.host)", "string literal"),
    ('lower(ip.src) eq "a"', "needs a String"),
    ('http.host matches "(?=a)"', "lookaround"),
    ('http.host matches "(a)\\1"', "backreferences"),
    ('http.host wildcard "a\\\\b"', "invalid escape in wildcard"),
    ("not http.host", "String used as a condition"),
    ('unknown_fn(http.host) eq "a"', "trailing input"),
]


@pytest.mark.parametrize(("expr", "message"), INVALID)
def test_invalid_expressions(expr, message):
    with pytest.raises(RulesLanguageError, match=message.replace("(", r"\(").replace(")", r"\)")):
        check(expr)


@pytest.mark.parametrize(
    ("expr", "reduced"),
    [
        ('lower(http.host) eq "a"', 's eq "a"'),
        ('any(lower(http.request.headers["x"][*])[*] contains "a")', '(s contains "a")'),
        ('starts_with(http.host, "a") and ssl', 's contains "a" and b'),
        ('http.host wildcard "a*"', 's contains "a*"'),
        ('len(http.request.headers["x"]) gt 0', "i gt 0"),
        ("not ip.src in {10.0.0.0/8}", "not ip in {10.0.0.0/8}"),
        ('http.host eq "é"', 's eq "\\xc3\\xa9"'),
    ],
)
def test_reduction_to_wirefilter_06(expr, reduced):
    assert to_wirefilter_06(check(expr)) == reduced


@pytest.mark.parametrize(
    ("expr", "env", "result"),
    [
        ('lower(http.host) eq "a"', {"http.host": "A"}, True),
        ('http.host eq "a"', {"http.host": "A"}, False),
        ('http.host wildcard "a*c"', {"http.host": "ABC"}, True),
        ('http.host strict wildcard "a*c"', {"http.host": "ABC"}, False),
        ('http.host wildcard "a\\\\*"', {"http.host": "a*"}, True),
        ('http.host wildcard "a\\\\*"', {"http.host": "ab"}, False),
        ('http.host matches "^a.c$"', {"http.host": "abc"}, True),
        ("ip.src in {10.0.0.0/8}", {"ip.src": "10.1.2.3"}, True),
        ("ip.src in {10.0.0.0/8}", {"ip.src": "11.1.2.3"}, False),
        (
            'any(lower(http.request.headers["x"][*])[*] eq "b")',
            {'http.request.headers["x"]': ["a", "B"]},
            True,
        ),
        ('any(http.request.headers["x"][*] eq "b")', {}, False),
        ('len(http.request.headers["x"]) eq 0', {}, True),
        ("ssl xor cf.client.bot", {"ssl": True, "cf.client.bot": True}, False),
        ("http.response.code ge 400", {"http.response.code": 404}, True),
    ],
)
def test_evaluation(expr, env, result):
    assert evaluate(check(expr), env) is result


@pytest.mark.parametrize("expr", VALID)
def test_valid_expressions_reduce_to_valid_wirefilter(require_wirefilter, expr):
    reduced = to_wirefilter_06(check(expr))
    assert require_wirefilter.parse(reduced) is None, reduced


@pytest.mark.parametrize(
    "reduced",
    [
        's eq "\\n"',
        's eq "a',
        "i eq 1.5",
        'i eq "1"',
        "ip eq 10.0.0.0/8",
        's matches "(?=a)"',
        "s eq a",
    ],
)
def test_wirefilter_rejects_what_the_checker_rejects(require_wirefilter, reduced):
    assert require_wirefilter.parse(reduced) is not None
