"""Regular expressions (the matches operator, Rust regex syntax)."""

import importlib.metadata
import json
import re

import pytest
from rules_language import encode_regex
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError

from sigma.backends.cloudflare.cloudflare import unsupported_regex_feature

Q = "http.request.uri.query"

# pySigma 1.x checks regexes with Python's re module, which rejects some valid Rust
# syntax (\x{..}, \z). Those rules fail in pySigma itself, before the backend runs.
PYSIGMA_1 = importlib.metadata.version("pysigma").startswith("1.")


def python_re_accepts(regex):
    try:
        re.compile(regex)
    except re.error:
        return False
    return True


@pytest.mark.parametrize(
    ("regex", "expected"),
    [
        (r"^/admin", r"^/admin"),
        (r"\d{3,}", r"\d{3,}"),
        (r"(?:\.\./){2,}", r"(?:\.\./){2,}"),
        (r"union\s+select", r"union\s+select"),
        (r"[a-z0-9_]+=", r"[a-z0-9_]+="),
        (r"[^\x00-\x7f]", r"[^\x00-\x7f]"),
        (r"\bOR\b\s+1=1", r"\bOR\b\s+1=1"),
        (r"a|b|c", r"a|b|c"),
        (r"(?P<name>x)y", r"(?P<name>x)y"),
        (r"\\\\server\\share", r"\\\\server\\share"),
        (r"\x{e9}", r"\x{e9}"),
        (r"[[:alpha:]]+", r"[[:alpha:]]+"),
        (r"(?i:abc)d", r"(?i:abc)d"),
        (r"\A/x\z", r"\A/x\z"),
        (r".*", r".*"),
    ],
)
def test_regex_is_kept_as_written(cf, regex, expected):
    if PYSIGMA_1 and not python_re_accepts(regex):
        with pytest.raises(SigmaError, match="is invalid"):
            cf.field(Q, json.dumps(regex), "re")
        return
    assert cf.field(Q, json.dumps(regex), "re") == f'{Q} matches "{expected}"'


@pytest.mark.parametrize(
    ("regex", "expected"),
    [
        ('a"b', 'a\\"b'),
        ('"', '\\"'),
        ('["]', '[\\"]'),
    ],
)
def test_quotes_in_regex_are_escaped(cf, regex, expected):
    assert cf.field(Q, json.dumps(regex), "re") == f'{Q} matches "{expected}"'


@pytest.mark.parametrize(
    ("flags", "prefix"),
    [
        ("i", "(?i)"),
        ("m", "(?m)"),
        ("s", "(?s)"),
        ("i|m", "(?im)"),
        ("m|i", "(?im)"),
        ("i|s", "(?is)"),
        ("m|s", "(?ms)"),
        ("i|m|s", "(?ims)"),
        ("s|m|i", "(?ims)"),
    ],
)
def test_regex_flags(cf, flags, prefix):
    assert cf.field(Q, "'^a.b$'", f"re|{flags}") == f'{Q} matches "{prefix}^a.b$"'


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        ("cs(X-Forwarded-For)", 'any(http.request.headers["x-forwarded-for"][*] matches "^10\\.")'),
        ("http.request.uri.args.values", 'any(http.request.uri.args.values[*] matches "^10\\.")'),
        ("http.request.headers.names[0]", 'http.request.headers.names[0] matches "^10\\."'),
    ],
)
def test_regex_on_arrays(cf, field, expected):
    assert cf.field(field, "'^10\\.'", "re") == expected


@pytest.mark.parametrize("field", ["sc-status", "c-ip", "ssl"])
def test_regex_needs_a_string_field(cf, field):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="String field"):
        cf.field(field, "'^4'", "re")


def test_regex_or_list(cf):
    assert cf.field(Q, "['^a', 'b$']", "re") == f'{Q} matches "^a" or {Q} matches "b$"'


# ── Constructs Cloudflare's regex engine rejects ──────────────────────────────

UNSUPPORTED = [
    (r"(?=admin)", "look-ahead"),
    (r"a(?!b)", "negative look-ahead"),
    (r"(?<=/)etc", "look-behind"),
    (r"(?<!x)y", "negative look-behind"),
    (r"(a)\1", "backreferences"),
    (r"[\1]", "octal"),
    (r"\0", "octal"),
    (r"(?P<q>a).*(?P=q)", "named backreferences"),
    (r"(?P<q>a)\k<q>", "named backreferences"),
    (r"(?>a+)b", "atomic groups"),
    (r"(?(1)a|b)", "conditionals"),
    (r"(?#note)a", "comments"),
    (r"(?'n'a)", "(?'name'"),
    (r"a\Z", "\\Z"),
    (r"\Ga", "\\G"),
    (r"a\Kb", "\\K"),
    (r"\R", "\\R"),
    (r"\X", "\\X"),
    (r"\C", "\\C"),
    (r"\N{U+41}", "\\N"),
    (r"\h+", "\\h"),
    (r"\H", "\\H"),
    (r"\e", "\\e"),
    (r"\cA", "control"),
    (r"\Qa.b\E", "quoting"),
    (r"a{,3}", "without a minimum"),
    (r"a*+b", "possessive"),
    (r"a++", "possessive"),
    (r"a?+", "possessive"),
    (r"a{2,}+", "possessive"),
]

SUPPORTED = [
    r"\(?=a",  # an escaped "(" is a literal
    r"[(?=]",  # inside a class
    r"[]?=]",
    r"[^](?=]",
    r"\\1",  # an escaped backslash, then "1"
    r"a+b+",
    r"(?:a)+",
    r"(?i)x",
    r"(?U)a+",
    r"(?x) a b",
    r"(?P<n>a)",
    r"(?<n>a)",
    r"\d+\.\d+",
    r"[a-z]{2,}",
    r"a{0,3}",
    r"x{2}",
    r"(a|b)*c",
    r"\A\z",
    r"\x41\x{263a}",
    r"\v\t\n\r\f",
    r"\b\B",
    r"[[:alpha:][:digit:]]",
    r"\/\-\:\#\ \~\%\@\_\<\>\=\!\,",
]

# Rust parses possessive syntax as nested repetition: accepted, but it doesn't
# mean what a PCRE author wrote, so the backend rejects it on purpose.
NESTED_REPETITION = [r for r, f in UNSUPPORTED if f == "possessive"]


@pytest.mark.parametrize(("regex", "feature"), UNSUPPORTED)
def test_unsupported_regex_is_rejected(cf, regex, feature):
    assert feature in unsupported_regex_feature(regex)
    # pySigma 2.x already rejects most of these (it validates with RE2).
    with pytest.raises(SigmaError, match="Rust regex|is invalid"):
        cf.field(Q, json.dumps(regex), "re")


@pytest.mark.parametrize("regex", SUPPORTED)
def test_supported_regex_is_accepted(regex):
    assert unsupported_regex_feature(regex) is None


@pytest.mark.parametrize(
    "regex", [r for r, _ in UNSUPPORTED if r not in NESTED_REPETITION] + SUPPORTED
)
def test_detector_agrees_with_rust_regex(require_wirefilter, regex):
    """Cloudflare's engine (Rust regex) rejects exactly what the detector flags."""
    error = require_wirefilter.parse(f"s matches {encode_regex(regex)}")
    assert (unsupported_regex_feature(regex) is None) == (error is None), error


@pytest.mark.parametrize("regex", NESTED_REPETITION)
def test_rust_reads_possessive_syntax_as_nested_repetition(require_wirefilter, regex):
    assert require_wirefilter.parse(f"s matches {encode_regex(regex)}") is None


def test_unsupported_keyword_regex(cf):
    with pytest.raises(SigmaError, match="look-ahead|is invalid"):
        cf.one("kw:\n    '|re': '(?=x)'\ncondition: kw")
