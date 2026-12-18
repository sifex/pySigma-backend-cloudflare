"""Conditions, precedence, keywords, output formats and options."""

import json

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.cloudflare import CloudflareBackend

SELECTIONS = """
a:
    cs-method: POST
b:
    cs-uri-stem|contains: /login
c:
    c-ip|cidr: 10.0.0.0/8
"""
A = 'lower(http.request.method) eq "post"'
B = 'lower(http.request.uri.path) contains "/login"'
C = "ip.src in {10.0.0.0/8}"


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("a", A),
        ("a and b", f"{A} and {B}"),
        ("a or b", f"{A} or {B}"),
        ("a and b and c", f"{A} and {B} and {C}"),
        ("a or b or c", f"{A} or {B} or {C}"),
        ("a and b or c", f"{A} and {B} or {C}"),
        ("a or b and c", f"{A} or {B} and {C}"),
        ("(a or b) and c", f"({A} or {B}) and {C}"),
        ("a and (b or c)", f"{A} and ({B} or {C})"),
        ("not a", f"not {A}"),
        ("not a and b", f"not {A} and {B}"),
        ("not (a and b)", f"not ({A} and {B})"),
        ("not (a or b)", f"not ({A} or {B})"),
        ("a and not b", f"{A} and not {B}"),
        ("a and not (b or c)", f"{A} and not ({B} or {C})"),
        ("not a or not b", f"not {A} or not {B}"),
        ("not not a", f"not (not {A})"),
        ("(a and b) or (b and c)", f"{A} and {B} or {B} and {C}"),
        ("((a))", A),
        ("1 of them", f"{A} or {B} or {C}"),
        ("all of them", f"{A} and {B} and {C}"),
    ],
)
def test_precedence(cf, condition, expected):
    assert cf.one(SELECTIONS + f"condition: {condition}") == expected


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("1 of sel*", f"{A} or {B}"),
        ("all of sel*", f"{A} and {B}"),
        ("1 of sel* and not filter", f"({A} or {B}) and not {C}"),
        ("all of sel* and not 1 of filter*", f"{A} and {B} and not {C}"),
        ("not 1 of sel*", f"not ({A} or {B})"),
    ],
)
def test_quantified_conditions(cf, condition, expected):
    detection = """
sel_method:
    cs-method: POST
sel_path:
    cs-uri-stem|contains: /login
filter:
    c-ip|cidr: 10.0.0.0/8
"""
    assert cf.one(detection + f"condition: {condition}") == expected


def test_list_of_maps_is_an_or(cf):
    assert (
        cf.one(
            """
        sel:
            - cs-method: POST
            - cs-uri-stem|contains: /login
        condition: sel
        """
        )
        == f"{A} or {B}"
    )


def test_map_with_several_fields_is_an_and(cf):
    assert (
        cf.one(
            """
        sel:
            cs-method: POST
            cs-uri-stem|contains: /login
            sc-status: 200
        condition: sel
        """
        )
        == f"{A} and {B} and http.response.code eq 200"
    )


def test_several_conditions_give_several_expressions(cf):
    assert cf.all(SELECTIONS + "condition:\n    - a\n    - b") == [A, B]


# ── Keywords ──────────────────────────────────────────────────────────────────

URI = "http.request.full_uri"


@pytest.mark.parametrize(
    ("keywords", "expected"),
    [
        ("['/etc/passwd']", f'lower({URI}) contains "/etc/passwd"'),
        (
            "['/etc/passwd', 'win.ini']",
            f'lower({URI}) contains "/etc/passwd" or lower({URI}) contains "win.ini"',
        ),
        ("['UNION*SELECT']", f'{URI} wildcard "*UNION*SELECT*"'),
        ("['*already*']", f'lower({URI}) contains "already"'),
        ("['a?c']", f'{URI} matches "(?i)^.*a.c.*$"'),
        ("[1337]", f'lower({URI}) contains "1337"'),
    ],
)
def test_keywords_search_the_full_uri(cf, keywords, expected):
    assert cf.one(f"keywords: {keywords}\ncondition: keywords") == expected


def test_keywords_all(cf):
    assert cf.one("keywords:\n    '|all': [a, b]\ncondition: keywords") == (
        f'lower({URI}) contains "a" and lower({URI}) contains "b"'
    )


def test_keyword_regex(cf):
    assert cf.one("keywords:\n    '|re': '^/x'\ncondition: keywords") == f'{URI} matches "^/x"'


def test_keywords_and_fields(cf):
    assert (
        cf.one("keywords: [cmd]\nsel:\n    cs-method: GET\ncondition: keywords and sel")
        == f'lower({URI}) contains "cmd" and lower(http.request.method) eq "get"'
    )


@pytest.mark.parametrize(
    ("keyword_field", "expected"),
    [
        ("http.request.uri.query", 'lower(http.request.uri.query) contains "x"'),
        ("http.request.body.raw", 'lower(http.request.body.raw) contains "x"'),
        ("http.user_agent", 'lower(http.user_agent) contains "x"'),
        (
            "http.request.headers.values",
            'any(lower(http.request.headers.values[*])[*] contains "x")',
        ),
        (
            "http.request.uri.args.values",
            'any(lower(http.request.uri.args.values[*])[*] contains "x")',
        ),
    ],
)
def test_keyword_field_option(cf, keyword_field, expected):
    assert cf.one("keywords: [X]\ncondition: keywords", keyword_field=keyword_field) == expected


@pytest.mark.parametrize("keyword_field", ["Image", "http.response.code", "ip.src"])
def test_keyword_field_must_be_a_string_field(cf, keyword_field):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError):
        cf.one("keywords: [X]\ncondition: keywords", keyword_field=keyword_field)


# ── Output formats ────────────────────────────────────────────────────────────

RULE = """
title: Block sqlmap
id: 3e6ae2a3-2b0c-4e4f-9d67-6f2b1d3b8f30
status: test
logsource:
    category: webserver
detection:
    sel:
        c-useragent|contains: sqlmap
    condition: sel
"""


def convert(yaml: str, output_format: str = "default", **options):
    return CloudflareBackend(**options).convert(SigmaCollection.from_yaml(yaml), output_format)


def test_default_format_is_a_list_of_expressions():
    assert convert(RULE) == ['lower(http.user_agent) contains "sqlmap"']


@pytest.mark.parametrize(
    "action", ["log", "block", "managed_challenge", "js_challenge", "challenge"]
)
def test_rule_format(action):
    output = convert(RULE, "rule", rule_action=action)
    assert json.loads(output) == {
        "action": action,
        "description": "Block sqlmap",
        "enabled": True,
        "expression": 'lower(http.user_agent) contains "sqlmap"',
        "ref": "3e6ae2a3-2b0c-4e4f-9d67-6f2b1d3b8f30",
    }


def test_rule_format_defaults_to_log():
    assert json.loads(convert(RULE, "rule"))["action"] == "log"


def test_rule_format_with_several_rules():
    two = RULE + "---\n" + RULE.replace("Block sqlmap", "Second").replace("3e6ae2a3", "4e6ae2a3")
    output = convert(two, "rule")
    decoder = json.JSONDecoder()
    first, end = decoder.raw_decode(output)
    second, _ = decoder.raw_decode(output[end:].lstrip())
    assert [first["description"], second["description"]] == ["Block sqlmap", "Second"]


def test_rule_description_takes_the_longest_sigma_title():
    # Sigma titles are at most 256 characters; Cloudflare allows 500.
    output = convert(RULE.replace("Block sqlmap", "x" * 256), "rule")
    assert json.loads(output)["description"] == "x" * 256


def test_formats_are_declared():
    assert set(CloudflareBackend.formats) == {"default", "rule", "terraform"}


# ── Plugin registration ───────────────────────────────────────────────────────


def test_backend_and_pipeline_are_discovered():
    from sigma.plugins import InstalledSigmaPlugins

    plugins = InstalledSigmaPlugins.autodiscover()
    assert plugins.backends["cloudflare"] is CloudflareBackend
    assert "cloudflare_waf" in plugins.pipelines


def test_pipeline_resolves_by_name_and_is_idempotent(cf):
    from sigma.plugins import InstalledSigmaPlugins
    from sigma.processing.resolver import ProcessingPipelineResolver

    pipeline = ProcessingPipelineResolver(InstalledSigmaPlugins.autodiscover().pipelines).resolve(
        ["cloudflare_waf"]
    )
    backend = CloudflareBackend(processing_pipeline=pipeline)
    rule = SigmaCollection.from_yaml(RULE)
    # Applied twice (explicitly and by the backend): the result is the same.
    assert backend.convert(rule) == ['lower(http.user_agent) contains "sqlmap"']
