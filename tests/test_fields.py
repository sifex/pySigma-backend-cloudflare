"""Field resolution: the Sigma field mapping, Cloudflare field types, maps and arrays."""

import re

import pytest
from rules_language import FIELDS, INT, IP, STRING, Array, Map
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.cloudflare.cloudflare import (
    ALL_FIELDS,
    ARRAY_FIELDS,
    ARRAY_MAPS,
    BOOLEAN_FIELDS,
    INTEGER_FIELDS,
    IP_FIELDS,
)
from sigma.pipelines.cloudflare.cloudflare import WEB_FIELD_MAPPING


def _expected_eq(target: str, value: str) -> str:
    """Expected conversion of ``field: value`` for a Cloudflare target field."""
    base = target.split("[", 1)[0]
    ty = FIELDS[base]
    if isinstance(ty, Map):
        return f'any(lower({target}[*])[*] eq "{value.lower()}")'
    if ty == INT or ty == IP:
        return f"{target} eq {value}"
    return f'lower({target}) eq "{value.lower()}"'


_SAMPLE = {STRING: "Probe", INT: "418", IP: "192.0.2.10"}


def _sample(target: str) -> str:
    ty = FIELDS[target.split("[", 1)[0]]
    return _SAMPLE.get(ty, "Probe")  # type: ignore[arg-type]


# ── The Sigma web field mapping ───────────────────────────────────────────────


@pytest.mark.parametrize(("sigma_field", "target"), sorted(WEB_FIELD_MAPPING.items()))
def test_every_mapped_field(cf, sigma_field, target):
    value = _sample(target)
    assert cf.field(sigma_field, f"'{value}'") == _expected_eq(target, value)


@pytest.mark.parametrize("target", sorted(set(WEB_FIELD_MAPPING.values())))
def test_mapping_targets_are_cloudflare_fields(target):
    assert target.split("[", 1)[0] in FIELDS


@pytest.mark.parametrize(
    "logsource", ["category: webserver", "category: proxy", "product: cloudflare"]
)
def test_mapping_applies_to_any_logsource(cf, logsource):
    assert (
        cf.one("sel:\n    cs-uri-query|contains: x\ncondition: sel", logsource=logsource)
        == 'lower(http.request.uri.query) contains "x"'
    )


# ── Cloudflare fields used directly ───────────────────────────────────────────


@pytest.mark.parametrize(
    ("fields", "expected_type"),
    [
        (INTEGER_FIELDS, INT),
        (IP_FIELDS, IP),
        (BOOLEAN_FIELDS, "Bool"),
        (ARRAY_FIELDS, Array(STRING)),
        (ARRAY_MAPS, Map(Array(STRING))),
    ],
    ids=["integer", "ip", "boolean", "array", "map"],
)
def test_backend_field_types_agree_with_schema(fields, expected_type):
    for name in fields:
        assert FIELDS.get(name) == expected_type, name


@pytest.mark.parametrize("field", sorted(INTEGER_FIELDS))
def test_integer_fields(cf, field):
    assert cf.field(field, "7") == f"{field} eq 7"
    assert cf.field(field, "7", "gte") == f"{field} ge 7"


@pytest.mark.parametrize("field", sorted(IP_FIELDS))
def test_ip_fields(cf, field):
    assert cf.field(field, "198.51.100.7") == f"{field} eq 198.51.100.7"
    assert cf.field(field, "198.51.100.0/24", "cidr") == f"{field} in {{198.51.100.0/24}}"


@pytest.mark.parametrize("field", sorted(BOOLEAN_FIELDS))
def test_boolean_fields(cf, field):
    assert cf.field(field, "true") == field
    assert cf.field(field, "false") == f"not {field}"


@pytest.mark.parametrize("field", sorted(ARRAY_FIELDS))
def test_array_fields(cf, field):
    assert cf.field(field, "X", "contains") == f'any(lower({field}[*])[*] contains "x")'
    assert cf.field(field, "X") == f'any(lower({field}[*])[*] eq "x")'
    assert cf.field(field, "X", "cased") == f'any({field}[*] eq "X")'
    assert cf.field(field, "'X*'") == f'any({field}[*] wildcard "X*")'
    assert cf.field(field, "'*X'") == f'any({field}[*] wildcard "*X")'


@pytest.mark.parametrize("field", sorted(f for f in FIELDS if FIELDS[f] == STRING))
def test_string_fields(cf, field):
    assert cf.field(field, "V", "contains") == f'lower({field}) contains "v"'


# ── Maps: headers, query arguments, cookies, form fields ──────────────────────


@pytest.mark.parametrize(
    ("field", "expected_ref"),
    [
        ('http.request.headers["X-Api-Key"]', 'http.request.headers["x-api-key"]'),
        ('http.request.headers["x-api-key"]', 'http.request.headers["x-api-key"]'),
        ('http.response.headers["Set-Cookie"]', 'http.response.headers["set-cookie"]'),
        # Argument, cookie and form names are case-sensitive: kept as written.
        ('http.request.uri.args["Id"]', 'http.request.uri.args["Id"]'),
        ('raw.http.request.uri.args["Id"]', 'raw.http.request.uri.args["Id"]'),
        ('http.request.cookies["SessionID"]', 'http.request.cookies["SessionID"]'),
        ('http.request.body.form["User"]', 'http.request.body.form["User"]'),
        # Whitespace inside the brackets is tolerated.
        ('http.request.headers[ "X-A" ]', 'http.request.headers["x-a"]'),
    ],
)
def test_map_lookups(cf, field, expected_ref):
    assert cf.field(field, "V", "contains") == f'any(lower({expected_ref}[*])[*] contains "v")'


@pytest.mark.parametrize(
    ("field", "expected_ref"),
    [
        ("cs(X-Forwarded-For)", 'http.request.headers["x-forwarded-for"]'),
        ("cs(X-Real-IP)", 'http.request.headers["x-real-ip"]'),
        ("cs(Authorization)", 'http.request.headers["authorization"]'),
        ("cs(x_custom)", 'http.request.headers["x_custom"]'),
    ],
)
def test_w3c_header_fields(cf, field, expected_ref):
    assert cf.field(field, "V") == f'any(lower({expected_ref}[*])[*] eq "v")'


@pytest.mark.parametrize(
    ("field", "target"),
    [
        ("cs(User-Agent)", "http.user_agent"),
        ("cs(Referer)", "http.referer"),
        ("cs(Cookie)", "http.cookie"),
        ("cs(Content-Type)", 'http.request.headers["content-type"]'),
    ],
)
def test_mapped_w3c_fields_win_over_generic_headers(cf, field, target):
    assert target in cf.field(field, "V")


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        ("http.request.headers.names[0]", 'lower(http.request.headers.names[0]) eq "v"'),
        ("http.request.uri.args.values[12]", 'lower(http.request.uri.args.values[12]) eq "v"'),
    ],
)
def test_indexed_array_elements(cf, field, expected):
    assert cf.field(field, "V") == expected


# ── Invalid fields ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("field", "message"),
    [
        ("Image", "is not a Cloudflare Rules language field"),
        ("CommandLine", "is not a Cloudflare Rules language field"),
        ("EventID", "is not a Cloudflare Rules language field"),
        ("HTTP.HOST", "is not a Cloudflare Rules language field"),
        ("http..host", "is not a Cloudflare Rules language field"),
        ("http.host.", "is not a Cloudflare Rules language field"),
        ("dns.query", "is not a Cloudflare Rules language field"),
        ("user-agent", "is not a Cloudflare Rules language field"),
        ('http.request.headers["a"', "is not a Cloudflare Rules language field"),
        ("http.request.headers[*]", "is not a Cloudflare Rules language field"),
        ('http.host["x"]', "not a map"),
        ("tcp.dstport", "is not a Cloudflare Rules language field"),
        ("ip.dst", "is not a Cloudflare Rules language field"),
        ("http.request.nonexistent", "is not a Cloudflare Rules language field"),
        ("cf.waf.score.unknown", "is not a Cloudflare Rules language field"),
        ("http.host[0]", "can't be indexed"),
        ("http.request.headers[0]", "can't be indexed"),
        ("http.request.headers", "is a map: look up a key"),
        ("http.request.cookies", "is a map: look up a key"),
        ("cf.random_seed", "has type Bytes"),
        ("cf.bot_management.detection_ids", "has type Array<Number>"),
        ("http.request.body.multipart.filenames", "has type Array<Array<String>>"),
        ('http.request.jwt.claims.iat.sec["x"]', "lookups in maps of this type"),
        ('cf.llm.prompt.custom_topic_categories["x"]', "lookups in maps of this type"),
        ('http.request.headers.names["x"]', "not a map"),
        ("cs(Bad Header)", "is not a Cloudflare Rules language field"),
    ],
)
def test_invalid_fields(cf, field, message):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match=message.replace("(", r"\(")):
        cf.field(field, "x")


def test_windows_rule_fails_with_a_pipeline_hint(cf):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="processing pipeline"):
        cf.one(
            "sel:\n    Image|endswith: '\\\\cmd.exe'\ncondition: sel",
            logsource="category: process_creation\nproduct: windows",
        )


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("ip.geoip.asnum", "13335", "ip.geoip.asnum eq 13335"),
        ("ip.geoip.country", "GB", 'lower(ip.geoip.country) eq "gb"'),
        ("ip.geoip.is_in_european_union", "true", "ip.geoip.is_in_european_union"),
    ],
)
def test_deprecated_fields_still_work(cf, field, value, expected):
    assert cf.field(field, value) == expected


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("ip.src.is_in_european_union", "true", "ip.src.is_in_european_union"),
        ("cf.llm.prompt.injection_score", "20", "cf.llm.prompt.injection_score eq 20"),
        ("cf.timings.origin_ttfb_msec", "500", "cf.timings.origin_ttfb_msec eq 500"),
        (
            "cf.waf.signature.request.categories",
            "sqli",
            'any(lower(cf.waf.signature.request.categories[*])[*] eq "sqli")',
        ),
        (
            'raw.http.response.headers["X-A"]',
            "b",
            'any(lower(raw.http.response.headers["X-A"][*])[*] eq "b")',
        ),
        (
            'http.response.set_cookies["sid"]',
            "x",
            'any(lower(http.response.set_cookies["sid"][*])[*] eq "x")',
        ),
    ],
)
def test_fields_added_from_the_reference(cf, field, value, expected):
    assert cf.field(field, value) == expected


def test_every_documented_field_converts_or_fails_clearly(cf):
    supported = {"String", "Integer", "Number", "IP address", "Boolean", "Array<String>"}
    for name, data_type in ALL_FIELDS.items():
        if data_type in supported:
            continue
        with pytest.raises(SigmaFeatureNotSupportedByBackendError, match=re.escape(name)):
            cf.field(name, "x")
