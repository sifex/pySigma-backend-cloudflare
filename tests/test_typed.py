"""Integer, IP and Boolean fields; comparisons; CIDR; null and exists."""

import pytest
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError

CODE = "http.response.code"
SCORE = "cf.waf.score"
IPF = "ip.src"

# ── Integers ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("404", f"{CODE} eq 404"),
        ("'404'", f"{CODE} eq 404"),
        ("' 404 '", f"{CODE} eq 404"),
        ("0", f"{CODE} eq 0"),
        ("-1", f"{CODE} eq -1"),
        ("[401, 403]", f"{CODE} in {{401 403}}"),
        ("[401, '403', 500]", f"{CODE} in {{401 403 500}}"),
        ("[500]", f"{CODE} eq 500"),
    ],
)
def test_integer_values(cf, value, expected):
    assert cf.field("sc-status", value) == expected


@pytest.mark.parametrize("value", ["'abc'", "'4o4'", "1.5", "'1.5'", "'0x1F'", "'1e3'"])
def test_non_integer_values_on_integer_fields_fail(cf, value):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="whole number"):
        cf.field("sc-status", value)


@pytest.mark.parametrize("value", ["'4*'", "'*04'", "'4?4'"])
def test_wildcards_on_integer_fields_fail(cf, value):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="wildcards"):
        cf.field("sc-status", value)


@pytest.mark.parametrize(
    ("modifier", "operator"),
    [("lt", "lt"), ("lte", "le"), ("gt", "gt"), ("gte", "ge")],
)
@pytest.mark.parametrize("number", [0, 1, 20, 99, 65535])
def test_comparisons(cf, modifier, operator, number):
    assert cf.field(SCORE, str(number), modifier) == f"{SCORE} {operator} {number}"


def test_comparison_range(cf):
    assert (
        cf.one(
            """
        low:
            cf.waf.score|gte: 1
        high:
            cf.waf.score|lte: 20
        condition: low and high
        """
        )
        == f"{SCORE} ge 1 and {SCORE} le 20"
    )


@pytest.mark.parametrize("modifier", ["lt", "lte", "gt", "gte"])
@pytest.mark.parametrize("field", ["http.host", "cs-uri-query", IPF, "ssl"])
def test_comparisons_need_integer_fields(cf, modifier, field):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Integer"):
        cf.field(field, "3", modifier)


@pytest.mark.parametrize("modifier", ["lt", "gt"])
def test_comparisons_reject_fractions(cf, modifier):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="whole number"):
        cf.field(SCORE, "1.5", modifier)


# ── IP addresses ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("192.0.2.1", f"{IPF} eq 192.0.2.1"),
        ("'192.0.2.1'", f"{IPF} eq 192.0.2.1"),
        ("'2001:db8::1'", f"{IPF} eq 2001:db8::1"),
        ("'2001:DB8:0:0::1'", f"{IPF} eq 2001:db8::1"),
        ("'::1'", f"{IPF} eq ::1"),
        ("'::ffff:192.0.2.1'", f"{IPF} eq ::ffff:192.0.2.1"),
        ("'192.0.2.0/24'", f"{IPF} in {{192.0.2.0/24}}"),
        ("'192.0.2.77/24'", f"{IPF} in {{192.0.2.0/24}}"),
        ("'192.0.2.1/32'", f"{IPF} in {{192.0.2.1/32}}"),
        ("'2001:db8::/32'", f"{IPF} in {{2001:db8::/32}}"),
        ("[192.0.2.1, 198.51.100.2]", f"{IPF} in {{192.0.2.1 198.51.100.2}}"),
        (
            "[192.0.2.1, '10.0.0.0/8', '2001:db8::/32']",
            f"{IPF} in {{192.0.2.1 10.0.0.0/8 2001:db8::/32}}",
        ),
    ],
)
def test_ip_values(cf, value, expected):
    assert cf.field("c-ip", value) == expected


@pytest.mark.parametrize(
    "value", ["'999.1.1.1'", "'example.com'", "'192.0.2'", "'1.2.3.4/33'", "'::g'"]
)
def test_invalid_ip_values_fail(cf, value):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="not an IP address"):
        cf.field("c-ip", value)


@pytest.mark.parametrize(
    ("cidr", "expected"),
    [
        ("10.0.0.0/8", "10.0.0.0/8"),
        ("172.16.0.0/12", "172.16.0.0/12"),
        ("192.168.0.0/16", "192.168.0.0/16"),
        ("0.0.0.0/0", "0.0.0.0/0"),
        ("192.0.2.5/32", "192.0.2.5/32"),
        ("fc00::/7", "fc00::/7"),
        ("2001:db8:abcd::/48", "2001:db8:abcd::/48"),
        ("::/0", "::/0"),
    ],
)
def test_cidr_modifier(cf, cidr, expected):
    assert cf.field("c-ip", f"'{cidr}'", "cidr") == f"{IPF} in {{{expected}}}"


def test_several_cidrs(cf):
    assert cf.field("c-ip", "['10.0.0.0/8', '192.168.0.0/16']", "cidr") == (
        f"{IPF} in {{10.0.0.0/8}} or {IPF} in {{192.168.0.0/16}}"
    )


@pytest.mark.parametrize("field", ["http.host", "cs-uri-query", CODE])
def test_cidr_needs_an_ip_field(cf, field):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="IP field"):
        cf.field(field, "'10.0.0.0/8'", "cidr")


def test_invalid_cidr_is_rejected_by_sigma(cf):
    with pytest.raises(SigmaError):
        cf.field("c-ip", "'10.0.0.0/99'", "cidr")


# ── Booleans ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("true", "ssl"),
        ("false", "not ssl"),
        ("'true'", "ssl"),
        ("'TRUE'", "ssl"),
        ("'yes'", "ssl"),
        ("1", "ssl"),
        ("'1'", "ssl"),
        ("'false'", "not ssl"),
        ("'no'", "not ssl"),
        ("0", "not ssl"),
    ],
)
def test_boolean_values(cf, value, expected):
    assert cf.field("ssl", value) == expected


@pytest.mark.parametrize("value", ["'maybe'", "2", "'on'"])
def test_invalid_boolean_values_fail(cf, value):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Boolean"):
        cf.field("ssl", value)


@pytest.mark.parametrize("field", ["http.host", CODE, IPF, "cs(X-A)"])
def test_booleans_need_boolean_fields(cf, field):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Boolean"):
        cf.field(field, "true")


def test_negated_boolean_in_condition(cf):
    assert (
        cf.one(
            """
        bot:
            cf.client.bot: true
        tls:
            ssl: false
        condition: not bot and tls
        """
        )
        == "not cf.client.bot and not ssl"
    )


# ── null and exists ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        ("http.referer", 'http.referer eq ""'),
        ("cs-referrer", 'http.referer eq ""'),
        ("cs(X-Debug)", 'len(http.request.headers["x-debug"]) eq 0'),
        ('http.request.cookies["sid"]', 'len(http.request.cookies["sid"]) eq 0'),
        ("http.request.uri.args.names", "len(http.request.uri.args.names) eq 0"),
    ],
)
def test_null(cf, field, expected):
    assert cf.field(field, "null") == expected


@pytest.mark.parametrize(
    ("field", "exists", "expected"),
    [
        ("http.referer", "true", 'http.referer ne ""'),
        ("http.referer", "false", 'http.referer eq ""'),
        ("cs(X-Debug)", "true", 'len(http.request.headers["x-debug"]) gt 0'),
        ("cs(X-Debug)", "false", 'len(http.request.headers["x-debug"]) eq 0'),
        ('http.request.uri.args["id"]', "true", 'len(http.request.uri.args["id"]) gt 0'),
    ],
)
def test_exists(cf, field, exists, expected):
    assert cf.field(field, exists, "exists") == expected


@pytest.mark.parametrize("field", [CODE, IPF, "ssl"])
@pytest.mark.parametrize(("value", "modifiers"), [("null", ""), ("true", "exists")])
def test_null_and_exists_on_typed_fields_fail(cf, field, value, modifiers):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="always"):
        cf.field(field, value, modifiers)


def test_negated_null(cf):
    assert (
        cf.one(
            """
        sel:
            cs-uri-query|contains: id=
        empty:
            cs-referrer: null
        condition: sel and not empty
        """
        )
        == 'lower(http.request.uri.query) contains "id=" and not http.referer eq ""'
    )


# ── Unsupported ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("modifiers", ["fieldref", "fieldref|contains", "fieldref|startswith"])
def test_field_references_are_unsupported(cf, modifiers):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="fieldref"):
        cf.field("http.host", "http.referer", modifiers)
