"""String matching: modifiers, wildcards, case handling and escaping."""

import pytest

F = "http.host"

# ── Modifiers ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("modifiers", "expected"),
    [
        ("", f'lower({F}) eq "admin.example"'),
        ("contains", f'lower({F}) contains "admin.example"'),
        ("startswith", f'starts_with(lower({F}), "admin.example")'),
        ("endswith", f'ends_with(lower({F}), "admin.example")'),
        ("cased", f'{F} eq "Admin.Example"'),
        ("contains|cased", f'{F} contains "Admin.Example"'),
        ("cased|contains", f'{F} contains "Admin.Example"'),
        ("startswith|cased", f'starts_with({F}, "Admin.Example")'),
        ("cased|startswith", f'starts_with({F}, "Admin.Example")'),
        ("endswith|cased", f'ends_with({F}, "Admin.Example")'),
        ("cased|endswith", f'ends_with({F}, "Admin.Example")'),
    ],
)
def test_modifier(cf, modifiers, expected):
    assert cf.field(F, "Admin.Example", modifiers) == expected


@pytest.mark.parametrize(
    ("modifiers", "values", "expected"),
    [
        (
            "contains",
            "[A, B]",
            f'lower({F}) contains "a" or lower({F}) contains "b"',
        ),
        (
            "contains|all",
            "[A, B]",
            f'lower({F}) contains "a" and lower({F}) contains "b"',
        ),
        (
            "startswith",
            "[A, B, C]",
            f'starts_with(lower({F}), "a") or starts_with(lower({F}), "b") '
            f'or starts_with(lower({F}), "c")',
        ),
        (
            "endswith|all",
            "[A, B]",
            f'ends_with(lower({F}), "a") and ends_with(lower({F}), "b")',
        ),
        ("", "[A]", f'lower({F}) eq "a"'),
        ("", "[A, B]", f'lower({F}) in {{"a" "b"}}'),
        ("", "[A, B, C, D]", f'lower({F}) in {{"a" "b" "c" "d"}}'),
        ("cased", "[A, b]", f'{F} in {{"A" "b"}}'),
        ("", '[A, "b*"]', f'lower({F}) eq "a" or starts_with(lower({F}), "b")'),
        ("", '["", a]', f'{F} eq "" or lower({F}) eq "a"'),
        ("", '[A, "B\\\\*"]', f'lower({F}) in {{"a" "b*"}}'),
    ],
)
def test_value_lists(cf, modifiers, values, expected):
    assert cf.field(F, values, modifiers) == expected


# ── Wildcards ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        # Leading/trailing * become contains/starts_with/ends_with.
        ("'*Adm*'", f'lower({F}) contains "adm"'),
        ("'Adm*'", f'starts_with(lower({F}), "adm")'),
        ("'*Adm'", f'ends_with(lower({F}), "adm")'),
        # Other * patterns use the case-insensitive wildcard operator.
        ("'a*b'", f'{F} wildcard "a*b"'),
        ("'*a*b*'", f'{F} wildcard "*a*b*"'),
        ("'a*b*'", f'{F} wildcard "a*b*"'),
        ("'*a*b'", f'{F} wildcard "*a*b"'),
        ("'A**B'", f'{F} wildcard "A*B"'),
        # Any value, empty value.
        ("'*'", f'{F} wildcard "*"'),
        ("'**'", f'{F} wildcard "*"'),
        ("''", f'{F} eq ""'),
        # ? has no wildcard equivalent: a case-insensitive, anchored regex.
        ("'a?b'", f'{F} matches "(?i)^a.b$"'),
        ("'?'", f'{F} matches "(?i)^.$"'),
        ("'a?b*'", f'{F} matches "(?i)^a.b.*$"'),
        ("'*a.b?'", f'{F} matches "(?i)^.*a\\.b.$"'),
        # Escaped wildcards are literals.
        ("'\\*a'", f'lower({F}) eq "*a"'),
        ("'a\\?b'", f'lower({F}) eq "a?b"'),
        ("'*a\\*b*'", f'lower({F}) contains "a*b"'),
        ("'x\\*y*z'", f'{F} wildcard "x\\\\*y*z"'),
        ("'a\\\\*'", f'starts_with(lower({F}), "a\\\\")'),
        ("'a\\\\b*c'", f'{F} wildcard "a\\\\\\\\b*c"'),
    ],
)
def test_wildcards(cf, value, expected):
    assert cf.field(F, value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("'A*b'", f'{F} strict wildcard "A*b"'),
        ("'*A*B*'", f'{F} strict wildcard "*A*B*"'),
        ("'A?b'", f'{F} matches "^A.b$"'),
        ("'*'", f'{F} wildcard "*"'),
        ("'Ab*'", f'starts_with({F}, "Ab")'),
    ],
)
def test_cased_wildcards(cf, value, expected):
    assert cf.field(F, value, "cased") == expected


# ── Case handling ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "literal"),
    [
        ("ABCXYZ", "abcxyz"),
        ("MiXeD-123_.~", "mixed-123_.~"),
        # Cloudflare's lower() only changes ASCII letters.
        ("ÄÖÜ-Straße", "ÄÖÜ-straße"),
        ("ÉCOLE", "École"),
        ("İSTANBUL", "İstanbul"),
        ("ΣΊΣΥΦΟΣ", "ΣΊΣΥΦΟΣ"),
        ("ＡＢＣ", "ＡＢＣ"),
        ("K", "k"),
    ],
)
def test_lowercasing_is_ascii_only(cf, value, literal):
    assert cf.field(F, f'"{value}"', "contains") == f'lower({F}) contains "{literal}"'


# ── Escaping ──────────────────────────────────────────────────────────────────

Q = "http.request.uri.query"


@pytest.mark.parametrize(
    ("yaml_value", "literal"),
    [
        ("'a\"b'", 'a\\"b'),
        ("'\"'", '\\"'),
        ("'a\\b'", "a\\\\b"),
        ("'C:\\Windows\\'", "c:\\\\windows\\\\"),
        ('"tab\\there"', "tab\\x09here"),
        ('"new\\nline"', "new\\x0aline"),
        ('"cr\\rlf"', "cr\\x0dlf"),
        ('"nul\\0byte"', "nul\\x00byte"),
        ('"del\\x7f"', "del\\x7f"),
        ('"esc\\x1b["', "esc\\x1b["),
        ("'%27%20OR%201=1'", "%27%20or%201=1"),
        ("'${jndi:ldap://'", "${jndi:ldap://"),
        ("'<script>alert(1)</script>'", "<script>alert(1)</script>"),
        ("'{\"a\": [1, 2]}'", '{\\"a\\": [1, 2]}'),
        ("'\\x41'", "\\\\x41"),
        ("'\\\\\\\\'", "\\\\\\\\"),
        ("'😀 emoji'", "😀 emoji"),
        ("'a  b'", "a  b"),
        ("' lead'", " lead"),
        ("'trail '", "trail "),
        ("'$(id)'", "$(id)"),
        ("'`id`'", "`id`"),
        ('"\'"', "'"),
        ("'#!'", "#!"),
        ("'a|b'", "a|b"),
        ("'a&&b'", "a&&b"),
        ("'a}b{'", "a}b{"),
    ],
)
def test_string_escaping(cf, yaml_value, literal):
    assert cf.field(Q, yaml_value, "contains") == f'lower({Q}) contains "{literal}"'


@pytest.mark.parametrize(
    ("yaml_value", "pattern"),
    [
        ("'a\"*b'", 'a\\"*b'),
        ("'a\\\\b*c'", "a\\\\\\\\b*c"),
        ("'\\*x*y'", "\\\\*x*y"),
        ('"t\\tx*y"', "t\\x09x*y"),
    ],
)
def test_wildcard_pattern_escaping(cf, yaml_value, pattern):
    # Not starting/ending with * on both sides: wildcard operator.
    assert cf.field(Q, yaml_value).endswith(f'wildcard "{pattern}"')


# ── Numbers on string fields ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1", f'lower({Q}) eq "1"'),
        ("0", f'lower({Q}) eq "0"'),
        ("-5", f'lower({Q}) eq "-5"'),
        ("'007'", f'lower({Q}) eq "007"'),
    ],
)
def test_numbers_on_string_fields_are_text(cf, value, expected):
    assert cf.field(Q, value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("'a**b'", 'http.request.uri.query wildcard "a*b"'),
        ("'a***b'", 'http.request.uri.query wildcard "a*b"'),
        ("'a**b**c'", 'http.request.uri.query wildcard "a*b*c"'),
        ("'**'", 'http.request.uri.query wildcard "*"'),
        ("'**a**'", 'lower(http.request.uri.query) contains "a"'),
        ("'**a'", 'ends_with(lower(http.request.uri.query), "a")'),
        ("'a**'", 'starts_with(lower(http.request.uri.query), "a")'),
        ("'a\\**b'", 'http.request.uri.query wildcard "a\\\\**b"'),
    ],
)
def test_repeated_wildcards_are_merged(cf, value, expected):
    # Cloudflare rejects "**" in wildcard patterns; "a**b" matches what "a*b" does.
    assert cf.field("http.request.uri.query", value) == expected
