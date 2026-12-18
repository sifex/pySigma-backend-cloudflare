"""The terraform output format: a cloudflare_ruleset resource.

Tests that take the ``terraform`` fixture run Terraform: ``terraform fmt`` and
``terraform validate`` against the Cloudflare provider (versions 4 and 5), and
``terraform apply`` (without providers) to read HCL strings back.
"""

import json
import random
import re

import pytest
from conftest import rule_yaml
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

from sigma.backends.cloudflare import CloudflareBackend
from sigma.backends.cloudflare.cloudflare import (
    TerraformOptions,
    hcl_string,
    render_terraform,
    slug,
)

PROVIDERS = [5, 4]

SQLMAP = """
title: SQLmap user agent
id: 7b0f3f4e-2d6a-4c1e-9f2b-3a5d8c9e1f20
logsource:
    category: webserver
detection:
    sel:
        c-useragent|contains: sqlmap
    condition: sel
"""

TRAVERSAL = """
title: Path traversal
logsource:
    category: webserver
detection:
    sel:
        cs-uri-query|contains: ['../', '..%2f']
    condition: sel
"""


def rules(*documents: str) -> SigmaCollection:
    return SigmaCollection.from_yaml("\n---\n".join(d.strip("\n") for d in documents))


def convert(collection: SigmaCollection, **options) -> str:
    return CloudflareBackend(**options).convert(collection, "terraform")


def expressions(collection: SigmaCollection, **options) -> list[str]:
    return CloudflareBackend(**options).convert(collection)


def literals(hcl: str, attribute: str) -> list[str]:
    """The HCL string literals assigned to an attribute of the rules."""
    rules_section = hcl.split("\n  rules", 1)[1]
    return re.findall(rf'^\s*{attribute}\s+= (".*")$', rules_section, re.M)


# ── Output ────────────────────────────────────────────────────────────────────


def test_provider_5_output():
    assert convert(rules(SQLMAP), rule_action="block") == (
        'variable "cloudflare_zone_id" {\n'
        '  description = "ID of the Cloudflare zone the custom rules apply to"\n'
        "  type        = string\n"
        "}\n"
        "\n"
        'resource "cloudflare_ruleset" "sigma_custom_rules" {\n'
        "  zone_id     = var.cloudflare_zone_id\n"
        '  name        = "Custom rules converted from Sigma"\n'
        '  description = "Converted from Sigma rules by pySigma-backend-cloudflare"\n'
        '  kind        = "zone"\n'
        '  phase       = "http_request_firewall_custom"\n'
        "\n"
        "  rules = [\n"
        "    {\n"
        '      ref         = "7b0f3f4e-2d6a-4c1e-9f2b-3a5d8c9e1f20"\n'
        '      description = "SQLmap user agent"\n'
        '      expression  = "lower(http.user_agent) contains \\"sqlmap\\""\n'
        '      action      = "block"\n'
        "      enabled     = true\n"
        "    },\n"
        "  ]\n"
        "}\n"
    )


def test_provider_4_output():
    output = convert(rules(SQLMAP, TRAVERSAL), terraform_provider="4")
    resource = output.split('resource "cloudflare_ruleset"', 1)[1]
    assert resource.count("\n  rules {\n") == 2
    assert "rules = [" not in output
    assert literals(output, "ref") == ['"7b0f3f4e-2d6a-4c1e-9f2b-3a5d8c9e1f20"', '"path_traversal"']


def test_one_rule_per_sigma_rule():
    output = convert(rules(SQLMAP, TRAVERSAL))
    assert [json.loads(e) for e in literals(output, "expression")] == expressions(
        rules(SQLMAP, TRAVERSAL)
    )
    assert literals(output, "description") == ['"SQLmap user agent"', '"Path traversal"']


@pytest.mark.parametrize("action", ["block", "managed_challenge", "js_challenge", "log", "skip"])
def test_action(action):
    assert literals(convert(rules(SQLMAP), rule_action=action), "action") == [f'"{action}"']


def test_default_action_is_log():
    assert literals(convert(rules(SQLMAP)), "action") == ['"log"']


def test_failed_rules_are_left_out():
    windows = rule_yaml("sel:\n    Image: cmd.exe\ncondition: sel", title="Windows")
    backend = CloudflareBackend(collect_errors=True)
    output = backend.convert(rules(SQLMAP, windows), "terraform")
    assert literals(output, "description") == ['"SQLmap user agent"']
    assert len(backend.errors) == 1


@pytest.mark.parametrize("provider", PROVIDERS)
def test_no_rules(provider):
    output = render_terraform([], TerraformOptions(provider=str(provider)))
    assert ("rules = []" in output) == (provider == 5)
    assert "rules {" not in output


# ── Rule refs ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("title", "ref"),
    [
        ("Path traversal", "path_traversal"),
        ("SQLi: UNION SELECT (CVE-2024-1234)", "sqli_union_select_cve_2024_1234"),
        ("  --  ", ""),
        ("Ünïcode títle", "n_code_t_tle"),
        ("x" * 300, "x" * 100),
    ],
)
def test_slug(title, ref):
    assert slug(title) == ref


def test_ref_is_the_rule_id_or_the_title():
    output = convert(rules(SQLMAP, TRAVERSAL))
    assert literals(output, "ref") == ['"7b0f3f4e-2d6a-4c1e-9f2b-3a5d8c9e1f20"', '"path_traversal"']


def test_refs_are_unique():
    output = convert(rules(TRAVERSAL, TRAVERSAL, TRAVERSAL))
    assert literals(output, "ref") == [
        '"path_traversal"',
        '"path_traversal_2"',
        '"path_traversal_3"',
    ]


def test_ref_without_title_characters():
    output = convert(rules(TRAVERSAL.replace("Path traversal", "'!!!'")))
    assert literals(output, "ref") == ['"sigma_rule"']


# ── Options ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "provider"), [("5", 5), (5, 5), ("v5", 5), ("5.30.0", 5), ("4", 4), ("V4", 4)]
)
def test_provider_option(value, provider):
    assert TerraformOptions.from_backend_options({"terraform_provider": value}).provider == provider


@pytest.mark.parametrize("value", ["3", "6", "latest", ""])
def test_invalid_provider_option(value):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="terraform_provider"):
        CloudflareBackend(terraform_provider=value)


@pytest.mark.parametrize(
    ("value", "zone_id", "variable"),
    [
        ("var.cloudflare_zone_id", "var.cloudflare_zone_id", "cloudflare_zone_id"),
        ("var.zone", "var.zone", "zone"),
        ("023e105f4ecef8ad9ca31a8372d0c353", '"023e105f4ecef8ad9ca31a8372d0c353"', None),
        ("cloudflare_zone.example.id", "cloudflare_zone.example.id", None),
        ("data.cloudflare_zone.example.zone_id", "data.cloudflare_zone.example.zone_id", None),
        ("local.zones[0]", "local.zones[0]", None),
    ],
)
def test_zone_id_option(value, zone_id, variable):
    output = convert(rules(SQLMAP), terraform_zone_id=value)
    assert f"  zone_id     = {zone_id}\n" in output
    assert ("variable " in output) == (variable is not None)
    if variable:
        assert output.startswith(f'variable "{variable}" {{')


@pytest.mark.parametrize(
    "value", ["", "zone", "023e105f", "var.", "var.a b", '"x"', "${var.x}", "var.x; y"]
)
def test_invalid_zone_id_option(value):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="terraform_zone_id"):
        CloudflareBackend(terraform_zone_id=value)


@pytest.mark.parametrize(
    ("value", "declared"),
    [(False, False), ("false", False), ("no", False), ("0", False), (True, True), ("true", True)],
)
def test_declare_variable_option(value, declared):
    output = convert(rules(SQLMAP), terraform_declare_variable=value)
    assert output.startswith("variable ") == declared


def test_invalid_declare_variable_option():
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="true or false"):
        CloudflareBackend(terraform_declare_variable="maybe")


def test_resource_and_ruleset_names():
    output = convert(
        rules(SQLMAP),
        terraform_resource_name="waf_sigma",
        terraform_ruleset_name='Sigma "WAF" rules',
    )
    assert 'resource "cloudflare_ruleset" "waf_sigma" {' in output
    assert '  name        = "Sigma \\"WAF\\" rules"\n' in output


@pytest.mark.parametrize("value", ["", "1abc", "a b", "a.b", 'a"b'])
def test_invalid_resource_name(value):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="terraform_resource_name"):
        CloudflareBackend(terraform_resource_name=value)


# ── HCL strings ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "literal"),
    [
        ("", '""'),
        ("abc", '"abc"'),
        ('a"b', '"a\\"b"'),
        ("a\\b", '"a\\\\b"'),
        ("${x}", '"$${x}"'),
        ("%{x}", '"%%{x}"'),
        ("$x %x $ % {}", '"$x %x $ % {}"'),
        ("$${x}", '"$$${x}"'),
        ("a\nb\tc\rd", '"a\\nb\\tc\\rd"'),
        ("\x00\x1f\x7f", '"\\u0000\\u001f\\u007f"'),
        ("é€😀", '"é€😀"'),
    ],
)
def test_hcl_string(value, literal):
    assert hcl_string(value) == literal


HCL_EDGE_CASES = [
    "",
    '"',
    "\\",
    '\\"',
    "${",
    "%{",
    "$${",
    "%%{",
    "${var.x}",
    "%{ if true }x%{ endif }",
    "$",
    "%",
    "{}",
    "a\nb",
    "\t\r",
    "\x00\x01\x1f\x7f",
    "é€😀",
    'lower(http.host) contains "\\x41" or http.host matches "^\\\\d{3}$"',
]


def random_strings(n: int, seed: int = 0) -> list[str]:
    rnd = random.Random(seed)
    alphabet = list('ab"\\${}%\n\t\r\x00\x7fé€😀 ') + ["${", "%{", "$${"]
    return ["".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 12))) for _ in range(n)]


def test_hcl_strings_read_back_by_terraform(terraform):
    values = HCL_EDGE_CASES + random_strings(400)
    assert terraform.values([hcl_string(v) for v in values]) == values


# ── Terraform validate ────────────────────────────────────────────────────────

RULE_SETS = {
    "one rule": [SQLMAP],
    "two rules": [SQLMAP, TRAVERSAL],
    "duplicate titles": [TRAVERSAL, TRAVERSAL],
    "special characters": [
        rule_yaml(
            "sel:\n    cs-uri-query|contains: ['${jndi:ldap://', '%{x}', 'a\"b', 'c\\d']\n"
            "condition: sel",
            title='Log4Shell "${jndi" probe',
        )
    ],
    "regex and headers": [
        rule_yaml(
            "sel:\n    cs-uri-query|re: '(?i)union\\s+select'\n"
            "    cs(X-Api-Key)|startswith: test\ncondition: sel",
            title="Regex",
        )
    ],
    "typed fields": [
        rule_yaml(
            "sel:\n    c-ip|cidr: ['10.0.0.0/8', '2001:db8::/32']\n    sc-status: 404\n"
            "    ssl: 'true'\ncondition: sel",
            title="Typed",
        )
    ],
    "unicode": [rule_yaml("sel:\n    cs-uri-query|contains: 'é€😀'\ncondition: sel", title="Ü")],
}


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("name", RULE_SETS)
def test_terraform_validates(terraform, provider, name):
    collection = rules(*RULE_SETS[name])
    terraform.check(convert(collection, terraform_provider=provider), provider)


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize(
    "options",
    [
        {"rule_action": "block"},
        {"terraform_zone_id": "023e105f4ecef8ad9ca31a8372d0c353"},
        {"terraform_resource_name": "waf-sigma", "terraform_ruleset_name": '${x} "y"'},
    ],
)
def test_terraform_validates_with_options(terraform, provider, options):
    terraform.check(
        convert(rules(SQLMAP, TRAVERSAL), terraform_provider=provider, **options), provider
    )


@pytest.mark.parametrize("provider", PROVIDERS)
def test_terraform_validates_no_rules(terraform, provider):
    terraform.check(render_terraform([], TerraformOptions(provider=str(provider))), provider)


@pytest.mark.parametrize(("syntax", "provider"), [(4, 5), (5, 4)])
def test_terraform_rejects_the_other_providers_syntax(terraform, syntax, provider):
    # The check is meaningful: each provider rejects the other's rules syntax.
    with pytest.raises(AssertionError):
        terraform.check(convert(rules(SQLMAP), terraform_provider=syntax), provider)


def test_expressions_read_back_by_terraform(terraform):
    collection = rules(*[d for docs in RULE_SETS.values() for d in docs])
    output = convert(collection)
    assert terraform.values(literals(output, "expression")) == expressions(collection)
