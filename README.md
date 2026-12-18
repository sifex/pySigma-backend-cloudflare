# pysigma-backend-cloudflare

A [pySigma](https://github.com/SigmaHQ/pySigma) backend that converts
[Sigma](https://sigmahq.io/) rules into the
[Cloudflare Rules language](https://developers.cloudflare.com/ruleset-engine/rules-language/),
the expression syntax of WAF custom rules, rate limiting rules and the other
phases of Cloudflare's Ruleset Engine.

```yaml
title: Path traversal in the query string
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains:
            - '../'
            - '%2e%2e%2f'
        cs-method: GET
    filter:
        c-ip|cidr: 10.0.0.0/8
    condition: selection and not filter
```

```text
(lower(http.request.uri.query) contains "../" or lower(http.request.uri.query) contains "%2e%2e%2f")
and lower(http.request.method) eq "get" and not ip.src in {10.0.0.0/8}
```

It works with pySigma 1.x and 2.x. [detection.studio](https://detection.studio)
uses it for its **Cloudflare WAF** target.

## Installation

```sh
pip install pysigma-backend-cloudflare
```

```python
from sigma.collection import SigmaCollection
from sigma.backends.cloudflare import CloudflareBackend

rules = SigmaCollection.from_yaml(open("rule.yml").read())
print(CloudflareBackend().convert(rules))
```

With [sigma-cli](https://github.com/SigmaHQ/sigma-cli):
`sigma convert -t cloudflare rule.yml`, `-f rule` for the JSON custom rule, or
`-f terraform` for a Terraform resource.

## How Sigma maps to the Rules language

| Sigma | Cloudflare |
| --- | --- |
| `field: value` | `lower(field) eq "value"` |
| `field\|contains: value` | `lower(field) contains "value"` |
| `field\|startswith` / `endswith` | `starts_with(lower(field), "…")` / `ends_with(…)` |
| `field: 'a*b'` (other wildcards) | `field wildcard "a*b"` (case-insensitive) |
| `field: 'a?b'` (`?` wildcard) | `field matches "(?i)^a.b$"` |
| `field\|cased: …` | `eq`, `contains`, `strict wildcard` without `lower()` |
| `field: [a, b]` | `lower(field) in {"a" "b"}` |
| `field\|re: …` (`\|i`, `\|m`, `\|s`) | `field matches "(?i)…"` |
| `field\|cidr: 10.0.0.0/8` | `ip.src in {10.0.0.0/8}` |
| `field\|gt: 5` (`lt`, `gte`, `lte`) | `field gt 5` (`lt`, `ge`, `le`) |
| `field: null` / `field\|exists` | `field eq ""` / `field ne ""`; `len(…)` for headers |
| keywords | `lower(http.request.full_uri) contains "…"` |
| `and`, `or`, `not` | `and`, `or`, `not` |

Sigma matches case-insensitively; the Rules language is case-sensitive, so plain
values are compared with `lower(field)` and a lower-cased literal.

**Typed fields.** Integer fields (`http.response.code`, `cf.waf.score`, …), IP
fields (`ip.src`) and Boolean fields (`ssl`, `cf.client.bot`) are written
without quotes. `sc-status: '404'` becomes `http.response.code eq 404`.

**Arrays and maps.** Headers, query arguments, cookies and form fields are
arrays, matched with `any()`:

```yaml
http.request.headers["X-Api-Key"]|contains: test   # or cs(X-Api-Key)
```

```text
any(lower(http.request.headers["x-api-key"][*])[*] contains "test")
```

Header names are lower-cased, as in Cloudflare's header map. The W3C form
`cs(Header-Name)` is accepted for any request header.

## Field mapping

The backend applies the `cloudflare_waf` pipeline to every rule. It maps the
field names of Sigma's `webserver` and `proxy` rules, and common ECS names, to
Cloudflare fields:

| Sigma | Cloudflare |
| --- | --- |
| `cs-uri-query`, `c-uri-query`, `url.query` | `http.request.uri.query` |
| `cs-uri-stem`, `c-uri-stem`, `url.path` | `http.request.uri.path` |
| `cs-uri` | `http.request.uri` |
| `c-uri`, `url`, `url.full` | `http.request.full_uri` |
| `c-uri-extension`, `cs-uri-extension` | `http.request.uri.path.extension` |
| `cs-method` | `http.request.method` |
| `cs-version` | `http.request.version` |
| `cs-host`, `r-dns`, `url.domain` | `http.host` |
| `c-useragent`, `cs-user-agent`, `cs(User-Agent)` | `http.user_agent` |
| `cs-referrer`, `cs-referer`, `cs(Referer)` | `http.referer` |
| `cs-cookie`, `cs(Cookie)` | `http.cookie` |
| `cs-content-type` | `http.request.headers["content-type"]` |
| `c-ip`, `src_ip`, `source.ip`, `client.ip` | `ip.src` |
| `sc-status` | `http.response.code` |
| `sc-content-type` | `http.response.content_type.media_type` |

Cloudflare field names can also be used directly in rules. A field that is
neither mapped nor a Cloudflare field (for example `Image` in a Windows rule)
fails the conversion with an error, rather than producing an expression
Cloudflare would reject. Add your own mappings with a processing pipeline.

The backend knows every field in Cloudflare's
[fields reference](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/)
and its type. `sigma/backends/cloudflare/fields.py` is generated from the
reference's source in [cloudflare/cloudflare-docs](https://github.com/cloudflare/cloudflare-docs)
by `scripts/update_fields.py`, and a weekly CI job reports when it is out of
date. Deprecated names that still work, such as `ip.geoip.asnum`, are accepted.
Fields of types the backend doesn't convert yet (Bytes, arrays of integers,
nested arrays, maps of integers) fail with an error that names the type.

## Options

| Backend option | Default | Effect |
| --- | --- | --- |
| `keyword_field` | `http.request.full_uri` | Field searched by keywords (values without a field). |
| `rule_action` | `log` | Action of rules without a `cloudflare_action` attribute, in the `rule` and `terraform` formats: `block`, `challenge`, `js_challenge`, `managed_challenge`, `log` or `skip`. |
| `skip` | | What skip rules skip, unless a rule sets `cloudflare_skip`: a comma-separated list (see [Skip rules](#skip-rules)). |
| `skip_logging` | | Whether skip rules log matching requests, unless a rule sets `cloudflare_skip_logging`. Cloudflare logs them by default. |
| `max_expression_length` | `4096` | Longest expression allowed, in UTF-8 bytes. `0` turns the check off. |
| `max_regexes` | `64` | Most regular expressions (`matches`) per expression. `0` turns the check off. |

Set options with sigma-cli's `-O`, e.g. `-O max_expression_length=8192`.

## Rule limits

Cloudflare rejects expressions longer than 4,096 characters, and expressions
with more than 64 regular expressions
([limits](https://developers.cloudflare.com/ruleset-engine/rules-language/expressions/#maximum-rule-expression-length)).
The backend checks every converted rule and fails it with an error that names
the rule, rather than producing an expression the API would reject. Values with
`?` wildcards are converted to regular expressions, so they count too. The length is counted in UTF-8
bytes, so non-ASCII characters count more than once. Value lists are written as
`in {…}` sets where possible, which keeps long lists short. Both limits can be
changed with the options above.

## Output formats

- `default`: the expression, ready to paste into the expression editor.
- `rule`: a custom rule as JSON for the
  [Rulesets API](https://developers.cloudflare.com/waf/custom-rules/create-api/):

  ```json
  {
    "action": "log",
    "description": "Path traversal in the query string",
    "enabled": true,
    "expression": "…",
    "ref": "7b0f3f4e-2d6a-4c1e-9f2b-3a5d8c9e1f20"
  }
  ```

  Several rules are written as a stream of JSON objects, one per rule
  (`jq -s` reads them into an array).

- `terraform`: a [`cloudflare_ruleset`](https://registry.terraform.io/providers/cloudflare/cloudflare/latest/docs/resources/ruleset)
  resource for the Cloudflare Terraform provider, with one custom rule per Sigma
  rule (see [Terraform](#terraform)).

## Actions per rule

The `rule` and `terraform` formats take each rule's action from its
`cloudflare_action` attribute, and fall back to the `rule_action` option:

```yaml
title: SQLmap user agent
cloudflare_action: block
logsource:
    category: webserver
detection:
    …
```

So one run can convert rules with different actions, for example a folder of
rules to block and a folder to log, into one ruleset:

```sh
sigma convert -t cloudflare -f terraform rules/block rules/log > sigma_rules.tf
```

The attribute can also come from a processing pipeline instead of the rule
files, for example by tag:

```yaml
# actions.yml: sigma convert -t cloudflare -p actions.yml -f terraform rules/
name: Cloudflare actions
priority: 50
transformations:
  - type: set_custom_attribute
    attribute: cloudflare_action
    value: block
    rule_conditions:
      - type: tag
        tag: attack.initial-access
```

Each rule also gets a `ref`: the Sigma rule's `id`, or its title if it has none,
made unique within the output.

## Skip rules

A rule with `cloudflare_action: skip` is an exception: requests it matches skip
other security features. `cloudflare_skip` lists what they skip, with
[Cloudflare's skip options](https://developers.cloudflare.com/waf/custom-rules/skip/options/):

```yaml
title: Office network
cloudflare_action: skip
cloudflare_skip: [ruleset, http_ratelimit, http_request_firewall_managed]
cloudflare_skip_logging: false   # optional; Cloudflare logs skipped requests by default
logsource:
    category: webserver
detection:
    sel:
        c-ip|cidr: 203.0.113.0/24
    condition: sel
```

| `cloudflare_skip` value | Skips |
| --- | --- |
| `ruleset` | The remaining custom rules |
| `phase` | The remaining custom rules of the phase, including custom rulesets run later (`rule` format only: the Terraform provider doesn't support it) |
| `http_ratelimit` | Rate limiting rules |
| `http_request_sbfm` | Super Bot Fight Mode rules |
| `http_request_firewall_managed` | WAF Managed Rules |
| `zoneLockdown`, `uaBlock`, `bic`, `hot`, `securityLevel`, `rateLimit`, `waf` | Zone Lockdown, User Agent Blocking, Browser Integrity Check, Hotlink Protection, Security Level, and the previous versions of rate limiting and managed rules |

A skip rule only affects the rules after it, so the `rule` and `terraform`
formats put skip rules first, keeping the order of the rest. The `skip` and
`skip_logging` options set the defaults, e.g.
`-O rule_action=skip -O skip=ruleset,http_ratelimit` for a folder of exceptions.

## Terraform

```sh
sigma convert -t cloudflare -f terraform -O rule_action=block rules/ > sigma_rules.tf
```

```hcl
variable "cloudflare_zone_id" {
  description = "ID of the Cloudflare zone the custom rules apply to"
  type        = string
}

resource "cloudflare_ruleset" "sigma_custom_rules" {
  zone_id     = var.cloudflare_zone_id
  name        = "Custom rules converted from Sigma"
  description = "Converted from Sigma rules by pySigma-backend-cloudflare"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  rules = [
    {
      ref         = "7b0f3f4e-2d6a-4c1e-9f2b-3a5d8c9e1f20"
      description = "SQLmap user agent"
      expression  = "lower(http.user_agent) contains \"sqlmap\""
      action      = "block"
      enabled     = true
    },
  ]
}
```

The resource is the zone's entry point ruleset for the
`http_request_firewall_custom` phase, which holds **all** of a zone's custom
rules: applying it replaces custom rules created elsewhere, for example in the
dashboard. If the zone already has custom rules,
[import](https://developers.cloudflare.com/terraform/advanced-topics/import-cloudflare-resources/)
that ruleset first, or put your other custom rules in the same Terraform
configuration.

Each rule's `ref` is the Sigma rule's `id` (or its title, if it has none), so a
rule keeps its identity in Cloudflare when it is edited, and its action comes
from its `cloudflare_action` attribute (see [Actions per rule](#actions-per-rule)). Rules that fail to
convert are left out; sigma-cli reports them.

| Backend option | Default | Effect |
| --- | --- | --- |
| `terraform_provider` | `5` | Major version of the Cloudflare provider: `5` (`rules = [{ … }]`) or `4` (`rules { … }` blocks). |
| `terraform_zone_id` | `var.cloudflare_zone_id` | A zone ID, or a reference such as `cloudflare_zone.example.id`. |
| `terraform_declare_variable` | `true` | Declare the `var.…` variable used for the zone ID. Set to `false` if your configuration already declares it. |
| `terraform_resource_name` | `sigma_custom_rules` | Name of the `cloudflare_ruleset` resource. |
| `terraform_ruleset_name` | `Custom rules converted from Sigma` | `name` of the ruleset. |

Strings are escaped for HCL, including `${` and `%{`, so values such as
`${jndi:` stay literal. The tests run `terraform fmt -check` and
`terraform validate` on the output with providers 4 and 5.

## Limitations

- `matches` (regular expressions) needs a Business or Enterprise plan, and the
  `log` action an Enterprise plan. Use `rule_action` or `cloudflare_action` to
  choose another action.
- Response fields such as `http.response.code` exist only in response phases,
  not in WAF custom rules on the request.
- Regular expressions use Rust's `regex` syntax. Rules that use lookaround,
  backreferences, atomic groups, conditionals, `\Z`, `\h`, `\R`, `\Q…\E`,
  octal escapes and other PCRE-only constructs fail with an error naming the
  construct. Possessive quantifiers (`a++`) are also rejected, because Rust reads
  them as nested repetition.
- Runs of `*` (`a**b`) are merged into one, since Cloudflare's wildcard
  patterns reject `**`; the match is the same.
- `lower()` changes only ASCII letters, so non-ASCII values (`É`) are matched
  case-sensitively.
- Field references (`fieldref`) and correlation rules are not supported.

## Development

The project uses [uv](https://docs.astral.sh/uv/):

```sh
uv sync
uv run pytest
uv run ruff check && uv run ruff format --check
```

The tests check every generated expression in two ways: with a parser and type
checker for the Rules language (`tests/rules_language.py`), and with Cloudflare's
open-source [wirefilter](https://crates.io/crates/wirefilter-engine) engine, which
parses the expressions and compiles their regular expressions with Rust's `regex`
crate. To run the wirefilter checks, build the checker once (needs Rust):

```sh
cargo build --release --manifest-path tests/wirefilter/Cargo.toml
```

Without it those checks are skipped; set `REQUIRE_WIREFILTER=1` to make them
mandatory, as CI does. Likewise, the Terraform tests run when `terraform` is on
the `PATH` (or `TERRAFORM` names it); they download the Cloudflare provider on
first use. Set `REQUIRE_TERRAFORM=1` to make them mandatory. Property-based tests (Hypothesis) compare the matching
behaviour of generated expressions with Sigma's semantics.

CI runs the tests on Python 3.10–3.13 against pySigma 1.x and 2.x. Publishing a GitHub release
uploads the package to PyPI (see `.github/workflows/release.yml`).

## License

[MIT](LICENSE)
