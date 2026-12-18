"""Per-rule actions (the cloudflare_action rule attribute) and rule refs.

One run can convert rules with different actions, e.g. a folder of rules to
block and a folder to log, into one ruleset.
"""

import json

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.processing.pipeline import ProcessingPipeline

from sigma.backends.cloudflare import CloudflareBackend
from sigma.backends.cloudflare.cloudflare import CUSTOM_RULE_ACTIONS


def rule(title: str, action: str | None = None, rule_id: str | None = None, tags=()) -> str:
    lines = [f"title: {title}"]
    if rule_id:
        lines.append(f"id: {rule_id}")
    if action is not None:
        lines.append(f"cloudflare_action: {json.dumps(action)}")
    if tags:
        lines.append(f"tags: [{', '.join(tags)}]")
    lines += [
        "logsource:",
        "    category: webserver",
        "detection:",
        "    sel:",
        f"        c-useragent|contains: {json.dumps(title.lower())}",
        "    condition: sel",
    ]
    return "\n".join(lines)


def collection(*documents: str) -> SigmaCollection:
    return SigmaCollection.from_yaml("\n---\n".join(documents))


def rule_output(rules: SigmaCollection, backend: CloudflareBackend | None = None, **options):
    """The rule format's output: one JSON object per rule (a stream, as jq reads it)."""
    text = (backend or CloudflareBackend(**options)).convert(rules, "rule")
    decoder, out, i = json.JSONDecoder(), [], 0
    while i < len(text):
        value, i = decoder.raw_decode(text, i)
        out.append(value)
        while i < len(text) and text[i].isspace():
            i += 1
    return out


def terraform_actions(rules: SigmaCollection, **options) -> list[str]:
    text = CloudflareBackend(**options).convert(rules, "terraform")
    return [
        line.split("=", 1)[1].strip().strip('"')
        for line in text.splitlines()
        if line.strip().startswith("action ")
    ]


MIXED = collection(
    rule("Scanner", "block"),
    rule("Bot", "managed_challenge"),
    rule("Probe", "log"),
    rule("Unset"),
)


# ── Rule attribute ────────────────────────────────────────────────────────────


NON_SKIP_ACTIONS = [a for a in CUSTOM_RULE_ACTIONS if a != "skip"]


@pytest.mark.parametrize("action", NON_SKIP_ACTIONS)
def test_attribute_sets_the_action(action):
    rules = collection(rule("A", action))
    assert rule_output(rules)[0]["action"] == action
    assert terraform_actions(rules) == [action]


def test_actions_differ_per_rule_in_one_run():
    assert [r["action"] for r in rule_output(MIXED)] == ["block", "managed_challenge", "log", "log"]
    assert terraform_actions(MIXED) == ["block", "managed_challenge", "log", "log"]


def test_rule_action_is_the_default_for_rules_without_the_attribute():
    assert [r["action"] for r in rule_output(MIXED, rule_action="js_challenge")] == [
        "block",
        "managed_challenge",
        "log",
        "js_challenge",
    ]


@pytest.mark.parametrize(("value", "action"), [("Block", "block"), (" LOG ", "log")])
def test_attribute_is_normalized(value, action):
    assert rule_output(collection(rule("A", value)))[0]["action"] == action


@pytest.mark.parametrize("value", ["deny", "allow", "execute", "", "block,log"])
def test_invalid_attribute(value):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="cloudflare_action must be"):
        CloudflareBackend().convert(collection(rule("A", value)), "rule")


def test_invalid_attribute_with_collect_errors_keeps_other_rules():
    backend = CloudflareBackend(collect_errors=True)
    output = backend.convert(collection(rule("Good", "block"), rule("Bad", "deny")), "terraform")
    assert '"Good"' in output and '"Bad"' not in output
    assert len(backend.errors) == 1
    assert "cloudflare_action must be" in str(backend.errors[0][1])


def test_default_format_ignores_the_attribute():
    assert CloudflareBackend().convert(collection(rule("A", "block"))) == [
        'lower(http.user_agent) contains "a"'
    ]


# ── rule_action option ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "action"), [("block", "block"), ("Managed_Challenge", "managed_challenge")]
)
def test_rule_action_option(value, action):
    assert CloudflareBackend(rule_action=value).rule_action == action


@pytest.mark.parametrize("value", ["deny", "allow", ""])
def test_invalid_rule_action_option(value):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="rule_action must be"):
        CloudflareBackend(rule_action=value)


# ── Set by a processing pipeline ──────────────────────────────────────────────

TAG_PIPELINE = """
name: Cloudflare actions by tag
priority: 50
transformations:
  - type: set_custom_attribute
    attribute: cloudflare_action
    value: block
    rule_conditions:
      - type: tag
        tag: attack.initial-access
"""


def test_pipeline_sets_the_action():
    rules = collection(
        rule("Exploit", tags=["attack.initial-access"]),
        rule("Recon", tags=["attack.reconnaissance"]),
    )
    backend = CloudflareBackend(ProcessingPipeline.from_yaml(TAG_PIPELINE))
    assert [r["action"] for r in rule_output(rules, backend)] == ["block", "log"]


# ── Refs in the rule format ───────────────────────────────────────────────────


def test_rule_format_has_refs():
    rules = collection(
        rule("With id", rule_id="5c4f6b3c-6f0a-4a43-9a5b-1b7e6c2f3d11"),
        rule("Path traversal"),
    )
    assert [r["ref"] for r in rule_output(rules)] == [
        "5c4f6b3c-6f0a-4a43-9a5b-1b7e6c2f3d11",
        "path_traversal",
    ]


def test_rule_format_refs_are_unique():
    rules = collection(rule("Same"), rule("Same"), rule("Same"))
    assert [r["ref"] for r in rule_output(rules)] == ["same", "same_2", "same_3"]


def test_rule_and_terraform_formats_agree():
    rules = rule_output(MIXED)
    text = CloudflareBackend().convert(MIXED, "terraform")
    for r in rules:
        assert f'ref         = "{r["ref"]}"' in text
        assert f'action      = "{r["action"]}"' in text


# ── Terraform ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("provider", [5, 4])
def test_mixed_actions_validate(terraform, provider):
    text = CloudflareBackend(terraform_provider=provider).convert(MIXED, "terraform")
    terraform.check(text, provider)
