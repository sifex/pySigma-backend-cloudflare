"""scripts/update_fields.py, which generates fields.py from Cloudflare's fields reference."""

import importlib.util
from pathlib import Path

import yaml

from sigma.backends.cloudflare import fields

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "update_fields.py"
spec = importlib.util.spec_from_file_location("update_fields", SCRIPT)
update_fields = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update_fields)

ENTRIES = [
    {"name": "http.host", "data_type": "String", "summary": "The host."},
    {
        "name": "ip.src.asnum",
        "data_type": "Number",
        "summary": "The AS number.",
        "description": "Same as the `ip.geoip.asnum` field, which is deprecated.",
    },
    {"name": "ssl", "data_type": "Boolean"},
]


def run(entries, tmp_path):
    source = tmp_path / "index.yaml"
    source.write_text(yaml.safe_dump({"entries": entries}))
    namespace = {}
    exec(update_fields.render(update_fields.load(str(source))), namespace)
    return namespace


def test_render(tmp_path):
    namespace = run(ENTRIES, tmp_path)
    assert namespace["FIELDS"] == {
        "http.host": "String",
        "ip.src.asnum": "Number",
        "ssl": "Boolean",
    }
    assert namespace["DEPRECATED_FIELDS"] == {"ip.geoip.asnum": "Number"}


def test_documented_names_are_not_listed_as_deprecated(tmp_path):
    entries = [*ENTRIES, {"name": "ip.geoip.asnum", "data_type": "Number"}]
    assert run(entries, tmp_path)["DEPRECATED_FIELDS"] == {}


def test_render_is_stable():
    entries = [{"name": n, "data_type": t} for n, t in fields.FIELDS.items()]
    namespace = {}
    exec(update_fields.render(entries), namespace)
    assert namespace["FIELDS"] == fields.FIELDS


def test_generated_module_is_sorted():
    assert list(fields.FIELDS) == sorted(fields.FIELDS)
    assert list(fields.DEPRECATED_FIELDS) == sorted(fields.DEPRECATED_FIELDS)
    assert not set(fields.FIELDS) & set(fields.DEPRECATED_FIELDS)
