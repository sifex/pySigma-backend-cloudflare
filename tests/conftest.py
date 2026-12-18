"""Shared fixtures: every expression a test produces is validated twice.

1. ``rules_language.check`` parses and type-checks it against a schema of
   Cloudflare fields and functions.
2. If the ``tests/wirefilter`` checker is built (``cargo build --release
   --manifest-path tests/wirefilter/Cargo.toml``), the expression is reduced to
   the dialect of Cloudflare's wirefilter engine 0.6.1 and parsed by it; that
   also compiles each regex with Rust's regex crate. Set REQUIRE_WIREFILTER=1
   to fail instead of skipping this when the checker is missing (CI does).

Terraform output is checked with Terraform itself when it is installed (or the
TERRAFORM variable names it): ``terraform fmt`` and ``terraform validate``
against the Cloudflare provider, versions 4 and 5. Set REQUIRE_TERRAFORM=1 to
fail when it is missing.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest
from rules_language import check, to_wirefilter_06
from sigma.collection import SigmaCollection

from sigma.backends.cloudflare import CloudflareBackend

WIREFILTER_BIN = Path(__file__).parent / "wirefilter" / "target" / "release" / "wirefilter-check"


class Wirefilter:
    """A long-running wirefilter checker: one expression per line."""

    def __init__(self, path: Path):
        self.proc = subprocess.Popen(
            [str(path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

    def parse(self, expr: str) -> str | None:
        """None if wirefilter accepts the expression, else its error."""
        assert "\n" not in expr
        self.proc.stdin.write(expr + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline().rstrip("\n")
        return None if line == "ok" else line

    def close(self) -> None:
        self.proc.stdin.close()
        self.proc.wait(timeout=10)


@pytest.fixture(scope="session")
def wirefilter():
    if not WIREFILTER_BIN.exists():
        if os.environ.get("REQUIRE_WIREFILTER"):
            pytest.fail(f"{WIREFILTER_BIN} is missing: build tests/wirefilter")
        yield None
        return
    checker = Wirefilter(WIREFILTER_BIN)
    yield checker
    checker.close()


class Terraform:
    """Terraform workspaces: one per Cloudflare provider major version, and one
    without providers for evaluating HCL values."""

    def __init__(self, binary: str, root: Path):
        self.binary = binary
        self.root = root
        self.workspaces: dict[int, Path] = {}

    def run(self, cwd: Path, *args: str) -> subprocess.CompletedProcess:
        env = {**os.environ, "CHECKPOINT_DISABLE": "1", "TF_IN_AUTOMATION": "1"}
        return subprocess.run(
            [self.binary, *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=300
        )

    def workspace(self, provider: int) -> Path:
        if provider not in self.workspaces:
            path = self.root / f"provider{provider}"
            path.mkdir()
            (path / "versions.tf").write_text(
                "terraform {\n  required_providers {\n    cloudflare = {\n"
                f'      source  = "cloudflare/cloudflare"\n      version = "~> {provider}.0"\n'
                "    }\n  }\n}\n"
            )
            result = self.run(path, "init", "-backend=false", "-input=false", "-no-color")
            assert result.returncode == 0, result.stderr
            self.workspaces[provider] = path
        return self.workspaces[provider]

    def check(self, hcl: str, provider: int) -> None:
        """Assert that HCL is formatted as terraform fmt would and valid for the provider."""
        path = self.workspace(provider)
        (path / "rules.tf").write_text(hcl)
        fmt = self.run(path, "fmt", "-check", "-diff", "-no-color", "rules.tf")
        assert fmt.returncode == 0, f"not formatted as terraform fmt would:\n{fmt.stdout}"
        validate = self.run(path, "validate", "-json", "-no-color")
        result = json.loads(validate.stdout)
        assert result["valid"], json.dumps(result["diagnostics"], indent=2)

    def values(self, literals: list[str]) -> list:
        """Evaluate HCL expressions, e.g. string literals, with terraform apply."""
        path = self.root / f"values{len(list(self.root.iterdir()))}"
        path.mkdir()
        body = ",\n".join(f"    {literal}" for literal in literals)
        (path / "main.tf").write_text(f'output "values" {{\n  value = [\n{body}\n  ]\n}}\n')
        for args in (["init", "-input=false"], ["apply", "-auto-approve", "-input=false"]):
            result = self.run(path, *args, "-no-color")
            assert result.returncode == 0, result.stderr
        return json.loads(self.run(path, "output", "-json", "values").stdout)


@pytest.fixture(scope="session")
def terraform(tmp_path_factory):
    binary = os.environ.get("TERRAFORM") or shutil.which("terraform")
    if not binary:
        if os.environ.get("REQUIRE_TERRAFORM"):
            pytest.fail("terraform is not installed")
        pytest.skip("terraform is not installed")
    return Terraform(binary, tmp_path_factory.mktemp("terraform"))


@pytest.fixture
def require_wirefilter(wirefilter):
    if wirefilter is None:
        pytest.skip("tests/wirefilter is not built")
    return wirefilter


def validate(expr: str, wirefilter: Wirefilter | None) -> None:
    assert len(expr.encode("utf-8")) <= 4096, f"longer than Cloudflare allows: {len(expr)}"
    ast = check(expr)
    if wirefilter is not None:
        reduced = to_wirefilter_06(ast)
        error = wirefilter.parse(reduced)
        assert error is None, f"wirefilter rejects {reduced!r} (from {expr!r}): {error}"


def rule_yaml(detection: str, logsource: str = "category: webserver", title: str = "Test") -> str:
    return (
        f"title: {json.dumps(title)}\nstatus: test\nlogsource:\n"
        + textwrap.indent(logsource, "    ")
        + "\ndetection:\n"
        + textwrap.indent(textwrap.dedent(detection).strip("\n"), "    ")
        + "\n"
    )


class Converter:
    """Converts detections and validates every resulting expression."""

    def __init__(self, wirefilter: Wirefilter | None):
        self.wirefilter = wirefilter

    def all(
        self, detection: str, *, logsource: str = "category: webserver", **options
    ) -> list[str]:
        backend = CloudflareBackend(**options)
        queries = backend.convert(SigmaCollection.from_yaml(rule_yaml(detection, logsource)))
        for q in queries:
            validate(q, self.wirefilter)
        return queries

    def one(self, detection: str, **kwargs) -> str:
        queries = self.all(detection, **kwargs)
        assert len(queries) == 1, queries
        return queries[0]

    def field(self, field: str, value: str, modifiers: str = "", **kwargs) -> str:
        """Convert a single ``field|modifiers: value`` selection (value is YAML)."""
        key = field + (f"|{modifiers}" if modifiers else "")
        return self.one(f"sel:\n    {json.dumps(key)}: {value}\ncondition: sel", **kwargs)

    def validate(self, expr: str) -> None:
        validate(expr, self.wirefilter)


@pytest.fixture
def cf(wirefilter) -> Converter:
    return Converter(wirefilter)
