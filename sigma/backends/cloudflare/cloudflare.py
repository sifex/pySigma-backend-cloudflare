"""pySigma backend for the Cloudflare Rules language.

The Rules language (also called the "wirefilter" syntax) is the expression
language used by Cloudflare WAF custom rules, rate limiting rules, transform
rules and the other phases of the Ruleset Engine, e.g.::

    lower(http.request.uri.path) contains "/wp-admin" and not ip.src in {10.0.0.0/8}

Sigma matches strings case-insensitively, the Rules language case-sensitively,
so plain values are compared against ``lower(field)`` with a lower-cased
literal, and patterns use the case-insensitive ``wildcard`` operator. Values
with the ``cased`` modifier keep the case-sensitive operators.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
from typing import Any, ClassVar

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.conversion.state import ConversionState
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaCasedString,
    SigmaCompareExpression,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)

from sigma.backends.cloudflare.fields import DEPRECATED_FIELDS, FIELDS
from sigma.pipelines.cloudflare import cloudflare_waf_pipeline

# ── Field typing ──────────────────────────────────────────────────────────────
#
# The Rules language is typed: integers, IP addresses and booleans are written
# without quotes, and array fields must be unpacked with ``[*]`` inside
# ``any()``. Field names and types come from Cloudflare's fields reference
# (see fields.py and scripts/update_fields.py).

ALL_FIELDS: dict[str, str] = {**DEPRECATED_FIELDS, **FIELDS}


def _fields_of(*types: str) -> frozenset[str]:
    return frozenset(name for name, data_type in ALL_FIELDS.items() if data_type in types)


STRING_FIELDS = _fields_of("String")
INTEGER_FIELDS = _fields_of("Integer", "Number")
IP_FIELDS = _fields_of("IP address")
BOOLEAN_FIELDS = _fields_of("Boolean")
ARRAY_FIELDS = _fields_of("Array<String>")
# Maps whose lookups (``map["key"]``) return Array<String>.
ARRAY_MAPS = _fields_of("Map<Array<String>>")

# Header maps are keyed by lower-cased header name.
LOWERCASE_KEY_MAPS = frozenset({"http.request.headers", "http.response.headers"})

_FIELD_RE = re.compile(
    r"""^(?P<name>[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)*)"""
    r"""(?:\[\s*"(?P<key>(?:[^"\\]|\\.)*)"\s*\]|\[(?P<index>\d+)\])?$"""
)
# W3C extended log format custom header fields, e.g. cs(X-Forwarded-For).
_W3C_HEADER_RE = re.compile(r"^cs\((?P<header>[A-Za-z0-9_-]+)\)$")

STRING, ARRAY, INTEGER, IP, BOOLEAN = "string", "array", "integer", "ip", "boolean"

# Cloudflare rejects rule expressions longer than this, or with more regular
# expressions than this.
MAX_EXPRESSION_LENGTH = 4096
MAX_REGEXES = 64

# Actions of WAF custom rules (the http_request_firewall_custom phase).
CUSTOM_RULE_ACTIONS = ("block", "challenge", "js_challenge", "managed_challenge", "log", "skip")
# Rule attributes: the action ("cloudflare_action: block"), and for skip rules
# what to skip and whether to log matching requests.
ACTION_ATTRIBUTE = "cloudflare_action"
SKIP_ATTRIBUTE = "cloudflare_skip"
SKIP_LOGGING_ATTRIBUTE = "cloudflare_skip_logging"

# What a skip rule can skip
# (https://developers.cloudflare.com/waf/custom-rules/skip/options/):
# the remaining rules of the ruleset or of the phase, later phases, and
# security products outside the Ruleset Engine.
SKIP_PHASES = ("http_ratelimit", "http_request_sbfm", "http_request_firewall_managed")
SKIP_PRODUCTS = ("zoneLockdown", "uaBlock", "bic", "hot", "securityLevel", "rateLimit", "waf")
SKIP_TARGETS = ("ruleset", "phase", *SKIP_PHASES, *SKIP_PRODUCTS)


def escape_string(value: str) -> str:
    """Escape a value for a double-quoted Rules language string literal.

    Only ``\\"``, ``\\\\``, ``\\xHH`` and octal escapes exist, so control
    characters are written as ``\\xHH``.
    """
    out = []
    for c in value:
        if c in '"\\':
            out.append("\\" + c)
        elif ord(c) < 0x20 or ord(c) == 0x7F:
            out.append(f"\\x{ord(c):02x}")
        else:
            out.append(c)
    return "".join(out)


def ascii_lower(value: str) -> str:
    """Lower-case like Cloudflare's lower(): only ASCII letters change."""
    return value.translate(_ASCII_LOWER)


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

# Group prefixes Rust's regex crate (Cloudflare's matches operator) rejects.
_UNSUPPORTED_GROUPS = [
    ("(?=", "look-ahead (?=…)"),
    ("(?!", "negative look-ahead (?!…)"),
    ("(?<=", "look-behind (?<=…)"),
    ("(?<!", "negative look-behind (?<!…)"),
    ("(?>", "atomic groups (?>…)"),
    ("(?(", "conditionals (?(…)…)"),
    ("(?P=", "named backreferences (?P=name)"),
    ("(?#", "comments (?#…)"),
    ("(?'", "named groups written (?'name'…), use (?P<name>…)"),
]

# Escapes Rust's regex crate rejects (PCRE has them), by escaped character.
_UNSUPPORTED_ESCAPES = {
    **{d: "backreferences and octal escapes (\\1, \\0)" for d in "0123456789"},
    "k": "named backreferences (\\k<name>)",
    "Z": "\\Z (use \\z or $)",
    "G": "\\G",
    "K": "\\K",
    "R": "\\R",
    "X": "\\X",
    "C": "\\C",
    "N": "\\N",
    "h": "\\h and \\H",
    "H": "\\h and \\H",
    "e": "\\e (use \\x1b)",
    "c": "control escapes (\\cX)",
    "Q": "quoting (\\Q…\\E)",
    "E": "quoting (\\Q…\\E)",
}

_MISSING_MINIMUM = re.compile(r"\{,\d")


def unsupported_regex_feature(regex: str) -> str | None:
    """Name a construct Cloudflare's regex engine (Rust regex) rejects, if any.

    Rust's regex crate guarantees linear-time matching, so it has no
    look-around, backreferences, atomic groups or possessive quantifiers, and
    it lacks several PCRE escapes. ``a++`` parses in Rust, but as the nested
    repetition ``(a+)+``, so possessive quantifiers are rejected too.
    """
    i, in_class = 0, False
    while i < len(regex):
        c = regex[i]
        if c == "\\":
            unsupported = _UNSUPPORTED_ESCAPES.get(regex[i + 1 : i + 2])
            if unsupported:
                return unsupported
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
            i += 1
            if regex[i : i + 1] == "^":
                i += 1
            if regex[i : i + 1] == "]":  # "[]…]": a literal "]"
                i += 1
            continue
        elif c == "(":
            for prefix, name in _UNSUPPORTED_GROUPS:
                if regex.startswith(prefix, i):
                    return name
        elif c in "*+?}" and regex[i + 1 : i + 2] == "+":
            return "possessive quantifiers (*+, ++, ?+)"
        elif c == "{" and _MISSING_MINIMUM.match(regex, i):
            return "repetitions without a minimum ({,n}), use {0,n}"
        i += 1
    return None


def plain_text(value: Any) -> str:
    """The literal text of a value without wildcards.

    ``str(SigmaString)`` re-escapes ``*``, ``?`` and ``\\``, so the string
    parts are joined instead. Other values (numbers) use ``str``.
    """
    if isinstance(value, SigmaString):
        return "".join(part for part in value.s if isinstance(part, str))
    return str(value)


def count_regexes(expression: str) -> int:
    """Number of ``matches`` operators in an expression, outside string literals."""
    count = 0
    i = 0
    while i < len(expression):
        char = expression[i]
        if char == '"':
            i += 1
            while i < len(expression) and expression[i] != '"':
                i += 2 if expression[i] == "\\" else 1
        elif expression.startswith("matches", i) and (i == 0 or expression[i - 1] == " "):
            count += 1
            i += len("matches")
            continue
        i += 1
    return count


def collapse_wildcards(value: SigmaString) -> SigmaString:
    """Merge runs of ``*``, which Cloudflare's wildcard patterns reject (``**``)."""
    parts: list[Any] = []
    for part in value.s:
        if part is SpecialChars.WILDCARD_MULTI and parts and parts[-1] is part:
            continue
        parts.append(part)
    if len(parts) == len(value.s):
        return value
    collapsed = copy.copy(value)
    collapsed.s = tuple(parts) if isinstance(value.s, tuple) else parts
    return collapsed


def quote(value: str) -> str:
    return '"' + escape_string(value) + '"'


def quote_regex(regex: str) -> str:
    """Quote a regular expression literal.

    Regex literals keep backslashes as written (``"\\d+"`` is the regex
    ``\\d+``); only a double quote must be escaped.
    """
    return '"' + regex.replace('"', '\\"') + '"'


class CloudflareBackend(TextQueryBackend):
    """Convert Sigma rules into Cloudflare Rules language expressions."""

    name: ClassVar[str] = "Cloudflare Rules language"
    identifier: ClassVar[str] = "cloudflare"
    formats: ClassVar[dict[str, str]] = {
        "default": "Plain Rules language expression",
        "rule": "Custom rule as JSON, ready for the Rulesets API",
        "terraform": "cloudflare_ruleset resource for the Cloudflare Terraform provider",
    }
    requires_pipeline: ClassVar[bool] = False
    # Maps Sigma web log fields (cs-uri-query, c-useragent, …) to Cloudflare fields.
    backend_processing_pipeline: ClassVar[ProcessingPipeline] = cloudflare_waf_pipeline()

    # Precedence in the Rules language: not > and > xor > or.
    precedence: ClassVar[tuple[type, type, type]] = (ConditionNOT, ConditionAND, ConditionOR)
    group_expression: ClassVar[str] = "({expr})"
    token_separator: ClassVar[str] = " "
    or_token: ClassVar[str] = "or"
    and_token: ClassVar[str] = "and"
    not_token: ClassVar[str] = "not"
    eq_token: ClassVar[str] = " eq "

    str_quote: ClassVar[str] = '"'
    escape_char: ClassVar[str] = "\\"
    wildcard_multi: ClassVar[str] = "*"
    wildcard_single: ClassVar[str] = "?"

    re_expression: ClassVar[str] = "{field} matches {regex}"
    re_flag_prefix: ClassVar[bool] = True
    re_flags: ClassVar[dict[SigmaRegularExpressionFlag, str]] = {
        SigmaRegularExpressionFlag.IGNORECASE: "i",
        SigmaRegularExpressionFlag.MULTILINE: "m",
        SigmaRegularExpressionFlag.DOTALL: "s",
    }

    compare_operators: ClassVar[dict[CompareOperators, str]] = {
        CompareOperators.LT: "lt",
        CompareOperators.LTE: "le",
        CompareOperators.GT: "gt",
        CompareOperators.GTE: "ge",
    }

    # Declared so that pySigma calls convert_condition_field_not_exists for
    # "exists: false" instead of negating the exists expression.
    field_not_exists_expression: ClassVar[str] = "{field}"

    # "a or b or c" on one field becomes "field in {a b c}".
    convert_or_as_in: ClassVar[bool] = True
    convert_and_as_in: ClassVar[bool] = False
    in_expressions_allow_wildcards: ClassVar[bool] = False
    field_in_list_expression: ClassVar[str] = "{field} {op} {{{list}}}"
    or_in_operator: ClassVar[str] = "in"
    list_separator: ClassVar[str] = " "

    def __init__(
        self,
        processing_pipeline: ProcessingPipeline | None = None,
        collect_errors: bool = False,
        **backend_options: Any,
    ):
        super().__init__(processing_pipeline, collect_errors, **backend_options)
        # Field searched by keywords (values not bound to a field). Sigma web rules
        # use keywords for strings anywhere in the request line, which Cloudflare
        # exposes as the full URI.
        self.keyword_field: str = backend_options.get("keyword_field", "http.request.full_uri")
        # Action of the custom rule emitted by the "rule" output format.
        self.rule_action: str = check_action(
            backend_options.get("rule_action", "log"), "rule_action"
        )
        # Longest expression to emit (UTF-8 bytes), and most regular expressions
        # (matches operators) per expression; 0 turns a check off.
        self.max_expression_length: int = self._int_option(
            backend_options, "max_expression_length", MAX_EXPRESSION_LENGTH
        )
        self.max_regexes: int = self._int_option(backend_options, "max_regexes", MAX_REGEXES)
        # What skip rules skip, and whether they log, unless a rule sets its own.
        skip = backend_options.get("skip")
        self.skip: dict[str, Any] | None = None if skip is None else skip_parameters(skip, "skip")
        skip_logging = backend_options.get("skip_logging")
        self.skip_logging: bool | None = (
            None if skip_logging is None else check_bool(skip_logging, "skip_logging")
        )
        # Options of the "terraform" output format.
        self.terraform = TerraformOptions.from_backend_options(backend_options)

    @staticmethod
    def _int_option(options: dict[str, Any], name: str, default: int) -> int:
        # Options from sigma-cli (-O name=value) arrive as strings.
        value = options.get(name, default)
        try:
            return int(value)
        except (TypeError, ValueError):
            raise SigmaFeatureNotSupportedByBackendError(
                f"{name} must be a whole number, not {value!r}."
            ) from None

    # ── Fields ────────────────────────────────────────────────────────────────

    def resolve_field(self, field: str | None) -> tuple[str, str]:
        """Return the Rules language spelling of a field and its type.

        Raises an error for names that are not Cloudflare fields, which usually
        means the rule needs a processing pipeline mapping its fields.
        """
        if field is None:
            raise SigmaFeatureNotSupportedByBackendError(
                "Values not bound to a field are only supported as keywords."
            )
        w3c = _W3C_HEADER_RE.match(field)
        if w3c:
            return f'http.request.headers["{w3c.group("header").lower()}"]', ARRAY

        match = _FIELD_RE.match(field)
        if not match or match.group("name") not in ALL_FIELDS:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Field '{field}' is not a Cloudflare Rules language field. Map it with a"
                " processing pipeline (e.g. to http.request.uri.path or"
                ' http.request.headers["x-custom"]).'
            )
        name, key, index = match.group("name", "key", "index")
        data_type = ALL_FIELDS[name]
        if key is not None:
            if name not in ARRAY_MAPS:
                problem = (
                    "lookups in maps of this type aren't supported"
                    if data_type.startswith("Map<")
                    else "it is not a map and can't be looked up by key"
                )
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Field '{name}' has type {data_type}: {problem}."
                )
            if name in LOWERCASE_KEY_MAPS:
                key = key.lower()
            return f'{name}["{key}"]', ARRAY
        if index is not None:
            if name not in ARRAY_FIELDS:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Field '{name}' ({data_type}) is not an array of strings and can't be indexed."
                )
            # Indexed array element, e.g. http.request.headers.names[0].
            return f"{name}[{index}]", STRING
        if name in ARRAY_FIELDS:
            return name, ARRAY
        if name in INTEGER_FIELDS:
            return name, INTEGER
        if name in IP_FIELDS:
            return name, IP
        if name in BOOLEAN_FIELDS:
            return name, BOOLEAN
        if name in STRING_FIELDS:
            return name, STRING
        if name in ARRAY_MAPS:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Field '{name}' is a map: look up a key, e.g. {name}[\"key\"]."
            )
        raise SigmaFeatureNotSupportedByBackendError(
            f"Field '{name}' has type {data_type}, which this backend doesn't support."
        )

    @staticmethod
    def _lhs(field: str, kind: str, func: str | None = None) -> str:
        """Left-hand side of a comparison, optionally wrapped in a function.

        Array elements are unpacked: ``lower(f[*])[*]``, to be used in ``any()``.
        """
        if kind == ARRAY:
            return f"{func}({field}[*])[*]" if func else f"{field}[*]"
        return f"{func}({field})" if func else field

    @staticmethod
    def _wrap(expr: str, kind: str) -> str:
        return f"any({expr})" if kind == ARRAY else expr

    # ── Strings ───────────────────────────────────────────────────────────────

    @staticmethod
    def _plain(value: SigmaString) -> str | None:
        """The value as plain text, or None if it contains wildcards."""
        return None if value.contains_special() else plain_text(value)

    def _string_condition(self, field: str | None, value: SigmaString, cased: bool) -> str:
        name, kind = self.resolve_field(field)
        if kind in (INTEGER, IP, BOOLEAN):
            if value.contains_special():
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Field '{name}' is typed ({kind}): wildcards can't be used on it."
                )
            return self._typed_condition(name, kind, plain_text(value), value)

        value = collapse_wildcards(value)
        # Strip leading/trailing "*" to detect contains/startswith/endswith.
        starts = value.startswith(SpecialChars.WILDCARD_MULTI)
        ends = value.endswith(SpecialChars.WILDCARD_MULTI) and len(value) > 1
        inner = value[1 if starts else 0 : len(value) - (1 if ends else 0)]
        plain = self._plain(inner)

        lhs_lower = self._lhs(name, kind, None if cased else "lower")
        literal = (lambda s: quote(s)) if cased else (lambda s: quote(ascii_lower(s)))

        if plain is not None and plain != "":
            if starts and ends:
                expr = f"{lhs_lower} contains {literal(plain)}"
            elif not starts and not ends:
                expr = f"{lhs_lower} eq {literal(plain)}"
            elif kind == STRING:
                func = "starts_with" if ends else "ends_with"
                expr = f"{func}({lhs_lower}, {literal(plain)})"
            else:
                expr = self._wildcard(name, kind, value, cased)
        elif plain == "":
            # "" is an empty value, "*" any value.
            expr = (
                f'{self._lhs(name, kind)} wildcard "*"'
                if starts or ends
                else f'{self._lhs(name, kind)} eq ""'
            )
        elif any(part is SpecialChars.WILDCARD_SINGLE for part in value.s):
            expr = self._regex_from_string(name, kind, value, cased)
        else:
            expr = self._wildcard(name, kind, value, cased)
        return self._wrap(expr, kind)

    def _wildcard(self, name: str, kind: str, value: SigmaString, cased: bool) -> str:
        """``wildcard`` (case-insensitive) or ``strict wildcard`` match on the whole value."""
        pattern = []
        for part in value.s:
            if part is SpecialChars.WILDCARD_MULTI:
                pattern.append("*")
            elif isinstance(part, str):
                pattern.append(part.replace("\\", "\\\\").replace("*", "\\*"))
            else:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Value part {part!r} is not supported by the Cloudflare backend."
                )
        op = "strict wildcard" if cased else "wildcard"
        return f"{self._lhs(name, kind)} {op} {quote(''.join(pattern))}"

    def _regex_from_string(self, name: str, kind: str, value: SigmaString, cased: bool) -> str:
        """Fallback for ``?`` wildcards, which ``wildcard`` does not support."""
        regex = str(value.to_regex().regexp)
        prefix = "" if cased else "(?i)"
        return f"{self._lhs(name, kind)} matches {quote_regex(prefix + '^' + regex + '$')}"

    def _typed_condition(self, name: str, kind: str, raw: str, original: Any) -> str:
        """Equality on an Integer, IP or Boolean field."""
        raw = raw.strip()
        if kind == INTEGER:
            if not re.fullmatch(r"-?\d+", raw):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Field '{name}' is an Integer, '{original}' is not a whole number."
                )
            return f"{name} eq {int(raw)}"
        if kind == IP:
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError as err:
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Field '{name}' is an IP address, '{original}' is not an IP address or CIDR."
                ) from err
            if "/" not in raw:
                return f"{name} eq {network.network_address}"
            return f"{name} in {{{network}}}"
        # Boolean
        lowered = raw.lower()
        if lowered in ("true", "1", "yes"):
            return name
        if lowered in ("false", "0", "no"):
            return f"not {name}"
        raise SigmaFeatureNotSupportedByBackendError(
            f"Field '{name}' is a Boolean, '{original}' is not true or false."
        )

    @staticmethod
    def _ip_literal(raw: str) -> str:
        """An address as written, or a CIDR range normalised to its network."""
        network = ipaddress.ip_network(raw, strict=False)
        return str(network) if "/" in raw else str(network.network_address)

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        return self._string_condition(cond.field, cond.value, cased=False)

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        return self._string_condition(cond.field, cond.value, cased=True)

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        """Keywords: search the configured keyword field (default: the full URI)."""
        value = cond.value
        # Keywords match anywhere in the event, so they are "contains" matches.
        if not value.startswith(SpecialChars.WILDCARD_MULTI):
            value = SpecialChars.WILDCARD_MULTI + value
        if not value.endswith(SpecialChars.WILDCARD_MULTI):
            value = value + SpecialChars.WILDCARD_MULTI
        return self._string_condition(
            self.keyword_field, value, cased=isinstance(cond.value, SigmaCasedString)
        )

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        value = SigmaString("*" + str(cond.value) + "*")
        return self._string_condition(self.keyword_field, value, cased=False)

    # ── Numbers, booleans, IPs ────────────────────────────────────────────────

    def convert_condition_field_eq_val_num(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        name, kind = self.resolve_field(cond.field)
        if kind == INTEGER:
            return self._typed_condition(name, kind, str(cond.value), cond.value)
        if kind in (IP, BOOLEAN):
            return self._typed_condition(name, kind, str(cond.value), cond.value)
        # Numbers on string fields (e.g. a query parameter) are compared as text.
        return self._string_condition(cond.field, SigmaString(str(cond.value)), cased=False)

    def convert_condition_field_eq_val_bool(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        name, kind = self.resolve_field(cond.field)
        if kind != BOOLEAN:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Field '{name}' is not a Boolean field and can't be compared to {cond.value}."
            )
        return name if cond.value.boolean else f"not {name}"

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        name, kind = self.resolve_field(cond.field)
        if kind != IP:
            raise SigmaFeatureNotSupportedByBackendError(
                f"The cidr modifier needs an IP field such as ip.src, not '{name}'."
            )
        return f"{name} in {{{cond.value.network}}}"

    def convert_condition_field_compare_op_val(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        name, kind = self.resolve_field(cond.field)
        if kind != INTEGER:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Comparison operators need an Integer field, '{name}' is not one."
            )
        value: SigmaCompareExpression = cond.value
        number = str(value.number)
        if not re.fullmatch(r"-?\d+", number):
            raise SigmaFeatureNotSupportedByBackendError(
                f"Field '{name}' is an Integer, '{number}' is not a whole number."
            )
        op = self.compare_operators.get(value.op, "ne")  # NEQ
        return f"{name} {op} {number}"

    # ── Regular expressions ───────────────────────────────────────────────────

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        name, kind = self.resolve_field(cond.field)
        if kind not in (STRING, ARRAY):
            raise SigmaFeatureNotSupportedByBackendError(
                f"Regular expressions need a String field, '{name}' is not one."
            )
        regex: SigmaRegularExpression = cond.value
        unsupported = unsupported_regex_feature(str(regex.regexp))
        if unsupported:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Cloudflare's regular expressions (Rust regex syntax) don't support {unsupported}."
            )
        flags = "".join(sorted(self.re_flags[f] for f in regex.flags))
        pattern = (f"(?{flags})" if flags else "") + str(regex.regexp)
        return self._wrap(f"{self._lhs(name, kind)} matches {quote_regex(pattern)}", kind)

    convert_condition_field_eq_val_re_contains = convert_condition_field_eq_val_re

    def convert_condition_val_re(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        return self.convert_condition_field_eq_val_re(
            ConditionFieldEqualsValueExpression(self.keyword_field, cond.value), state
        )

    # ── Null / exists / field references ──────────────────────────────────────

    def convert_condition_field_eq_val_null(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        name, kind = self.resolve_field(cond.field)
        if kind == ARRAY:
            # No values for this header/argument/cookie.
            return f"len({name}) eq 0"
        if kind == STRING:
            return f'{name} eq ""'
        raise SigmaFeatureNotSupportedByBackendError(
            f"Field '{name}' always has a value, null can't be matched."
        )

    def convert_condition_field_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        name, kind = self.resolve_field(cond.field)
        if kind == ARRAY:
            return f"len({name}) gt 0"
        if kind == STRING:
            return f'{name} ne ""'
        raise SigmaFeatureNotSupportedByBackendError(
            f"Field '{name}' always exists, the exists modifier can't be applied."
        )

    def convert_condition_field_not_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        return self.convert_condition_field_eq_val_null(cond, state)

    def convert_condition_field_eq_field(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str | DeferredQueryExpression:
        raise SigmaFeatureNotSupportedByBackendError(
            "Comparing two fields (fieldref modifier) is not supported by the Cloudflare backend."
        )

    # ── In-lists ──────────────────────────────────────────────────────────────

    def decide_convert_condition_as_in_expression(
        self, cond: ConditionOR | ConditionAND, state: ConversionState
    ) -> bool:
        if not super().decide_convert_condition_as_in_expression(cond, state):
            return False
        args = cond.args
        name, kind = self.resolve_field(args[0].field)
        if kind == ARRAY or kind == BOOLEAN:
            return False
        values = [arg.value for arg in args]
        if kind == STRING:
            # One casing for the whole list, and no empty strings (eq "" is clearer).
            cased = {isinstance(v, SigmaCasedString) for v in values}
            return len(cased) == 1 and all(plain_text(v) != "" for v in values)
        if kind == INTEGER:
            return all(re.fullmatch(r"-?\d+", plain_text(v).strip()) for v in values)
        try:  # IP
            for v in values:
                ipaddress.ip_network(plain_text(v).strip(), strict=False)
        except ValueError:
            return False
        return True

    def convert_condition_group(self, cond: Any, state: ConversionState) -> Any:
        # An in-list is a single comparison: no parentheses needed.
        if isinstance(cond, (ConditionOR, ConditionAND)) and (
            self.decide_convert_condition_as_in_expression(cond, state)
        ):
            return self.convert_condition(cond, state)
        return super().convert_condition_group(cond, state)

    def convert_condition_as_in_expression(
        self, cond: ConditionOR | ConditionAND, state: ConversionState
    ) -> str | DeferredQueryExpression:
        name, kind = self.resolve_field(cond.args[0].field)
        values = [arg.value for arg in cond.args]
        if kind == INTEGER:
            items = [str(int(plain_text(v).strip())) for v in values]
            lhs = name
        elif kind == IP:
            items = [self._ip_literal(plain_text(v).strip()) for v in values]
            lhs = name
        else:
            cased = isinstance(values[0], SigmaCasedString)
            items = [quote(plain_text(v) if cased else ascii_lower(plain_text(v))) for v in values]
            lhs = name if cased else f"lower({name})"
        return f"{lhs} in {{{' '.join(items)}}}"

    # ── Output ────────────────────────────────────────────────────────────────

    def finalize_query(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
        query: Any,
        index: int,
        state: ConversionState,
        output_format: str,
    ) -> Any:
        if isinstance(query, str):
            self.check_expression_length(query, rule)
            self.check_regex_count(query, rule)
        return super().finalize_query(rule, query, index, state, output_format)

    def check_expression_length(
        self, expression: str, rule: SigmaRule | SigmaCorrelationRule | None = None
    ) -> None:
        """Fail on expressions Cloudflare would reject as too long.

        Counted in UTF-8 bytes, which is never less than the character count,
        so the check holds whichever unit Cloudflare counts in.
        """
        if self.max_expression_length <= 0:
            return
        length = len(expression.encode("utf-8"))
        if length > self.max_expression_length:
            raise SigmaFeatureNotSupportedByBackendError(
                f"The expression is {length} characters long; Cloudflare allows at most"
                f" {self.max_expression_length}. Split the rule into several rules, or set"
                " the max_expression_length option if your plan allows longer expressions.",
                source=getattr(rule, "source", None),
            )

    def check_regex_count(
        self, expression: str, rule: SigmaRule | SigmaCorrelationRule | None = None
    ) -> None:
        """Fail on expressions with more regular expressions than Cloudflare allows."""
        if self.max_regexes <= 0:
            return
        count = count_regexes(expression)
        if count > self.max_regexes:
            raise SigmaFeatureNotSupportedByBackendError(
                f"The expression uses {count} regular expressions; Cloudflare allows at most"
                f" {self.max_regexes} per rule. Split the rule into several rules, or replace"
                " regular expressions with contains, wildcard, starts_with or ends_with.",
                source=getattr(rule, "source", None),
            )

    @staticmethod
    def rule_description(rule: SigmaRule | SigmaCorrelationRule) -> str:
        return (rule.title or str(rule.id or "Sigma rule"))[:500]

    def rule_action_for(self, rule: SigmaRule | SigmaCorrelationRule) -> str:
        """The rule's own action (its cloudflare_action attribute), else rule_action."""
        action = (getattr(rule, "custom_attributes", None) or {}).get(ACTION_ATTRIBUTE)
        if action is None:
            return self.rule_action
        return check_action(action, ACTION_ATTRIBUTE, source=getattr(rule, "source", None))

    def custom_rule(
        self, rule: SigmaRule | SigmaCorrelationRule, query: str, index: int
    ) -> dict[str, Any]:
        """A custom rule for the Rulesets API: action, description, enabled, expression, ref,
        and for skip rules action_parameters and logging.

        The ref is the Sigma rule's id, or its title if it has none, so the rule
        keeps its identity in Cloudflare when it is edited.
        """
        source = getattr(rule, "source", None)
        attributes = getattr(rule, "custom_attributes", None) or {}
        action = self.rule_action_for(rule)
        base = str(rule.id) if rule.id else slug(rule.title or "") or "sigma_rule"
        custom_rule: dict[str, Any] = {"action": action}

        skip = attributes.get(SKIP_ATTRIBUTE)
        skip_logging = attributes.get(SKIP_LOGGING_ATTRIBUTE)
        if action == "skip":
            parameters = (
                self.skip if skip is None else skip_parameters(skip, SKIP_ATTRIBUTE, source)
            )
            if parameters is None:
                raise SigmaFeatureNotSupportedByBackendError(
                    "Skip rules need to say what to skip: set the cloudflare_skip attribute"
                    " (or the skip option) to any of " + ", ".join(SKIP_TARGETS) + ".",
                    source=source,
                )
            custom_rule["action_parameters"] = parameters
            logging = (
                self.skip_logging
                if skip_logging is None
                else check_bool(skip_logging, SKIP_LOGGING_ATTRIBUTE, source)
            )
        elif skip is not None or skip_logging is not None:
            name = SKIP_ATTRIBUTE if skip is not None else SKIP_LOGGING_ATTRIBUTE
            raise SigmaFeatureNotSupportedByBackendError(
                f"{name} only applies to skip rules, and this rule's action is {action}.",
                source=source,
            )
        else:
            logging = None

        custom_rule |= {
            "description": self.rule_description(rule),
            "enabled": True,
            "expression": query,
        }
        if logging is not None:
            custom_rule["logging"] = {"enabled": logging}
        custom_rule["ref"] = base if index == 0 else f"{base}_{index + 1}"
        return custom_rule

    def finalize_query_terraform(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
        query: str,
        index: int,
        state: ConversionState,
    ) -> dict[str, Any]:
        custom_rule = self.custom_rule(rule, query, index)
        if "phase" in custom_rule.get("action_parameters", {}):
            raise SigmaFeatureNotSupportedByBackendError(
                "The Cloudflare Terraform provider can't skip the remaining rules of the phase"
                " (phase); skip the remaining rules of the ruleset (ruleset) instead, or use"
                " the rule output format.",
                source=getattr(rule, "source", None),
            )
        return custom_rule

    def finalize_output_terraform(self, queries: list[dict[str, Any]]) -> str:
        return render_terraform(skip_rules_first(queries), self.terraform)

    def finalize_query_rule(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
        query: str,
        index: int,
        state: ConversionState,
    ) -> dict[str, Any]:
        return self.custom_rule(rule, query, index)

    def finalize_output_rule(self, queries: list[dict[str, Any]]) -> str:
        rules = unique_refs(skip_rules_first(queries))
        return "\n".join(json.dumps(q, indent=2) for q in rules)


# ── Terraform ─────────────────────────────────────────────────────────────────

_HCL_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
# A reference such as var.cloudflare_zone_id or cloudflare_zone.example.id.
_HCL_REFERENCE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*|\[\d+\])+$")
_ZONE_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def hcl_string(value: str) -> str:
    """A quoted HCL string literal; ``${`` and ``%{`` are escaped, not templates."""
    out = []
    for i, char in enumerate(value):
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\u{ord(char):04x}")
        elif char in "$%" and value[i + 1 : i + 2] == "{":
            out.append(char + char)
        else:
            out.append(char)
    return '"' + "".join(out) + '"'


def check_action(value: Any, option: str, source: Any = None) -> str:
    """A custom rule action, or an error naming the allowed ones."""
    action = str(value).strip().lower()
    if action not in CUSTOM_RULE_ACTIONS:
        raise SigmaFeatureNotSupportedByBackendError(
            f"{option} must be one of {', '.join(CUSTOM_RULE_ACTIONS)}, not {value!r}.",
            source=source,
        )
    return action


def check_bool(value: Any, option: str, source: Any = None) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("true", "yes", "1"):
        return True
    if text in ("false", "no", "0"):
        return False
    raise SigmaFeatureNotSupportedByBackendError(
        f"{option} must be true or false, not {value!r}.", source=source
    )


def skip_parameters(value: Any, option: str, source: Any = None) -> dict[str, Any]:
    """The action_parameters of a skip rule, from a list of what to skip.

    Takes a list, or a comma-separated string (as sigma-cli's -O passes it).
    """
    items = value.split(",") if isinstance(value, str) else value
    if not isinstance(items, (list, tuple)):
        items = [items]
    canonical = {target.lower(): target for target in SKIP_TARGETS}
    targets = set()
    for item in items:
        target = canonical.get(str(item).strip().lower())
        if target is None:
            raise SigmaFeatureNotSupportedByBackendError(
                f"{option}: can't skip {item!r}; choose from {', '.join(SKIP_TARGETS)}.",
                source=source,
            )
        targets.add(target)
    if not targets:
        raise SigmaFeatureNotSupportedByBackendError(
            f"{option} is empty; choose from {', '.join(SKIP_TARGETS)}.", source=source
        )
    if {"ruleset", "phase"} <= targets:
        raise SigmaFeatureNotSupportedByBackendError(
            f"{option}: choose either ruleset (the remaining rules of the ruleset) or phase"
            " (the remaining rules of the phase), not both.",
            source=source,
        )
    parameters: dict[str, Any] = {}
    if "ruleset" in targets:
        parameters["ruleset"] = "current"
    if "phase" in targets:
        parameters["phase"] = "current"
    if phases := [p for p in SKIP_PHASES if p in targets]:
        parameters["phases"] = phases
    if products := [p for p in SKIP_PRODUCTS if p in targets]:
        parameters["products"] = products
    return parameters


def skip_rules_first(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Skip rules only affect the rules after them, so they go first (order kept)."""
    return sorted(rules, key=lambda rule: rule["action"] != "skip")


def unique_refs(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Copies of the rules with refs made unique, as Cloudflare requires in a ruleset."""
    seen: dict[str, int] = {}
    out = []
    for rule in rules:
        ref = rule["ref"]
        seen[ref] = seen.get(ref, 0) + 1
        out.append({**rule, "ref": ref if seen[ref] == 1 else f"{ref}_{seen[ref]}"})
    return out


def hcl_value(value: Any) -> str:
    """An HCL literal for a string, a Boolean or a list of strings."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(hcl_string(item) for item in value) + "]"
    return hcl_string(value)


def slug(text: str) -> str:
    """A rule ref from a title: lower-case letters, digits and underscores."""
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:100]


class TerraformOptions:
    """Backend options of the ``terraform`` output format."""

    def __init__(
        self,
        provider: str = "5",
        zone_id: str = "var.cloudflare_zone_id",
        resource_name: str = "sigma_custom_rules",
        ruleset_name: str = "Custom rules converted from Sigma",
        declare_variable: str | bool = True,
    ):
        provider = str(provider).lower().removeprefix("v").split(".")[0]
        if provider not in ("4", "5"):
            raise SigmaFeatureNotSupportedByBackendError(
                f"terraform_provider must be 4 or 5 (the Cloudflare provider's major"
                f" version), not {provider!r}."
            )
        if _ZONE_ID_RE.match(zone_id):
            zone = hcl_string(zone_id)
        elif _HCL_REFERENCE_RE.match(zone_id):
            zone = zone_id
        else:
            raise SigmaFeatureNotSupportedByBackendError(
                "terraform_zone_id must be a zone ID (32 hex digits) or a Terraform reference"
                f" such as var.cloudflare_zone_id, not {zone_id!r}."
            )
        if not _HCL_IDENTIFIER_RE.match(resource_name):
            raise SigmaFeatureNotSupportedByBackendError(
                f"terraform_resource_name must be a Terraform name, not {resource_name!r}."
            )
        if isinstance(declare_variable, str):
            if declare_variable.lower() not in ("true", "false", "yes", "no", "1", "0"):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"terraform_declare_variable must be true or false, not {declare_variable!r}."
                )
            declare_variable = declare_variable.lower() in ("true", "yes", "1")
        # Declare the variable the zone ID comes from, so the output is a complete file.
        self.variable = (
            zone.removeprefix("var.")
            if declare_variable and re.match(r"^var\.[A-Za-z_][A-Za-z0-9_-]*$", zone)
            else None
        )
        self.provider = int(provider)
        self.zone_id = zone
        self.resource_name = resource_name
        self.ruleset_name = ruleset_name

    @classmethod
    def from_backend_options(cls, options: dict[str, Any]) -> TerraformOptions:
        names = {
            "terraform_provider": "provider",
            "terraform_zone_id": "zone_id",
            "terraform_resource_name": "resource_name",
            "terraform_ruleset_name": "ruleset_name",
            "terraform_declare_variable": "declare_variable",
        }
        return cls(**{names[k]: str(v) for k, v in options.items() if k in names})


def _attributes(pairs: list[tuple[str, str]], indent: str) -> list[str]:
    """``key = value`` lines, aligned the way ``terraform fmt`` aligns them."""
    width = max(len(key) for key, _ in pairs)
    return [f"{indent}{key.ljust(width)} = {value}" for key, value in pairs]


def render_terraform(rules: list[dict[str, Any]], options: TerraformOptions) -> str:
    """A ``cloudflare_ruleset`` resource holding the zone's custom rules.

    Rule refs are made unique: Cloudflare requires it within a ruleset.
    """
    rule_attributes = []
    rule_blocks = []
    for rule in unique_refs(rules):
        rule_attributes.append(
            [
                ("ref", hcl_string(rule["ref"])),
                ("description", hcl_string(rule["description"])),
                ("expression", hcl_string(rule["expression"])),
                ("action", hcl_string(rule["action"])),
                ("enabled", "true" if rule["enabled"] else "false"),
            ]
        )
        # Nested objects (provider 5) or blocks (provider 4) of skip rules.
        blocks = []
        if parameters := rule.get("action_parameters"):
            blocks.append(
                (
                    "action_parameters",
                    [(key, hcl_value(value)) for key, value in parameters.items()],
                )
            )
        if "logging" in rule:
            blocks.append(("logging", [("enabled", hcl_value(rule["logging"]["enabled"]))]))
        rule_blocks.append(blocks)

    lines = []
    if options.variable:
        lines += [
            f"variable {hcl_string(options.variable)} {{",
            '  description = "ID of the Cloudflare zone the custom rules apply to"',
            "  type        = string",
            "}",
            "",
        ]
    lines.append(f'resource "cloudflare_ruleset" {hcl_string(options.resource_name)} {{')
    lines += _attributes(
        [
            ("zone_id", options.zone_id),
            ("name", hcl_string(options.ruleset_name)),
            ("description", hcl_string("Converted from Sigma rules by pySigma-backend-cloudflare")),
            ("kind", '"zone"'),
            ("phase", '"http_request_firewall_custom"'),
        ],
        "  ",
    )
    if options.provider >= 5:
        lines.append("")
        if not rule_attributes:
            lines.append("  rules = []")
        else:
            lines.append("  rules = [")
            for attributes, blocks in zip(rule_attributes, rule_blocks, strict=True):
                lines.append("    {")
                lines += _attributes(attributes, "      ")
                for name, block in blocks:
                    lines.append("")
                    lines.append(f"      {name} = {{")
                    lines += _attributes(block, "        ")
                    lines.append("      }")
                lines.append("    },")
            lines.append("  ]")
    else:
        for attributes, blocks in zip(rule_attributes, rule_blocks, strict=True):
            lines.append("")
            lines.append("  rules {")
            lines += _attributes(attributes, "    ")
            for name, block in blocks:
                lines.append("")
                lines.append(f"    {name} {{")
                lines += _attributes(block, "      ")
                lines.append("    }")
            lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"
