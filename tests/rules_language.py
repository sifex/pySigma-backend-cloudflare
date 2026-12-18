"""A parser and type checker for the Cloudflare Rules language, for tests.

It covers the part of the language the backend emits, with the lexing rules of
Cloudflare's open-source engine (wirefilter): string literals only allow the
escapes ``\\"``, ``\\\\``, ``\\xHH`` and octal ``\\ooo``; regex literals keep
backslashes as written; ``in`` lists are whitespace-separated.

``check(expr)`` parses and type-checks an expression and returns its AST.
``to_wirefilter_06(ast)`` renders it in the dialect of wirefilter-engine 0.6.1
(no functions, arrays or maps) so Cloudflare's own lexer and regex compiler can
check the literals, lists and boolean structure (see ``tests/wirefilter``).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

# ── Types ─────────────────────────────────────────────────────────────────────

STRING, INT, IP, BOOL = "String", "Int", "Ip", "Bool"


@dataclass(frozen=True)
class Array:
    of: str

    def __str__(self) -> str:
        return f"Array<{self.of}>"


@dataclass(frozen=True)
class Map:
    of: object

    def __str__(self) -> str:
        return f"Map<{self.of}>"


ARRAY_STRING = Array(STRING)
MAP_ARRAY_STRING = Map(ARRAY_STRING)

# Field schema, after Cloudflare's fields reference. Not exhaustive: the fields
# the backend knows about, plus common ones rules may name directly.
FIELDS: dict[str, object] = {
    **{
        name: STRING
        for name in [
            "http.host",
            "http.cookie",
            "http.referer",
            "http.user_agent",
            "http.x_forwarded_for",
            "http.request.uri",
            "http.request.uri.path",
            "http.request.uri.path.extension",
            "http.request.uri.query",
            "http.request.full_uri",
            "http.request.method",
            "http.request.version",
            "http.request.body.raw",
            "http.request.body.mime",
            "http.response.content_type.media_type",
            "raw.http.request.uri",
            "raw.http.request.uri.path",
            "raw.http.request.uri.query",
            "raw.http.request.full_uri",
            "ip.src.country",
            "ip.src.continent",
            "ip.src.city",
            "ip.src.region",
            "ip.geoip.country",
            "cf.ray_id",
            "cf.bot_management.ja3_hash",
            "cf.bot_management.ja4",
            "cf.tls_cipher",
            "cf.tls_version",
        ]
    },
    **{
        name: INT
        for name in [
            "http.response.code",
            "http.request.body.size",
            "http.request.timestamp.sec",
            "http.request.timestamp.msec",
            "ip.src.asnum",
            "ip.geoip.asnum",
            "cf.edge.server_port",
            "cf.threat_score",
            "cf.bot_management.score",
            "cf.waf.score",
            "cf.waf.score.sqli",
            "cf.waf.score.xss",
            "cf.waf.score.rce",
            "cf.waf.content_scan.num_obj",
            "cf.waf.content_scan.num_malicious_obj",
            "tcp.dstport",
            "tcp.srcport",
            "udp.dstport",
            "udp.srcport",
        ]
    },
    **{name: IP for name in ["ip.src", "ip.dst", "cf.edge.server_ip"]},
    **{
        name: BOOL
        for name in [
            "ssl",
            "cf.client.bot",
            "cf.bot_management.verified_bot",
            "cf.bot_management.static_resource",
            "cf.bot_management.js_detection.passed",
            "cf.tls_client_auth.cert_presented",
            "cf.tls_client_auth.cert_verified",
            "cf.waf.credential_check.password_leaked",
            "cf.waf.credential_check.username_and_password_leaked",
            "cf.waf.content_scan.has_obj",
            "cf.waf.content_scan.has_malicious_obj",
            "http.request.body.truncated",
            "http.request.headers.truncated",
        ]
    },
    **{
        name: ARRAY_STRING
        for name in [
            "http.request.headers.names",
            "http.request.headers.values",
            "http.request.uri.args.names",
            "http.request.uri.args.values",
            "raw.http.request.uri.args.names",
            "raw.http.request.uri.args.values",
            "http.request.body.form.names",
            "http.request.body.form.values",
            "http.request.accepted_languages",
            "http.response.headers.names",
            "http.response.headers.values",
        ]
    },
    **{
        name: MAP_ARRAY_STRING
        for name in [
            "http.request.headers",
            "http.request.uri.args",
            "raw.http.request.uri.args",
            "http.request.cookies",
            "http.request.body.form",
            "http.response.headers",
        ]
    },
}

# Operators valid for each left-hand type, and the literal they take.
STRING_OPS = {"eq", "ne", "contains", "matches", "wildcard", "strict wildcard", "in"}
INT_OPS = {"eq", "ne", "lt", "le", "gt", "ge", "in"}
IP_OPS = {"eq", "ne", "in"}
OP_ALIASES = {
    "==": "eq",
    "!=": "ne",
    "<": "lt",
    "<=": "le",
    ">": "gt",
    ">=": "ge",
    "~": "matches",
}


class RulesLanguageError(ValueError):
    def __init__(self, message: str, expr: str, pos: int):
        pointer = f"\n  {expr}\n  {' ' * pos}^"
        super().__init__(f"{message} at {pos}:{pointer}")
        self.pos = pos


# ── AST ───────────────────────────────────────────────────────────────────────


@dataclass
class Node:
    pass


@dataclass
class FieldRef(Node):
    name: str
    key: str | None = None  # map lookup ["key"]
    index: int | None = None  # array element [0]
    unpack: bool = False  # [*]


@dataclass
class Call(Node):
    func: str
    args: list[Node]
    unpack: bool = False  # f(...)[*]


@dataclass
class Compare(Node):
    lhs: Node
    op: str
    rhs: object  # str for strings/regex/ints/ips, list for "in"
    rhs_kind: str  # "string", "regex", "int", "ip", "list"


@dataclass
class BoolValue(Node):
    """A Bool-typed left-hand side used as a condition (field or function)."""

    value: Node


@dataclass
class Not(Node):
    arg: Node


@dataclass
class Logical(Node):
    op: str  # and, or, xor
    args: list[Node] = field(default_factory=list)


@dataclass
class Group(Node):
    expr: Node


# ── Parser ────────────────────────────────────────────────────────────────────

_IDENT = re.compile(r"[a-z_][a-z0-9_]*(?:\.[a-z0-9_]+)*")
_WORD_OPS = [
    "strict wildcard",
    "contains",
    "wildcard",
    "matches",
    "eq",
    "ne",
    "lt",
    "le",
    "gt",
    "ge",
    "in",
]
_SYMBOL_OPS = ["==", "!=", "<=", ">=", "<", ">", "~"]
FUNCTIONS = {"lower", "upper", "len", "any", "all", "starts_with", "ends_with", "url_decode"}


def unescape_string(raw: str, expr: str, pos: int) -> str:
    """Decode the body of a double-quoted string literal like wirefilter does."""
    out = []
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == "\\":
            i += 1
            if i >= len(raw):
                raise RulesLanguageError("unterminated escape", expr, pos + i)
            e = raw[i]
            if e in '"\\':
                out.append(e)
            elif e == "x":
                h = raw[i + 1 : i + 3]
                if not re.fullmatch(r"[0-9a-fA-F]{2}", h):
                    raise RulesLanguageError(f"invalid \\x escape {h!r}", expr, pos + i)
                out.append(chr(int(h, 16)))
                i += 2
            elif e in "01234567":
                o = raw[i : i + 3]
                if not re.fullmatch(r"[0-7]{3}", o):
                    raise RulesLanguageError(f"invalid octal escape {o!r}", expr, pos + i)
                out.append(chr(int(o, 8)))
                i += 2
            else:
                raise RulesLanguageError(f"invalid character escape \\{e}", expr, pos + i)
        elif ord(c) < 0x20:
            raise RulesLanguageError("unescaped control character in string", expr, pos + i)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def check_wildcard_pattern(pattern: str, expr: str, pos: int) -> None:
    """A wildcard pattern may only escape ``*`` and ``\\``."""
    i = 0
    while i < len(pattern):
        if pattern[i] == "\\":
            if i + 1 >= len(pattern) or pattern[i + 1] not in "*\\":
                raise RulesLanguageError("invalid escape in wildcard pattern", expr, pos)
            i += 2
        else:
            i += 1


_UNSUPPORTED_REGEX = re.compile(r"\(\?<?[=!]|\\[1-9]|\\k<|\(\?P=|\(\?\(")


def check_regex(regex: str, expr: str, pos: int) -> None:
    """Rust's regex crate has no lookaround and no backreferences."""
    # Scan outside escapes: "\\(?=" is a literal backslash then a lookahead.
    i = 0
    while i < len(regex):
        if regex[i] == "\\":
            if _UNSUPPORTED_REGEX.match(regex, i):
                raise RulesLanguageError("backreferences are not supported", expr, pos + i)
            i += 2
            continue
        if _UNSUPPORTED_REGEX.match(regex, i):
            raise RulesLanguageError("lookaround is not supported", expr, pos + i)
        i += 1


class Parser:
    def __init__(self, expr: str):
        self.s = expr
        self.i = 0

    # helpers
    def error(self, message: str) -> RulesLanguageError:
        return RulesLanguageError(message, self.s, self.i)

    def ws(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t\r\n":
            self.i += 1

    def peek_word(self, word: str) -> bool:
        self.ws()
        end = self.i + len(word)
        if self.s.startswith(word, self.i) and (
            end >= len(self.s) or not (self.s[end].isalnum() or self.s[end] in "._")
        ):
            return True
        return False

    def eat_word(self, *words: str) -> str | None:
        for w in words:
            if self.peek_word(w):
                self.i += len(w)
                return w
        return None

    def eat_symbol(self, *symbols: str) -> str | None:
        self.ws()
        for sym in symbols:
            if self.s.startswith(sym, self.i):
                self.i += len(sym)
                return sym
        return None

    def expect(self, symbol: str) -> None:
        if not self.eat_symbol(symbol):
            raise self.error(f"expected {symbol!r}")

    # grammar
    def parse(self) -> Node:
        node = self.or_expr()
        self.ws()
        if self.i != len(self.s):
            raise self.error("unexpected trailing input")
        return node

    def _logical(self, op: str, tokens: tuple[str, str], sub) -> Node:
        args = [sub()]
        while True:
            if self.eat_word(tokens[0]) or self.eat_symbol(tokens[1]):
                args.append(sub())
            else:
                break
        return args[0] if len(args) == 1 else Logical(op, args)

    def or_expr(self) -> Node:
        return self._logical("or", ("or", "||"), self.xor_expr)

    def xor_expr(self) -> Node:
        return self._logical("xor", ("xor", "^^"), self.and_expr)

    def and_expr(self) -> Node:
        return self._logical("and", ("and", "&&"), self.unary)

    def unary(self) -> Node:
        if self.eat_word("not") or self.eat_symbol("!"):
            return Not(self.unary())
        return self.primary()

    def primary(self) -> Node:
        if self.eat_symbol("("):
            node = self.or_expr()
            self.expect(")")
            return Group(node)
        start = self.i
        lhs = self.lhs()
        op = self.eat_word(*_WORD_OPS) or self.eat_symbol(*_SYMBOL_OPS)
        if op is None:
            return BoolValue(lhs)
        op = OP_ALIASES.get(op, op)
        self.ws()
        if op == "in":
            return Compare(lhs, op, self.in_list(), "list")
        if op == "matches":
            return Compare(lhs, op, self.regex_literal(), "regex")
        if self.s.startswith('"', self.i):
            return Compare(lhs, op, self.string_literal(), "string")
        m = re.compile(r"-?\d+(?![\w.:])").match(self.s, self.i)
        if m:
            self.i = m.end()
            return Compare(lhs, op, int(m.group()), "int")
        m = re.compile(r"[0-9a-fA-F:.]+").match(self.s, self.i)
        if m:
            self.i = m.end()
            return Compare(lhs, op, self.ip(m.group(), cidr=False), "ip")
        self.i = start
        raise self.error("expected a value after the operator")

    def lhs(self) -> Node:
        self.ws()
        m = _IDENT.match(self.s, self.i)
        if not m:
            raise self.error("expected a field or function")
        name = m.group()
        self.i = m.end()
        if name in FUNCTIONS and self.eat_symbol("("):
            args = [self.arg()]
            while self.eat_symbol(","):
                args.append(self.arg())
            self.expect(")")
            node: Node = Call(name, args)
            if self.eat_symbol("[*]"):
                node.unpack = True
            return node
        ref = FieldRef(name)
        self.ws()
        if self.s.startswith("[", self.i):
            if self.eat_symbol("[*]"):
                ref.unpack = True
            else:
                self.expect("[")
                self.ws()
                if self.s.startswith('"', self.i):
                    ref.key = self.string_literal()
                else:
                    m = re.compile(r"\d+").match(self.s, self.i)
                    if not m:
                        raise self.error("expected a key or index")
                    ref.index = int(m.group())
                    self.i = m.end()
                self.expect("]")
                if self.eat_symbol("[*]"):
                    ref.unpack = True
        return ref

    def arg(self) -> Node | str:
        self.ws()
        if self.s.startswith('"', self.i):
            return self.string_literal()
        return self.lhs_or_compare()

    def lhs_or_compare(self) -> Node:
        # any()/all() take a comparison on unpacked values.
        start = self.i
        lhs = self.lhs()
        save = self.i
        op = self.eat_word(*_WORD_OPS) or self.eat_symbol(*_SYMBOL_OPS)
        if op is None:
            self.i = save
            return lhs
        self.i = start
        return self.primary()

    def string_literal(self) -> str:
        self.ws()
        pos = self.i
        if not self.s.startswith('"', self.i):
            raise self.error("expected a string")
        j = self.i + 1
        while j < len(self.s):
            if self.s[j] == "\\":
                j += 2
                continue
            if self.s[j] == '"':
                break
            j += 1
        else:
            raise self.error("missing closing quote")
        raw = self.s[self.i + 1 : j]
        self.i = j + 1
        return unescape_string(raw, self.s, pos + 1)

    def regex_literal(self) -> str:
        """Regex literal: backslashes stay, \\" outside a class is a quote."""
        pos = self.i
        if not self.s.startswith('"', self.i):
            raise self.error("expected a regex string")
        out = []
        j = self.i + 1
        in_class = False
        while True:
            if j >= len(self.s):
                raise self.error("missing closing quote of regex")
            c = self.s[j]
            if c == "\\" and j + 1 < len(self.s):
                nxt = self.s[j + 1]
                out.append(nxt if (nxt == '"' and not in_class) else c + nxt)
                j += 2
                continue
            if c == '"' and not in_class:
                break
            if c == "[" and not in_class:
                in_class = True
            elif c == "]" and in_class:
                in_class = False
            out.append(c)
            j += 1
        self.i = j + 1
        regex = "".join(out)
        # Full syntax checking needs Rust's regex crate: the wirefilter checker.
        check_regex(regex, self.s, pos + 1)
        return regex

    def ip(self, text: str, cidr: bool) -> str:
        try:
            if "/" in text:
                if not cidr:
                    raise ValueError("CIDR only allowed in lists")
                ipaddress.ip_network(text, strict=False)
            else:
                ipaddress.ip_address(text)
        except ValueError as e:
            raise self.error(f"invalid IP address {text!r}: {e}") from None
        return text

    def in_list(self) -> list:
        self.expect("{")
        items: list = []
        while True:
            self.ws()
            if self.eat_symbol("}"):
                break
            if self.s.startswith('"', self.i):
                items.append(("string", self.string_literal()))
                continue
            m = re.compile(r"[^\s{}]+").match(self.s, self.i)
            if not m:
                raise self.error("unterminated list")
            tok = m.group()
            self.i = m.end()
            if re.fullmatch(r"-?\d+", tok):
                items.append(("int", int(tok)))
            else:
                items.append(("ip", self.ip(tok, cidr=True)))
        if not items:
            raise self.error("empty list")
        return items


# ── Type checking ─────────────────────────────────────────────────────────────


class TypeChecker:
    def __init__(self, expr: str):
        self.expr = expr

    def error(self, message: str) -> RulesLanguageError:
        return RulesLanguageError(message, self.expr, 0)

    def value_type(self, node: Node) -> tuple[object, bool]:
        """Type of a left-hand side, and whether it is unpacked ([*])."""
        if isinstance(node, FieldRef):
            if node.name not in FIELDS:
                raise self.error(f"unknown field {node.name}")
            ty = FIELDS[node.name]
            if node.key is not None:
                if not isinstance(ty, Map):
                    raise self.error(f"{node.name} is not a map")
                ty = ty.of
            if node.index is not None:
                if not isinstance(ty, Array):
                    raise self.error(f"{node.name} is not an array")
                ty = ty.of
            if node.unpack:
                if not isinstance(ty, Array):
                    raise self.error(f"{node.name} can't be unpacked with [*]")
                return ty.of, True
            return ty, False
        if isinstance(node, Call):
            return self.call_type(node)
        raise self.error(f"unexpected {type(node).__name__} as a value")

    def call_type(self, node: Call) -> tuple[object, bool]:
        f, args = node.func, node.args
        if f in ("lower", "upper", "url_decode"):
            if len(args) != 1:
                raise self.error(f"{f}() takes one argument")
            ty, unpacked = self.value_type(args[0])
            if ty != STRING:
                raise self.error(f"{f}() needs a String, got {ty}")
            result = ARRAY_STRING if unpacked else STRING
        elif f == "len":
            ty, unpacked = self.value_type(args[0])
            if unpacked or not (ty == STRING or isinstance(ty, Array)):
                raise self.error(f"len() needs a String or an Array, got {ty}")
            result = INT
        elif f in ("starts_with", "ends_with"):
            if len(args) != 2 or not isinstance(args[1], str):
                raise self.error(f"{f}() takes a field and a string literal")
            ty, unpacked = self.value_type(args[0])
            if ty != STRING or unpacked:
                raise self.error(f"{f}() needs a String, got {ty}")
            result = BOOL
        elif f in ("any", "all"):
            if len(args) != 1:
                raise self.error(f"{f}() takes one argument")
            if self.condition(args[0]) != "array":
                raise self.error(f"{f}() needs a comparison on unpacked values ([*])")
            result = BOOL
        else:
            raise self.error(f"unsupported function {f}()")
        if node.unpack:
            if not isinstance(result, Array):
                raise self.error(f"{f}() does not return an array")
            return result.of, True
        return result, False

    def condition(self, node: Node) -> str:
        """Check a condition; returns "bool", or "array" for Array<Bool>."""
        if isinstance(node, Group):
            return self.condition(node.expr)
        if isinstance(node, Not):
            if self.condition(node.arg) != "bool":
                raise self.error("not needs a Bool")
            return "bool"
        if isinstance(node, Logical):
            kinds = {self.condition(a) for a in node.args}
            if kinds != {"bool"}:
                raise self.error(f"{node.op} needs Bool operands")
            return "bool"
        if isinstance(node, BoolValue):
            ty, unpacked = self.value_type(node.value)
            if ty != BOOL:
                raise self.error(f"{ty} used as a condition")
            return "array" if unpacked else "bool"
        if isinstance(node, Compare):
            ty, unpacked = self.value_type(node.lhs)
            self.compare(ty, node)
            return "array" if unpacked else "bool"
        raise self.error(f"unexpected {type(node).__name__}")

    def compare(self, ty: object, node: Compare) -> None:
        op, kind, rhs = node.op, node.rhs_kind, node.rhs
        ops = {STRING: STRING_OPS, INT: INT_OPS, IP: IP_OPS}.get(ty)  # type: ignore[call-overload]
        if ops is None or op not in ops:
            raise self.error(f"operator {op} is not valid for {ty}")
        if op == "in":
            want = {STRING: "string", INT: "int", IP: "ip"}[ty]  # type: ignore[index]
            bad = [v for k, v in rhs if k != want]
            if bad:
                raise self.error(f"list for {ty} contains {bad!r}")
            return
        want = {STRING: "regex" if op == "matches" else "string", INT: "int", IP: "ip"}[ty]  # type: ignore[index]
        if kind != want:
            raise self.error(f"{ty} {op} needs a {want} literal, got {kind}")
        if op in ("wildcard", "strict wildcard"):
            check_wildcard_pattern(rhs, self.expr, 0)


def check(expr: str) -> Node:
    """Parse and type-check an expression; raises RulesLanguageError."""
    ast = Parser(expr).parse()
    if TypeChecker(expr).condition(ast) != "bool":
        raise RulesLanguageError("expression is not a Bool", expr, 0)
    return ast


# ── Rendering for wirefilter-engine 0.6.1 ─────────────────────────────────────

# Placeholder fields declared by tests/wirefilter (see main.rs).
_PLACEHOLDER = {STRING: "s", INT: "i", IP: "ip", BOOL: "b"}


def encode_string(value: str) -> str:
    out = []
    for c in value:
        if c in '"\\':
            out.append("\\" + c)
        elif ord(c) < 0x20 or ord(c) == 0x7F:
            out.append(f"\\x{ord(c):02x}")
        elif ord(c) > 0x7F:
            # wirefilter 0.6 strings are bytes: write UTF-8 as \xHH escapes.
            out.extend(f"\\x{b:02x}" for b in c.encode())
        else:
            out.append(c)
    return '"' + "".join(out) + '"'


def encode_regex(regex: str) -> str:
    return '"' + regex.replace('"', '\\"') + '"'


def to_wirefilter_06(node: Node) -> str:
    """Render a checked AST in the function-free dialect of wirefilter 0.6.1."""
    checker = TypeChecker("")

    def value(n: Node) -> str:
        ty, _ = checker.value_type(n)
        if isinstance(ty, Array):
            ty = ty.of
        return _PLACEHOLDER[ty]  # type: ignore[index]

    def render(n: Node) -> str:
        if isinstance(n, Group):
            return f"({render(n.expr)})"
        if isinstance(n, Not):
            return f"not {render(n.arg)}"
        if isinstance(n, Logical):
            return f" {n.op} ".join(render(a) for a in n.args)
        if isinstance(n, BoolValue):
            if isinstance(n.value, Call):
                c = n.value
                if c.func in ("any", "all"):
                    return f"({render(c.args[0])})"
                if c.func in ("starts_with", "ends_with"):
                    return f"{value(c.args[0])} contains {encode_string(c.args[1])}"
            return value(n.value)
        if isinstance(n, Compare):
            lhs = value(n.lhs)
            op = n.op
            if op in ("wildcard", "strict wildcard"):
                op = "contains"
            if n.rhs_kind == "list":
                items = " ".join(encode_string(v) if k == "string" else str(v) for k, v in n.rhs)
                return f"{lhs} in {{{items}}}"
            if n.rhs_kind == "regex":
                return f"{lhs} matches {encode_regex(n.rhs)}"
            if n.rhs_kind == "string":
                return f"{lhs} {op} {encode_string(n.rhs)}"
            return f"{lhs} {op} {n.rhs}"
        raise TypeError(n)

    return render(node)


def decoded_literals(node: Node) -> list[str]:
    """All string literals of an expression, decoded (for round-trip tests)."""
    out: list[str] = []

    def walk(n: object) -> None:
        if isinstance(n, Compare):
            walk(n.lhs)
            if n.rhs_kind in ("string", "regex"):
                out.append(n.rhs)
            elif n.rhs_kind == "list":
                out.extend(v for k, v in n.rhs if k == "string")
        elif isinstance(n, Call):
            for a in n.args:
                if isinstance(a, str):
                    out.append(a)
                else:
                    walk(a)
        elif isinstance(n, (Group,)):
            walk(n.expr)
        elif isinstance(n, Not):
            walk(n.arg)
        elif isinstance(n, Logical):
            for a in n.args:
                walk(a)
        elif isinstance(n, BoolValue):
            walk(n.value)

    walk(node)
    return out


# ── Evaluation (for differential tests against Sigma's semantics) ─────────────


def _ascii_lower(s: str) -> str:
    return s.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"))


def wildcard_to_regex(pattern: str, case_sensitive: bool) -> re.Pattern[str]:
    """Cloudflare wildcard: whole-value match, * is any run, \\* and \\\\ literals."""
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else re.escape(c))
        i += 1
    flags = re.S | (0 if case_sensitive else re.I | re.A)
    return re.compile("".join(out) + r"\Z", flags)


def evaluate(node: Node, env: dict[str, object]) -> bool:
    """Evaluate a checked expression against field values.

    ``env`` maps field references as written (``http.host``,
    ``http.request.headers["x"]``) to a str, int, bool, IP string or, for
    arrays, a list of str. Missing string fields are "", missing arrays [].
    """

    def ref_name(r: FieldRef) -> str:
        if r.key is not None:
            return f"{r.name}[{encode_string(r.key)}]"
        return r.name

    def value(n: Node | str) -> object:
        if isinstance(n, str):
            return n
        if isinstance(n, FieldRef):
            ty = FIELDS[n.name]
            v = env.get(ref_name(n))
            if n.key is not None or isinstance(ty, Array):
                v = list(v or [])
                if n.index is not None:
                    v = v[n.index] if n.index < len(v) else ""
                return v
            if v is None:
                return {STRING: "", INT: 0, BOOL: False, IP: "0.0.0.0"}[ty]  # type: ignore[index]
            return v
        if isinstance(n, Call):
            args = n.args
            if n.func == "lower":
                v = value(args[0])
                return [_ascii_lower(x) for x in v] if isinstance(v, list) else _ascii_lower(v)
            if n.func == "len":
                return len(value(args[0]))  # type: ignore[arg-type]
            if n.func == "starts_with":
                return value(args[0]).startswith(args[1])  # type: ignore[union-attr]
            if n.func == "ends_with":
                return value(args[0]).endswith(args[1])  # type: ignore[union-attr]
            if n.func in ("any", "all"):
                results = cond_array(args[0])
                return any(results) if n.func == "any" else all(results)
        raise TypeError(n)

    def compare(lhs: object, op: str, rhs: object, kind: str) -> bool:
        if op == "eq":
            return lhs == rhs
        if op == "ne":
            return lhs != rhs
        if op == "contains":
            return rhs in lhs  # type: ignore[operator]
        if op == "matches":
            return re.search(rhs, lhs) is not None  # type: ignore[arg-type]
        if op in ("wildcard", "strict wildcard"):
            return wildcard_to_regex(rhs, op == "strict wildcard").match(lhs) is not None  # type: ignore[arg-type]
        if op == "in":
            for k, v in rhs:  # type: ignore[attr-defined]
                if k == "ip":
                    if ipaddress.ip_address(lhs) in ipaddress.ip_network(v, strict=False):
                        return True
                elif lhs == v:
                    return True
            return False
        return {"lt": lhs < rhs, "le": lhs <= rhs, "gt": lhs > rhs, "ge": lhs >= rhs}[op]  # type: ignore[operator]

    def cond_array(n: Node) -> list[bool]:
        """A comparison on unpacked values: one result per element."""
        if isinstance(n, Compare):
            lhs = n.lhs
            values = value(_packed(lhs))
            return [compare(v, n.op, n.rhs, n.rhs_kind) for v in values]  # type: ignore[union-attr]
        raise TypeError(n)

    def _packed(n: Node) -> Node:
        if isinstance(n, FieldRef):
            return FieldRef(n.name, n.key, n.index, unpack=False)
        if isinstance(n, Call):
            return Call(n.func, [_packed(a) if isinstance(a, Node) else a for a in n.args])
        return n

    def cond(n: Node) -> bool:
        if isinstance(n, Group):
            return cond(n.expr)
        if isinstance(n, Not):
            return not cond(n.arg)
        if isinstance(n, Logical):
            results = [cond(a) for a in n.args]
            if n.op == "and":
                return all(results)
            if n.op == "or":
                return any(results)
            return sum(results) % 2 == 1
        if isinstance(n, BoolValue):
            return bool(value(n.value))
        if isinstance(n, Compare):
            return compare(value(n.lhs), n.op, n.rhs, n.rhs_kind)
        raise TypeError(n)

    return cond(node)
