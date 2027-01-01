"""Condition evaluator for SentinelWatch detection rules.

Parses and evaluates a small, CEL-like expression language against a single
telemetry record. No ``eval``/``exec`` is used anywhere: the condition string is
tokenised, parsed by a recursive-descent parser into an AST, and evaluated by an
explicit interpreter.

Grammar
-------
::

    expr       := or_expr
    or_expr    := and_expr ( "or" and_expr )*
    and_expr   := not_expr ( "and" not_expr )*
    not_expr   := "not" not_expr | comparison
    comparison := primary ( comp_op primary )*
    comp_op    := "==" | "!=" | "<" | "<=" | ">" | ">="
                | "in" | "not" "in"
                | "matches" "regex"
                | "under" | "not" "under"
    primary    := "(" expr ")" | list | literal | identifier

Operators
---------
``==``, ``!=``, ``<``, ``<=``, ``>``, ``>=``  scalar comparison
``in`` / ``not in``                            membership in a list literal
``matches regex``                              regular-expression search
``under`` / ``not under``                      Windows path containment
``and`` / ``or`` / ``not``                     boolean logic

Three-valued truth
------------------
Telemetry is frequently incomplete: an agent that cannot read a process token
simply omits ``process_username``. Treating a missing field as the string
``"None"``, as ``False`` or as an empty string silently converts "unknown" into
a verdict. ``process_username != "SYSTEM"`` would then be *true* for every
record that lacks a username, which is a false positive, while
``not process_signature.is_signed`` would be *true* for every record that lacks
signature data.

Evaluation therefore uses an internal UNKNOWN value:

* a missing field, an explicit ``None`` value, or a comparison involving either
  evaluates to UNKNOWN;
* ``not UNKNOWN`` is UNKNOWN, never true;
* ``and``/``or`` treat UNKNOWN as false, matching short-circuit semantics;
* a top-level UNKNOWN result is reported as "did not match".

Structural errors
-----------------
A malformed rule must never silently evaluate as true, or silently as false.
Unterminated strings, unknown characters, unbalanced parentheses, trailing
tokens, empty sub-expressions and invalid regular expressions all raise
:class:`ConditionEvaluationError`. :class:`~.rule_model.DetectionEngine`
propagates that error rather than swallowing it.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Dict, Iterator, List, Optional, Tuple

if TYPE_CHECKING:  # pragma: no cover - resolved by type checkers only
    # rule_model imports ConditionEvaluator at evaluation time, so a runtime
    # import back would create a cycle. The annotations below are quoted.
    from .rule_model import DetectionRule


__all__ = [
    "ConditionEvaluationError",
    "ConditionEvaluator",
    "evaluate_rule_condition",
    "evaluate_rules",
    "extract_field_names",
    "validate_condition",
    "UNKNOWN",
]


class ConditionEvaluationError(Exception):
    """Raised when a condition cannot be tokenised, parsed or interpreted."""


class _Unknown:
    """Sentinel for "this operand has no value in the telemetry record"."""

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return "<unknown>"

    def __bool__(self) -> bool:
        return False


UNKNOWN = _Unknown()


def _is_unknown(value: Any) -> bool:
    return value is UNKNOWN or value is None


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

_TOKEN_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("space", re.compile(r"\s+")),
    ("number", re.compile(r"\d+(?:\.\d+)?")),
    # The double-quote form is tried first so that an apostrophe inside a
    # regex pattern ("it's") does not need escaping gymnastics.
    ("string", re.compile(r'"(?:[^"\\]|\\.)*"')),
    ("string", re.compile(r"'(?:[^'\\]|\\.)*'")),
    ("op", re.compile(r"==|!=|<=|>=|<|>")),
    ("punct", re.compile(r"[()\[\],]")),
    ("ident", re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")),
)

_KEYWORDS = frozenset({"and", "or", "not", "in", "matches", "regex", "under", "true", "false"})

class _Token:
    __slots__ = ("kind", "value", "position")

    def __init__(self, kind: str, value: str, position: int) -> None:
        self.kind = kind
        self.value = value
        self.position = position

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"_Token({self.kind!r}, {self.value!r}, {self.position})"


def _decode_string_literal(raw: str) -> str:
    """Strip the delimiter and unescape the delimiter quote.

    Deliberately does not unescape backslash sequences generally: a rule pattern
    such as ``"(?i)(temp|tmp)\\\\"`` must reach :mod:`re` with both backslashes
    intact. Only ``\\<quote>`` is reduced to ``<quote>``.
    """

    quote = raw[0]
    body = raw[1:-1]
    if not body:
        return ""
    if "\\" not in body:
        return body

    out: List[str] = []
    index = 0
    length = len(body)
    while index < length:
        char = body[index]
        if char == "\\" and index + 1 < length:
            following = body[index + 1]
            if following == quote:
                out.append(quote)
                index += 2
                continue
            if following == "\\":
                # Keep both characters: the pattern author wrote an escape.
                out.append("\\\\")
                index += 2
                continue
            out.append(char)
            index += 1
            continue
        out.append(char)
        index += 1
    return "".join(out)


def _tokenize(condition: str) -> List[_Token]:
    tokens: List[_Token] = []
    position = 0
    length = len(condition)

    while position < length:
        for kind, pattern in _TOKEN_PATTERNS:
            match = pattern.match(condition, position)
            if match is None:
                continue
            text = match.group(0)
            position = match.end()
            if kind == "space":
                break
            if kind == "string":
                tokens.append(_Token("string", _decode_string_literal(text), match.start()))
            elif kind == "ident":
                tokens.append(_Token("ident", text, match.start()))
            else:
                tokens.append(_Token(kind, text, match.start()))
            break
        else:
            raise ConditionEvaluationError(
                f"Unexpected character {condition[position]!r} at position {position}"
            )

    return tokens


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

_COMPARISON_OPERATORS = ("==", "!=", "<", "<=", ">", ">=")


class _Parser:
    def __init__(self, tokens: List[_Token], condition: str) -> None:
        self.tokens = tokens
        self.condition = condition
        self.position = 0

    # -- helpers ---------------------------------------------------------
    def _peek(self, offset: int = 0) -> Optional[_Token]:
        index = self.position + offset
        if index >= len(self.tokens):
            return None
        return self.tokens[index]

    def _peek_keyword(self, offset: int = 0) -> Optional[str]:
        token = self._peek(offset)
        if token is None or token.kind != "ident":
            return None
        lowered = token.value.lower()
        return lowered if lowered in _KEYWORDS else None

    def _advance(self) -> _Token:
        token = self.tokens[self.position]
        self.position += 1
        return token

    # -- entry point -----------------------------------------------------
    def parse(self) -> Any:
        if not self.tokens:
            raise ConditionEvaluationError("Empty condition expression")

        node = self._parse_or()

        if self.position != len(self.tokens):
            token = self.tokens[self.position]
            raise ConditionEvaluationError(
                f"Unexpected token {token.value!r} at position {token.position}"
                " (trailing tokens are not allowed)"
            )
        return node

    # -- precedence ------------------------------------------------------
    def _parse_or(self) -> Any:
        left = self._parse_and()
        while self._peek_keyword() == "or":
            self._advance()
            right = self._parse_and()
            left = ("or", left, right)
        return left

    def _parse_and(self) -> Any:
        left = self._parse_not()
        while self._peek_keyword() == "and":
            self._advance()
            right = self._parse_not()
            left = ("and", left, right)
        return left

    def _parse_not(self) -> Any:
        if self._peek_keyword() == "not":
            # ``not in`` / ``not under`` are binary operators and cannot start an
            # expression; only unary NOT is valid here.
            following = self._peek_keyword(1)
            if following in ("in", "under"):
                token = self._peek()
                raise ConditionEvaluationError(
                    f"Expected an operand before {token.value!r} at position {token.position}"
                )
            self._advance()
            return ("not", self._parse_not())
        return self._parse_comparison()

    def _parse_comparison(self) -> Any:
        left = self._parse_primary()

        while True:
            token = self._peek()
            if token is None:
                break

            if token.kind == "op" and token.value in _COMPARISON_OPERATORS:
                self._advance()
                right = self._parse_primary()
                left = (token.value, left, right)
                continue

            keyword = self._peek_keyword()
            if keyword == "in":
                self._advance()
                right = self._parse_primary()
                left = ("in", left, right)
                continue
            if keyword == "matches":
                self._advance()
                if self._peek_keyword() != "regex":
                    raise ConditionEvaluationError(
                        "'matches' must be followed by 'regex'"
                    )
                self._advance()
                right = self._parse_primary()
                left = ("matches regex", left, right)
                continue
            if keyword == "under":
                self._advance()
                right = self._parse_primary()
                left = ("under", left, right)
                continue
            if keyword == "not":
                following = self._peek_keyword(1)
                if following == "in":
                    self._advance()
                    self._advance()
                    right = self._parse_primary()
                    left = ("not in", left, right)
                    continue
                if following == "under":
                    self._advance()
                    self._advance()
                    right = self._parse_primary()
                    left = ("not under", left, right)
                    continue
                raise ConditionEvaluationError(
                    "'not' is only valid as a prefix or as part of 'not in' /"
                    " 'not under'"
                )
            break

        return left

    def _parse_primary(self) -> Any:
        token = self._peek()
        if token is None:
            raise ConditionEvaluationError("Unexpected end of expression")

        if token.kind == "punct":
            if token.value == "(":
                self._advance()
                if self._peek() is not None and self._peek().value == ")":
                    raise ConditionEvaluationError(
                        f"Empty parenthesised expression at position {token.position}"
                    )
                node = self._parse_or()
                closing = self._peek()
                if closing is None or closing.value != ")":
                    raise ConditionEvaluationError("Expected ')'")
                self._advance()
                return node

            if token.value == "[":
                self._advance()
                elements: List[Any] = []
                if self._peek() is not None and self._peek().value == "]":
                    raise ConditionEvaluationError(
                        f"Empty list literal at position {token.position}"
                    )
                while True:
                    elements.append(self._parse_primary())
                    following = self._peek()
                    if following is not None and following.value == ",":
                        self._advance()
                        continue
                    break
                closing = self._peek()
                if closing is None or closing.value != "]":
                    raise ConditionEvaluationError("Expected ']'")
                self._advance()
                return ("list", elements)

            raise ConditionEvaluationError(
                f"Unexpected token {token.value!r} at position {token.position}"
            )

        if token.kind == "string":
            self._advance()
            return token.value

        if token.kind == "number":
            self._advance()
            if "." in token.value:
                return float(token.value)
            return int(token.value)

        if token.kind == "ident":
            keyword = self._peek_keyword()
            if keyword == "true":
                self._advance()
                return True
            if keyword == "false":
                self._advance()
                return False
            if keyword is not None:
                raise ConditionEvaluationError(
                    f"Expected an operand, found {token.value!r} at position {token.position}"
                )
            self._advance()
            return ("field", token.value)

        raise ConditionEvaluationError(
            f"Unexpected token {token.value!r} at position {token.position}"
        )


# ---------------------------------------------------------------------------
# Evaluator
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1024)
def _parse_condition_cached(condition: str) -> Any:
    """Parse a condition expression once and share its immutable AST.

    Rules are evaluated for every telemetry record, but conditions are static
    (built-in rules are module constants and database rules are loaded per
    batch). Re-tokenising and re-parsing the same expression for every record
    and every rule was the dominant CPU cost during ingestion bursts.
    """

    return _Parser(_tokenize(condition), condition).parse()


@lru_cache(maxsize=1024)
def _compile_regex_cached(pattern: str) -> "re.Pattern[str]":
    try:
        # No implicit re.IGNORECASE: a rule that wants case folding says so
        # with an inline (?i) flag. Forcing it globally silently disabled
        # case-sensitive patterns authored on purpose.
        return re.compile(pattern)
    except re.error as exc:
        raise ConditionEvaluationError(
            f"Invalid regular expression {pattern!r}: {exc}"
        ) from exc


@lru_cache(maxsize=2048)
def _field_names_cached(condition: str) -> Tuple[str, ...]:
    if not condition or not condition.strip():
        return ()
    try:
        tokens = _tokenize(condition)
    except ConditionEvaluationError:
        return ()

    names: List[str] = []
    for token in tokens:
        if token.kind != "ident":
            continue
        lowered = token.value.lower()
        if lowered in _KEYWORDS:
            continue
        # ``matches`` / ``regex`` already filtered as keywords; anything else is
        # a field reference.
        if token.value not in names:
            names.append(token.value)
    return tuple(names)


class ConditionEvaluator:
    """Evaluates CEL-like condition expressions against telemetry data."""

    def __init__(self) -> None:
        self._regex_cache: Dict[str, "re.Pattern[str]"] = {}

    # -- public API ------------------------------------------------------
    def evaluate(self, condition: str, telemetry: Dict[str, Any]) -> bool:
        """Evaluate *condition* against *telemetry*.

        Returns ``False`` for an empty condition (a rule with no condition does
        not detect anything) and for conditions whose result is UNKNOWN.

        Raises
        ------
        ConditionEvaluationError
            When the condition is structurally invalid. A malformed rule must
            never silently count as a match.
        """

        if not condition or not condition.strip():
            return False

        ast = self.parse(condition)
        result = self._evaluate_ast(ast, telemetry or {})
        return False if _is_unknown(result) else bool(result)

    def parse(self, condition: str) -> Any:
        """Tokenise and parse *condition*, returning its AST."""

        return _parse_condition_cached(condition)

    def validate(self, condition: str) -> None:
        """Raise :class:`ConditionEvaluationError` if *condition* is invalid.

        Parses the expression and compiles every regular expression it contains,
        so a rule can be rejected when it is authored rather than at the first
        matching piece of telemetry.
        """

        for pattern in self._collect_regex_patterns(condition):
            _compile_regex_cached(pattern)
        self.parse(condition or "")

    def fields(self, condition: str) -> List[str]:
        """Return the telemetry field names referenced by *condition*."""

        return sorted(set(_field_names_cached(condition)))

    # -- internals -------------------------------------------------------
    def _collect_regex_patterns(self, condition: str) -> List[str]:
        patterns: List[str] = []
        for node in _walk(self.parse(condition or "")):
            if isinstance(node, tuple) and len(node) == 3 and node[0] == "matches regex":
                if isinstance(node[2], str):
                    patterns.append(node[2])
        return patterns

    def _compile_regex(self, pattern: str) -> "re.Pattern[str]":
        cached = self._regex_cache.get(pattern)
        if cached is not None:
            return cached
        compiled = _compile_regex_cached(pattern)
        self._regex_cache[pattern] = compiled
        return compiled

    def _evaluate_ast(self, node: Any, telemetry: Dict[str, Any]) -> Any:
        if isinstance(node, tuple):
            operator = node[0]

            if operator in ("and", "or"):
                left = self._evaluate_ast(node[1], telemetry)
                left_false = _is_unknown(left) or not bool(left)
                if operator == "and":
                    if left_false:
                        return False
                    right = self._evaluate_ast(node[2], telemetry)
                    return False if _is_unknown(right) else bool(right)
                if not left_false:
                    return True
                right = self._evaluate_ast(node[2], telemetry)
                return False if _is_unknown(right) else bool(right)

            if operator == "not":
                value = self._evaluate_ast(node[1], telemetry)
                if _is_unknown(value):
                    return UNKNOWN
                return not bool(value)

            if operator == "field":
                return self._get_field_value(telemetry, node[1])

            if operator == "list":
                return [self._evaluate_ast(item, telemetry) for item in node[1]]

            return self._evaluate_binary(operator, node[1], node[2], telemetry)

        return node

    def _evaluate_binary(
        self, operator: str, left_node: Any, right_node: Any, telemetry: Dict[str, Any]
    ) -> Any:
        left = self._evaluate_ast(left_node, telemetry)
        right = self._evaluate_ast(right_node, telemetry)

        if operator == "matches regex":
            if _is_unknown(left):
                return UNKNOWN
            if not isinstance(right, str):
                raise ConditionEvaluationError(
                    "'matches regex' requires a string pattern operand"
                )
            return self._matches_regex(left, right)

        if _is_unknown(left) or _is_unknown(right):
            return UNKNOWN

        if operator == "in":
            return self._eval_in(left, right)
        if operator == "not in":
            return not self._eval_in(left, right)

        if operator in ("under", "not under"):
            # Path containment is only meaningful for two usable path values.
            # A non-string operand means the agent reported something we cannot
            # interpret, which is UNKNOWN -- not "outside the directory".
            if not isinstance(left, str) or not left.strip():
                return UNKNOWN
            if not isinstance(right, str) or not right.strip():
                return UNKNOWN
            from .windows_path import is_windows_path_within

            within = is_windows_path_within(left, right)
            return within if operator == "under" else not within

        if operator in _COMPARISON_OPERATORS:
            return self._eval_comparison(operator, left, right)

        raise ConditionEvaluationError(f"Unsupported operator {operator!r}")

    def _eval_comparison(self, operator: str, left: Any, right: Any) -> Any:
        # Ordering or equality against a container is not a meaningful verdict
        # about telemetry: it is a malformed record.
        if isinstance(left, (dict, list, tuple, set)) or isinstance(
            right, (dict, list, tuple, set)
        ):
            return UNKNOWN
        if operator == "==":
            return left == right
        if operator == "!=":
            return left != right
        if operator == "<":
            return left < right
        if operator == "<=":
            return left <= right
        if operator == ">":
            return left > right
        if operator == ">=":
            return left >= right
        raise ConditionEvaluationError(f"Unsupported comparison operator {operator!r}")

    def _get_field_value(self, telemetry: Dict[str, Any], field: str) -> Any:
        """Resolve a field, including dotted paths, to its raw value."""

        if field in telemetry:
            value = telemetry[field]
            return UNKNOWN if value is None else value

        if "." not in field:
            return UNKNOWN

        current: Any = telemetry
        for part in field.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return UNKNOWN
        return UNKNOWN if current is None else current

    def _matches_regex(self, value: Any, pattern: str) -> bool:
        # ``False``/``0`` are legitimate values; only UNKNOWN short-circuits.
        value_str = str(value)
        return bool(self._compile_regex(pattern).search(value_str))

    def _eval_in(self, left: Any, right: Any) -> bool:
        """Membership with Windows-aware, case-insensitive scalar comparison.

        Telemetry values such as process names and service names are
        case-insensitive on Windows, so ``"SVCHOST.EXE" in ["svchost.exe"]`` is
        a match. List membership is therefore compared on a case-folded basis
        for strings, and by equality for every other type.
        """

        if isinstance(right, str):
            candidates: List[Any] = [part.strip() for part in right.split(",") if part.strip()]
        elif isinstance(right, (list, tuple, set, frozenset)):
            candidates = list(right)
        else:
            candidates = [right]

        if isinstance(left, str):
            folded = left.casefold()
            for candidate in candidates:
                if isinstance(candidate, str) and candidate.casefold() == folded:
                    return True
                if candidate == left:
                    return True
            return False

        return left in candidates


class _FieldCollector:
    """Collects the field identifiers referenced by a condition AST."""

    def __init__(self, tokens: List[_Token]) -> None:
        self.tokens = tokens

    def collect(self) -> List[str]:
        names: List[str] = []
        for token in self.tokens:
            if token.kind != "ident":
                continue
            if token.value.lower() in _KEYWORDS:
                continue
            # A dotted identifier may be a keyword chain; strip known suffixes.
            names.append(token.value)
        return names


def _walk(node: Any) -> Iterator[Any]:
    """Yield every node of an AST, depth first."""

    yield node
    if isinstance(node, tuple):
        for child in node[1:]:
            yield from _walk(child)
    elif isinstance(node, list):
        for child in node:
            yield from _walk(child)


def extract_field_names(condition: str) -> List[str]:
    """Return the telemetry fields a condition reads, excluding keywords.

    Used for evidence generation: the fields a rule reasons about are exactly
    the fields worth recording with the alert.
    """

    return list(_field_names_cached(condition or ""))


def validate_condition(condition: str) -> None:
    """Module-level convenience wrapper around :meth:`ConditionEvaluator.validate`."""

    ConditionEvaluator().validate(condition)


def evaluate_rule_condition(rule: "DetectionRule", telemetry: Dict[str, Any]) -> bool:
    """Evaluate a single rule's condition against *telemetry*."""

    return ConditionEvaluator().evaluate(rule.condition, telemetry)


def evaluate_rules(telemetry: Dict[str, Any], rules: list) -> list:
    """Evaluate multiple rules against telemetry.

    Raises any evaluation error so it is never silently hidden from callers.
    """

    evaluator = ConditionEvaluator()
    results = []
    for rule in rules:
        if rule.is_active():
            if evaluator.evaluate(rule.condition, telemetry):
                results.append(rule)
    return results
