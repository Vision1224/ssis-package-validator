"""Secret detection and redaction.

The validator must be safe to run in CI logs and to attach to tickets, so no
code path may emit a credential.  Rules only ever report *which* keys were
found, never their values.  This module is the single choke point for that
policy.
"""

from __future__ import annotations

import re
import unicodedata
from typing import List, NamedTuple, Optional, Sequence, Tuple

MASK = "***"

#: Key names (lower-cased, punctuation stripped) whose values are secrets.
SECRET_KEY_TOKENS: Tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "accesskey",
    "access_key",
    "access-key",
    "accountkey",
    "privatekey",
    "private_key",
    "clientsecret",
    "client_secret",
    "sas",
    "credential",
    "pwdkey",
)

_SQL_SECRET_PATTERNS = (
    re.compile(
        r"(?i)(@?[\w.]{0,128}(?:password|passwd|pwd|secret))\s*=\s*"
        r"(?:\{(?:[^}]|\}\}){0,2048}\}[^;\s,)\"']*|N?'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|[^;\s,)]+)"
    ),
    re.compile(r"(?i)\b(identified\s+by)\s+(?:'[^']*'|\S+)"),
    re.compile(r"(?i)\b(access\s+key|account\s+key)\s*=\s*[^;\s]+"),
)

#: ``scheme://user:password@host``. With a ":" after the user name the password may
#: itself contain "/" or "@", so everything up to the last "@" is hidden. Without one
#: the authority ends at "/", "?" or "#". It never runs on into a ";key=" pair, and
#: lengths are bounded to stay linear.
_URL_CREDENTIAL_PATTERN = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]{0,40}://)"
    r"(?:[^\s'\"/?#:@;,]{0,256}:(?!\d+[/?#;])"
    r"(?:(?![?&;,][\w .@-]{0,40}(?:password|passwd|pwd|secret)\s{0,8}=)[^\s'\"]){0,512}@"
    r"|(?:(?![;,][\w ]{0,40}=)[^\s'\"/?#]){0,512}@)"
)

#: An authorization header. Its value has no reliable end (schemes, quoting and
#: escapes vary), so everything after it is dropped from the evidence.
_AUTHORIZATION_PATTERN = re.compile(r"(?i)\b((?:proxy-)?authorization)\s{0,16}[:=][\s\S]*")

#: Stored procedures whose arguments are credentials.
_SQL_CREDENTIAL_PROCEDURE_PATTERN = re.compile(
    r"(?i)\b(?:sp_addlogin|sp_password|sp_addlinkedsrvlogin|sp_setapprole)\b"
)

#: Shell commands that pass a password flag to a SQL command-line client.
_SQL_SHELL_CREDENTIAL_PATTERN = re.compile(
    r"(?is)\bxp_cmdshell\b.{0,400}?\b(?:sqlcmd|bcp|osql)\b.{0,400}?"
    r"(?:-p\s*\S+|/p\s*\S+|--password(?:=|\s+)\S+|password\s*=)"
)

_SQL_SINGLE_QUOTED_PATTERN = re.compile(r"(?s)N?'(?:[^']|'')*'")
_SQL_DOUBLE_QUOTED_PATTERN = re.compile(r'(?s)"(?:[^"]|"")*"')


def _strip_sql_comments(text: str) -> str:
    """Remove SQL comments without touching quoted strings or identifiers."""

    out: List[str] = []
    index = 0
    length = len(text)
    quote = ""
    while index < length:
        char = text[index]
        if quote:
            out.append(char)
            if char == quote:
                if index + 1 < length and text[index + 1] == quote:
                    out.append(text[index + 1])
                    index += 2
                    continue
                quote = ""
            index += 1
            continue
        if char in "'\"":
            quote = char
            out.append(char)
            index += 1
            continue
        if char == "[":
            out.append(char)
            index += 1
            while index < length:
                out.append(text[index])
                if text[index] == "]":
                    if index + 1 < length and text[index + 1] == "]":
                        out.append(text[index + 1])
                        index += 2
                        continue
                    index += 1
                    break
                index += 1
            continue
        if char == "-" and index + 1 < length and text[index + 1] == "-":
            index += 2
            while index < length and text[index] not in "\r\n":
                index += 1
            out.append(" ")
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            index += 2
            depth = 1
            while index < length and depth:
                if text[index] == "/" and index + 1 < length and text[index + 1] == "*":
                    depth += 1
                    index += 2
                elif text[index] == "*" and index + 1 < length and text[index + 1] == "/":
                    depth -= 1
                    index += 2
                else:
                    index += 1
            out.append(" ")
            continue
        out.append(char)
        index += 1
    return "".join(out)


def _mask_single_quoted(match: "re.Match[str]") -> str:
    raw = match.group(0)
    prefix = raw[0] if raw[:1] in {"N", "n"} else ""
    return f"{prefix}'{MASK}'"


def _mask_quoted_literals(text: str) -> str:
    """Mask every quoted SQL literal; credential evidence must not echo values."""

    masked = _SQL_SINGLE_QUOTED_PATTERN.sub(_mask_single_quoted, text)
    return _SQL_DOUBLE_QUOTED_PATTERN.sub(f'"{MASK}"', masked)


def normalize_key(name: str) -> str:
    return name.strip().strip("\"'").lower().replace(" ", "").replace("-", "")


def is_secret_key(name: str) -> bool:
    """Return True when a property/connection-string key holds a secret."""

    normalized = normalize_key(name)
    if not normalized:
        return False
    collapsed = normalized.replace("_", "")
    for token in SECRET_KEY_TOKENS:
        candidate = token.replace("_", "").replace("-", "")
        if collapsed == candidate or collapsed.endswith(candidate):
            return True
    return False


class ConnectionStringPart(NamedTuple):
    key: str
    value: str
    quote: str = ""


def _opens_secret_value(buffer: List[str]) -> bool:
    """True when the text so far is exactly ``<secret key>=``."""

    text = "".join(buffer).strip()
    return text.endswith("=") and is_secret_key(text[:-1])


def split_connection_string(connection_string: str) -> List[ConnectionStringPart]:
    """Split ``Key=Value;`` pairs, honouring single/double quoted values."""

    if not connection_string:
        return []
    parts: List[ConnectionStringPart] = []
    buffer: List[str] = []
    quote = ""
    index = 0
    while index < len(connection_string):
        char = connection_string[index]
        if quote:
            buffer.append(char)
            if char == quote:
                if index + 1 < len(connection_string) and connection_string[index + 1] == quote:
                    buffer.append(quote)
                    index += 1
                else:
                    quote = ""
        elif char in "'\"":
            quote = char
            buffer.append(char)
        elif char == "{" and _opens_secret_value(buffer):
            # ODBC braces: "Pwd={a;b}" is one value, and "}}" is a literal "}".
            quote = "}"
            buffer.append(char)
        elif char == ";":
            parts.append(_split_part("".join(buffer)))
            buffer = []
        else:
            buffer.append(char)
        index += 1
    tail = "".join(buffer)
    if tail.strip():
        parts.append(_split_part(tail))
    return [part for part in parts if part.key or part.value]


def _split_part(raw: str) -> ConnectionStringPart:
    chunk = raw.strip()
    if not chunk:
        return ConnectionStringPart("", "")
    if "=" in chunk:
        key, _, value = chunk.partition("=")
        key = key.strip()
        value = value.strip()
    else:
        key, value = chunk, ""
    quote = ""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        quote = value[0]
        value = value[1:-1]
    return ConnectionStringPart(key, value, quote)


def secret_keys_in_connection_string(connection_string: Optional[str]) -> List[str]:
    """Return the (value-free) list of secret key names present."""

    if not connection_string:
        return []
    return [
        part.key
        for part in split_connection_string(connection_string)
        if part.key and is_secret_key(part.key) and part.value != ""
    ]


def redact_connection_string(connection_string: Optional[str], *, max_length: int = 200) -> str:
    """Return a display-safe connection string with secret values masked."""

    if not connection_string:
        return ""
    rendered: List[str] = []
    for part in split_connection_string(connection_string):
        if not part.key:
            rendered.append(MASK)
            continue
        if is_secret_key(part.key) and part.value:
            rendered.append(f"{part.key}={MASK}")
        else:
            value = part.value
            # A value can hold its own "key=value" list (Extended Properties).
            value = _redact_assignments(value)
            if len(value) > 120:
                value = value[:117] + "..."
            rendered.append(f"{part.key}={value}")
    result = ";".join(rendered)
    if len(result) > max_length:
        result = result[: max_length - 3] + "..."
    return result


def _redact_credentials(text: str) -> str:
    """Addresses and headers. Runs before quotes are masked, which can split them."""

    redacted = _URL_CREDENTIAL_PATTERN.sub(rf"\1{MASK}@", text)
    return _AUTHORIZATION_PATTERN.sub(rf"\1: {MASK}", redacted)


def _redact_assignments(text: str) -> str:
    redacted = _redact_credentials(text)
    for pattern in _SQL_SECRET_PATTERNS:
        redacted = pattern.sub(lambda match: f"{match.group(1)}={MASK}", redacted)
    return redacted


def _finish(text: str, max_length: int) -> str:
    redacted = " ".join(text.split())
    if len(redacted) > max_length:
        redacted = redacted[: max_length - 3] + "..."
    return redacted


def redact_sql(text: Optional[str], *, max_length: int = 200) -> str:
    """Mask comments, quoted literals, and credential assignments in SQL text."""

    if not text:
        return ""
    redacted = _redact_assignments(_mask_quoted_literals(_redact_credentials(_strip_sql_comments(text))))
    return _finish(redacted, max_length)


def redact_text(text: Optional[str], *, max_length: int = 200) -> str:
    """Collapse whitespace, mask quoted literals, and mask key=value secrets."""

    if not text:
        return ""
    redacted = _redact_assignments(_mask_quoted_literals(_redact_credentials(text)))
    return _finish(redacted, max_length)


def contains_credential_literal(text: Optional[str]) -> bool:
    """True when *text* embeds a credential as a literal value."""

    if not text:
        return False
    cleaned = _strip_sql_comments(text)
    if _SQL_CREDENTIAL_PROCEDURE_PATTERN.search(cleaned):
        return True
    if _SQL_SHELL_CREDENTIAL_PATTERN.search(cleaned):
        return True
    return any(pattern.search(cleaned) for pattern in _SQL_SECRET_PATTERNS)


def format_key_list(keys: Sequence[str]) -> str:
    """Render key names for evidence strings (no values ever included)."""

    unique = sorted({key for key in keys if key})
    return ", ".join(unique)


# Controls, lone surrogates and line separators, plus the marks that reorder text.
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cs", "Zl", "Zp"})
_BIDI_CONTROLS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def printable(text: str) -> str:
    """Text safe to print: control characters are shown as escapes.

    File names and package content are untrusted, and a newline or terminal
    sequence in them could fake report lines.
    """

    return "".join(
        char.encode("unicode_escape").decode("ascii")
        if unicodedata.category(char) in _UNSAFE_CATEGORIES or char in _BIDI_CONTROLS
        else char
        for char in text
    )
