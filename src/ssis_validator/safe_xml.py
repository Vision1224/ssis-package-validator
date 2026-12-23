"""Hardened XML loading for ``.dtsx`` packages.

Why not ``xml.etree.ElementTree.parse``?  Server-side XML parsers are a classic
attack surface.  ``.dtsx`` files are exchanged between machines, stored in source
control, and often arrive from vendors, so the validator must assume hostile
input.  This module therefore:

* rejects every ``<!DOCTYPE`` declaration (this alone blocks external entity
  injection and "billion laughs" entity expansion),
* refuses entity declarations, unparsed entities, and external entity
  references as a second line of defence,
* never resolves network or file resources (``XML_PARAM_ENTITY_PARSING_NEVER``),
* enforces byte, element-count, depth, and text-size ceilings,
* never enables a DTD and never processes XInclude.

The parser is namespace-agnostic on purpose: ``.dtsx`` output differs between
Visual Studio versions (some emit ``DTS:`` prefixes, some do not), so elements
keep their raw qualified names and callers match on local names.
"""

from __future__ import annotations

import os
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Optional, Union
from xml.parsers import expat

from .errors import PackageParseError, XmlLimitError, XmlSecurityError

DEFAULT_MAX_BYTES = 20 * 1024 * 1024
DEFAULT_MAX_ELEMENTS = 500_000
DEFAULT_MAX_DEPTH = 256
DEFAULT_MAX_TEXT_CHARS = 64 * 1024 * 1024


@dataclass(frozen=True)
class SafeXmlLimits:
    """Resource ceilings applied while parsing untrusted XML."""

    max_bytes: int = DEFAULT_MAX_BYTES
    max_elements: int = DEFAULT_MAX_ELEMENTS
    max_depth: int = DEFAULT_MAX_DEPTH
    max_text_chars: int = DEFAULT_MAX_TEXT_CHARS


def _local_name(qualified: str) -> str:
    return qualified.rsplit(":", 1)[-1]


class XmlElement(ET.Element):
    """``Element`` with slots for source position (C accelerators have no *__dict__*)."""

    __slots__ = ("sourceline", "source_column")


class _TreeSink:
    """Expat callbacks that build an ElementTree while enforcing limits."""

    def __init__(self, source: str, limits: SafeXmlLimits) -> None:
        self._source = source
        self._limits = limits
        self._builder = ET.TreeBuilder(element_factory=XmlElement)
        self._parser: Optional[expat.XMLParserType] = None
        self._depth = 0
        self._elements = 0
        self._text_chars = 0

    def attach(self, parser: expat.XMLParserType) -> None:
        self._parser = parser

    def start(self, tag: str, attrs: dict) -> None:
        self._elements += 1
        self._depth += 1
        if self._elements > self._limits.max_elements:
            raise XmlLimitError(
                "too_many_elements",
                f"XML exceeds the element limit ({self._limits.max_elements})",
                line=self._line(),
            )
        if self._depth > self._limits.max_depth:
            raise XmlLimitError(
                "nesting_too_deep",
                f"XML nesting exceeds the depth limit ({self._limits.max_depth})",
                line=self._line(),
            )
        element = self._builder.start(tag, attrs)
        element.sourceline = self._line()  # type: ignore[attr-defined]
        element.source_column = int(self._parser.CurrentColumnNumber) + 1 if self._parser else None  # type: ignore[attr-defined]

    def end(self, tag: str) -> None:
        self._depth -= 1
        self._builder.end(tag)

    def data(self, text: str) -> None:
        self._text_chars += len(text)
        if self._text_chars > self._limits.max_text_chars:
            raise XmlLimitError(
                "text_too_large",
                f"XML text content exceeds the limit ({self._limits.max_text_chars} characters)",
                line=self._line(),
            )
        self._builder.data(text)

    def close(self) -> ET.Element:
        return self._builder.close()

    def _line(self) -> Optional[int]:
        if self._parser is None:
            return None
        return int(self._parser.CurrentLineNumber)

    # ---- constructs we forbid -------------------------------------------
    def on_doctype(self, *args: object) -> None:
        raise XmlSecurityError(
            "doctype_forbidden",
            "DOCTYPE declarations are not allowed in SSIS packages "
            "(they enable external entity and entity-expansion attacks)",
            line=self._line(),
        )

    def on_entity_decl(self, *args: object) -> None:
        raise XmlSecurityError(
            "entity_forbidden",
            "Entity declarations are not allowed in SSIS packages",
            line=self._line(),
        )

    def on_unparsed_entity_decl(self, *args: object) -> None:
        raise XmlSecurityError(
            "unparsed_entity_forbidden",
            "Unparsed entity declarations are not allowed in SSIS packages",
            line=self._line(),
        )

    def on_external_entity_ref(self, *args: object) -> int:
        raise XmlSecurityError(
            "external_entity_forbidden",
            "External entity references are not allowed in SSIS packages",
            line=self._line(),
        )

    def on_skipped_entity(self, *args: object) -> None:
        raise XmlSecurityError(
            "skipped_entity_forbidden",
            "Skipped entity references are not allowed in SSIS packages",
            line=self._line(),
        )


def parse_bytes(
    data: Union[bytes, bytearray],
    *,
    source: str = "<memory>",
    limits: Optional[SafeXmlLimits] = None,
) -> ET.Element:
    """Parse untrusted XML bytes into an :class:`ElementTree.Element` root.

    Raises :class:`XmlSecurityError` for forbidden constructs and
    :class:`XmlLimitError` when ceilings are exceeded, both subclasses of
    :class:`PackageParseError`.
    """

    limits = limits or SafeXmlLimits()
    if len(data) > limits.max_bytes:
        raise XmlLimitError(
            "input_too_large",
            f"input is {len(data)} bytes, above the limit of {limits.max_bytes} bytes",
        )

    sink = _TreeSink(source, limits)
    parser = expat.ParserCreate(namespace_separator=None)
    parser.buffer_text = True
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    sink.attach(parser)

    parser.StartElementHandler = sink.start
    parser.EndElementHandler = sink.end
    parser.CharacterDataHandler = sink.data
    parser.CommentHandler = lambda _data: None
    parser.ProcessingInstructionHandler = lambda _target, _data: None
    parser.StartDoctypeDeclHandler = sink.on_doctype
    parser.EntityDeclHandler = sink.on_entity_decl
    parser.UnparsedEntityDeclHandler = sink.on_unparsed_entity_decl
    parser.ExternalEntityRefHandler = sink.on_external_entity_ref
    parser.SkippedEntityHandler = sink.on_skipped_entity

    try:
        parser.Parse(bytes(data), True)
    except XmlSecurityError:
        raise
    except XmlLimitError:
        raise
    except expat.ExpatError as exc:
        raise PackageParseError(
            "malformed_xml",
            f"XML is not well-formed: {expat.ErrorString(exc.code)}",
            line=getattr(exc, "lineno", None),
            column=getattr(exc, "offset", None),
        ) from exc
    except RecursionError as exc:  # pragma: no cover - guarded by depth limit
        raise XmlLimitError("nesting_too_deep", "XML nesting too deep to parse") from exc

    try:
        root = sink.close()
    except AssertionError as exc:  # pragma: no cover - defensive
        raise PackageParseError("malformed_xml", f"XML produced no root element: {exc}") from exc
    return root


def parse_file(
    path: Union[str, "os.PathLike[str]"],
    *,
    limits: Optional[SafeXmlLimits] = None,
) -> ET.Element:
    """Read *path* and parse it with :func:`parse_bytes`."""

    str_path = os.fspath(path)
    try:
        with open(str_path, "rb") as handle:
            data = handle.read((limits or SafeXmlLimits()).max_bytes + 1)
    except OSError as exc:
        raise PackageParseError("unreadable", f"cannot read file: {exc.strerror}") from exc
    return parse_bytes(data, source=str_path, limits=limits)
