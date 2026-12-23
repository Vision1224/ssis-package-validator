"""Security and robustness tests for the hardened XML reader."""

from __future__ import annotations

import os

import pytest

from ssis_validator.errors import PackageParseError, XmlLimitError, XmlSecurityError
from ssis_validator.safe_xml import SafeXmlLimits, parse_bytes, parse_file
from support import make_package

DTS_NS = "www.microsoft.com/SqlServer/Dts"


def _package(body: str = "") -> bytes:
    return (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<DTS:Executable xmlns:DTS="{DTS_NS}" DTS:ExecutableType="Microsoft.Package" '
        f'DTS:ObjectName="P">{body}</DTS:Executable>'
    ).encode("utf-8")


def test_parses_valid_document_and_keeps_source_lines():
    root = parse_bytes(b'<?xml version="1.0"?>\n<DTS:Executable>\n  <DTS:Property/>\n</DTS:Executable>')
    assert root.tag == "DTS:Executable"
    assert root.sourceline == 2
    child = list(root)[0]
    assert child.sourceline == 3


def test_parses_utf16_document():
    text = '<?xml version="1.0" encoding="utf-16"?><DTS:Executable/>'
    root = parse_bytes(text.encode("utf-16"))
    assert root.tag == "DTS:Executable"


def test_parses_document_with_bom():
    root = parse_bytes(b"\xef\xbb\xbf" + _package())
    assert root.tag == "DTS:Executable"


def test_preserves_attributes_and_text():
    root = parse_bytes(_package('<DTS:Property DTS:Name="VersionMajor">3</DTS:Property>'))
    prop = list(root)[0]
    assert prop.attrib["DTS:Name"] == "VersionMajor"
    assert prop.text == "3"


@pytest.mark.parametrize(
    "label,payload",
    [
        (
            "external_file_entity",
            b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
            b"<x>&e;</x>",
        ),
        (
            "external_http_entity",
            b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "http://127.0.0.1:1/leak">]>'
            b"<x>&e;</x>",
        ),
        (
            "parameter_entity",
            b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY % p SYSTEM "file:///etc/passwd"> %p;]><x/>',
        ),
        (
            "billion_laughs",
            b'<?xml version="1.0"?><!DOCTYPE lol ['
            b'<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">'
            b'<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;">]><lol>&lol3;</lol>',
        ),
        ("plain_doctype", b'<?xml version="1.0"?><!DOCTYPE x><x/>'),
    ],
)
def test_unsafe_constructs_are_rejected(label, payload):
    with pytest.raises(XmlSecurityError) as excinfo:
        parse_bytes(payload)
    assert excinfo.value.reason in {
        "doctype_forbidden",
        "entity_forbidden",
        "external_entity_forbidden",
        "unparsed_entity_forbidden",
    }, label


def test_xxe_payload_cannot_leak_local_file(tmp_path):
    target = tmp_path / "secret.txt"
    target.write_text("TOP-SECRET-VALUE", encoding="utf-8")
    payload = (
        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file://%s">]><x>&e;</x>'
        % target
    ).encode("utf-8")
    with pytest.raises(XmlSecurityError):
        parse_bytes(payload)
    # The guard must trigger before any content is materialised.
    assert b"TOP-SECRET-VALUE" not in payload


def test_malformed_xml_reports_reason_and_line():
    with pytest.raises(PackageParseError) as excinfo:
        parse_bytes(b"<a>\n  <b>\n</a>")
    assert excinfo.value.reason == "malformed_xml"
    assert excinfo.value.line == 3


def test_max_bytes_limit():
    with pytest.raises(XmlLimitError) as excinfo:
        parse_bytes(b"<a/>", limits=SafeXmlLimits(max_bytes=2))
    assert excinfo.value.reason == "input_too_large"


def test_max_elements_limit():
    payload = b"<a><b/><c/><d/></a>"
    with pytest.raises(XmlLimitError) as excinfo:
        parse_bytes(payload, limits=SafeXmlLimits(max_elements=2))
    assert excinfo.value.reason == "too_many_elements"


def test_max_depth_limit():
    with pytest.raises(XmlLimitError) as excinfo:
        parse_bytes(b"<a><b><c><d/></c></b></a>", limits=SafeXmlLimits(max_depth=3))
    assert excinfo.value.reason == "nesting_too_deep"


def test_max_text_chars_limit():
    payload = b"<a>" + b"x" * 50 + b"</a>"
    with pytest.raises(XmlLimitError) as excinfo:
        parse_bytes(payload, limits=SafeXmlLimits(max_text_chars=10))
    assert excinfo.value.reason == "text_too_large"


def test_comments_and_processing_instructions_are_ignored():
    payload = b"<?xml version='1.0'?><?pi value?><a><!-- comment --><b/></a>"
    root = parse_bytes(payload)
    assert [child.tag for child in root] == ["b"]


def test_parse_file_missing_path_reports_unreadable(tmp_path):
    with pytest.raises(PackageParseError) as excinfo:
        parse_file(str(tmp_path / "does-not-exist.dtsx"))
    assert excinfo.value.reason == "unreadable"


def test_parse_file_reads_generated_package(tmp_path):
    path = os.path.join(str(tmp_path), "pkg.dtsx")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(make_package())
    root = parse_file(path)
    assert root.tag == "DTS:Executable"


def test_security_error_is_a_parse_error():
    assert issubclass(XmlSecurityError, PackageParseError)
    assert issubclass(XmlLimitError, PackageParseError)
