"""Reports must not repeat a secret, however it is written."""

from __future__ import annotations

import time

import pytest

from ssis_validator.redaction import redact_connection_string, redact_sql, redact_text


@pytest.mark.parametrize(
    "connection_string",
    [
        "Driver={SQL Server};Uid=app;Pwd={ab;Zq81fake};",
        "Uid=app;Pwd={a}};Zq81fake};Server=s",
        "Uid=app;PWD= {ab;Zq81fake}",
        "Server=s;Data Source=https://app:Zq81fake@host/path",
        "User ID=app;Server=s;Extended Properties={DRIVER=x;PWD=Zq81fake}",
        "User ID=app;Server={db01;Password=Zq81fake;",
        'Server=s;Extended Properties="DRIVER={x};PWD={ab;Zq81fake}"',
    ],
)
def test_connection_string(connection_string):
    assert "Zq81fake" not in redact_connection_string(connection_string)


def test_braced_values_keep_their_neighbours():
    shown = redact_connection_string("Driver={SQL Server};Pwd={x;y};Server=db01")
    assert shown == "Driver={SQL Server};Pwd=***;Server=db01"


@pytest.mark.parametrize(
    "text",
    [
        "EXEC load postgres://app:Zq81fake@host/db",
        "EXEC load postgres://app:Zq@81fake@host/db",
        "EXEC load redis://:Zq81fake@host",
        "EXEC load mysql://app:ab/Zq81fake@host/db",
        "curl -H Authorization: CustomScheme Zq81fake",
        "Proxy-Authorization=Token Zq81fake",
        "x.exe Pwd={ab;Zq81fake};",
        'Authorization: Digest username="a", response=Zq81fake',
        '-H "Authorization: Token token=\\"Zq81fake\\""',
    ],
)
@pytest.mark.parametrize("redact", [redact_sql, redact_text])
def test_command_text(redact, text):
    shown = redact(text)
    assert "Zq81fake" not in shown and "81fake" not in shown


def test_address_without_credentials_is_kept():
    for address in ("GET https://host/a@b", "GET https://host:8080/a@b"):
        assert redact_text(address) == address


def test_text_after_a_header_cannot_unbalance_the_quoting():
    shown = redact_sql("-- x\nSET @h = 'Authorization: x'\nSET @a = 'Zq81fake'")
    assert "Zq81fake" not in shown


@pytest.mark.parametrize("unit", ["a://", "a.", "a://u:", "pwd={"])
def test_long_repetitive_input_is_quick(unit):
    started = time.perf_counter()
    redact_sql(unit * (80_000 // len(unit)))
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize(
    "text",
    [
        "sqlcmd password={x}Zq81fake",
        "Server=tcp://db:1433;Password=Pa@Zq81fake",
        "Server=tcp://db;Password=Pa@Zq81fake",
        "DECLARE @" + "a" * 130 + "Password=Zq81fake",
    ],
)
@pytest.mark.parametrize("redact", [redact_sql, redact_text])
def test_values_next_to_braces_addresses_and_long_names(redact, text):
    assert "Zq81fake" not in redact(text)


def test_unclosed_braces_are_quick():
    started = time.perf_counter()
    redact_sql("password={x; " * 15000)
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize(
    "text",
    [
        "PWD={ab Zq81fake}<x>",
        "PWD={ab;Zq81fake}. done",
        "PWD={" + "a " * 400 + "Zq81fake}",
        "postgres://u:pa;ss=Zq81fake@host/db",
        "postgres://u:pa,x=Zq81fake@host",
        "amqp://u:12,ab/Zq81fake@h",
    ],
)
@pytest.mark.parametrize("redact", [redact_sql, redact_text])
def test_awkward_braces_and_addresses(redact, text):
    assert "Zq81fake" not in redact(text)


@pytest.mark.parametrize(
    "text",
    [
        "jdbc:postgresql://db1:5432,db2:5432/app?user=etl&password=Zq81@fake",
        "http://server:port/api?password=Zq81@fake",
        "bcp http://h:$(Port)/x;Password=Zq81@fake",
        "jdbc:postgresql://db1:5432,db2:5432/app?user=etl&db.password=Zq81@fake",
        "http://server:port/api?client-secret=Zq81@fake",
        "http://h:$(Port)/x;User.Password=Zq81@fake",
    ],
)
@pytest.mark.parametrize("redact", [redact_sql, redact_text])
def test_address_does_not_swallow_a_later_password_key(redact, text):
    shown = redact(text)
    assert "Zq81" not in shown and "fake" not in shown
