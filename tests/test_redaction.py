"""Tests for secret detection and redaction."""

from __future__ import annotations

import pytest

from ssis_validator.redaction import (
    MASK,
    contains_credential_literal,
    format_key_list,
    is_secret_key,
    redact_connection_string,
    redact_sql,
    redact_text,
    secret_keys_in_connection_string,
    split_connection_string,
)


@pytest.mark.parametrize(
    "name",
    ["Password", "pwd", "PASSWORD", "ApiKey", "AccessKey", "UserPassword", "client_secret", "SAS", "Token"],
)
def test_secret_key_names_are_detected(name):
    assert is_secret_key(name)


@pytest.mark.parametrize(
    "name", ["ConnectionString", "Data Source", "User ID", "Initial Catalog", "Server", "Description", "Provider"]
)
def test_non_secret_keys_are_not_flagged(name):
    assert not is_secret_key(name)


def test_connection_string_split_handles_quotes():
    parts = split_connection_string("Data Source='my;server';Password=\"p@ss;word\";Initial Catalog=db")
    values = {part.key: part.value for part in parts}
    assert values["Data Source"] == "my;server"
    assert values["Password"] == "p@ss;word"
    assert values["Initial Catalog"] == "db"


def test_secret_keys_in_connection_string_returns_names_only():
    keys = secret_keys_in_connection_string(
        "Data Source=srv;User ID=etl;Password=TopSecret;Provider=SQLNCLI11.1;"
    )
    assert keys == ["Password"]
    assert "TopSecret" not in "".join(keys)


def test_redact_connection_string_masks_only_secrets():
    redacted = redact_connection_string(
        "Data Source=srv;User ID=etl;Password=TopSecret;Initial Catalog=db;"
    )
    assert MASK in redacted
    assert "TopSecret" not in redacted
    assert "Data Source=srv" in redacted
    assert "User ID=etl" in redacted


def test_redact_connection_string_handles_empty_input():
    assert redact_connection_string("") == ""
    assert redact_connection_string(None) == ""


def test_redact_connection_string_truncates_very_long_values():
    redacted = redact_connection_string("Data Source=" + "x" * 500)
    assert len(redacted) <= 200
    assert redacted.endswith("...")


@pytest.mark.parametrize(
    "sql",
    [
        "CREATE LOGIN bob WITH PASSWORD='Hunter2'",
        "ALTER LOGIN bob WITH PASSWORD = \"Hunter2\"",
        "CREATE USER bob IDENTIFIED BY 'Hunter2'",
    ],
)
def test_sql_credential_literals_are_detected_and_masked(sql):
    assert contains_credential_literal(sql)
    masked = redact_sql(sql)
    assert "Hunter2" not in masked


@pytest.mark.parametrize(
    "sql",
    [
        "EXEC sp_addlogin 'x', 'LEAKME1xyz'",
        "EXEC sp_addlogin 'x', 'LEAKME2xyz'; SELECT 1 WHERE pwd = 'other'",
        "ALTER LOGIN b WITH PASSWORD = N'LEAKME4xyz' OLD_PASSWORD = N'LEAKME5xyz'",
        "EXEC sp_password 'LEAKME6xyz', 'LEAKME7xyz'",
        "EXEC sp_addlinkedsrvlogin @rmtsrvname='s', @rmtuser='u', "
        "@rmtpassword='LEAKME8xyz'; SELECT 1 WHERE password='z'",
    ],
)
def test_credential_statements_mask_every_literal(sql):
    assert contains_credential_literal(sql)
    assert "LEAKME" not in redact_sql(sql)
    assert "LEAKME" not in redact_text(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "CREATE CREDENTIAL cred WITH IDENTITY = 'sa', SECRET = 'LEAKME9xyz'",
        "EXEC sp_setapprole 'r', 'LEAKME10xyz'",
        "EXEC xp_cmdshell 'sqlcmd -U sa -P LEAKME11xyz'",
    ],
)
def test_additional_credential_forms_are_detected_and_masked(sql):
    assert contains_credential_literal(sql)
    assert "LEAKME" not in redact_sql(sql)
    assert "LEAKME" not in redact_text(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "-- password is LEAKC\nCREATE LOGIN b WITH PASSWORD = 'x'",
        "/* password is LEAKC */\nCREATE LOGIN b WITH PASSWORD = 'x'",
        "/* outer /* inner LEAKC */ still */\nCREATE LOGIN b WITH PASSWORD = 'x'",
        "SELECT 'it''s -- fine' FROM t WHERE PASSWORD = 'x'",
    ],
)
def test_sql_comments_are_not_shown_in_evidence(sql):
    masked = redact_sql(sql)
    assert "LEAKC" not in masked
    assert "--" not in masked
    assert "/*" not in masked


def test_sql_comment_markers_in_bracket_identifiers_are_preserved():
    masked = redact_sql("SELECT [--not a comment]]x] FROM t WHERE PASSWORD = 'x'")
    assert "[--not a comment]]x]" in masked
    assert "PASSWORD=***" in masked


@pytest.mark.parametrize(
    "sql",
    ["-- PASSWORD='LEAKME12xyz'", "/* PASSWORD='LEAKME12xyz' */"],
)
def test_comments_do_not_trigger_credential_detection(sql):
    assert not contains_credential_literal(sql)


def test_xp_cmdshell_without_credentials_is_not_detected():
    assert not contains_credential_literal("EXEC xp_cmdshell 'dir'")


def test_sql_without_credentials_is_untouched():
    sql = "SELECT 1 FROM dbo.Staging WHERE BatchId = 7"
    assert not contains_credential_literal(sql)
    assert redact_sql(sql) == sql


def test_redact_text_collapses_whitespace_and_masks():
    text = "line one\n   line two   PASSWORD=abc123"
    redacted = redact_text(text)
    assert "\n" not in redacted
    assert "abc123" not in redacted
    assert MASK in redacted


def test_redact_text_truncates():
    assert redact_text("a" * 500, max_length=20).endswith("...")


def test_format_key_list_sorts_and_deduplicates():
    assert format_key_list(["Password", "pwd", "Password"]) == "Password, pwd"
