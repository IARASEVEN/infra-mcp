import pytest

from infra_mcp.redaction import redact_text


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("connecting to postgres://app:s3cr3tP4ss@db:5432/app", "s3cr3tP4ss"),
        ("Authorization: Bearer abcdef1234567890xyz", "abcdef1234567890xyz"),
        ("token eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4", "SflKxwRJSMeKKF2QT4"),
        ("using key AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("DB_PASSWORD=hunter2", "hunter2"),
        ('{"api_key": "sk-live-123456"}', "sk-live-123456"),
        ("--client-secret=topsecretvalue", "topsecretvalue"),
        ("aws_secret_access_key: wJalrXUtnFEMI/K7MDENG", "wJalrXUtnFEMI/K7MDENG"),
        ("gh token ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ghp_aaaa"),
        (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END RSA PRIVATE KEY-----",
            "MIIEow",
        ),
    ],
)
def test_secrets_are_masked(text: str, secret: str) -> None:
    redacted, count = redact_text(text)
    assert secret not in redacted
    assert "***" in redacted
    assert count >= 1


@pytest.mark.parametrize(
    "text",
    [
        "GET /healthz 200 3ms",
        "ERROR: DATABASE_URL not set",
        "starting worker pid=42 on port 8080",
        "token bucket refilled",
    ],
)
def test_ordinary_lines_are_untouched(text: str) -> None:
    assert redact_text(text) == (text, 0)


def test_key_name_is_kept_for_context() -> None:
    assert redact_text("password=hunter2")[0] == "password=***"
