"""OpenAI-compatible AAG client: redact first, then stream SSE from the provider."""

from __future__ import annotations

import httpx
import pytest

from secaudit_core.aag_client import (
    AagClientError,
    chat_completions_url,
    complete_chat,
    system_prompt,
    token_limit,
)


class _Response:
    def __init__(
        self,
        status_code: int,
        *,
        lines: list[str] | None = None,
        payload: object | None = None,
        content_type: str = "text/event-stream",
    ) -> None:
        self.status_code = status_code
        self.headers = {"content-type": content_type}
        self._lines = lines or []
        self._payload = payload

    def json(self) -> object:
        return self._payload

    def iter_lines(self):
        yield from self._lines


class _Stream:
    def __init__(self, response: _Response) -> None:
        self._response = response

    def __enter__(self) -> _Response:
        return self._response

    def __exit__(self, *args: object) -> bool:
        return False


class _Client:
    calls: list[dict] = []
    script: list[object] = []

    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs

    def __enter__(self) -> "_Client":
        return self

    def __exit__(self, *args: object) -> bool:
        return False

    def stream(self, method: str, url: str, json: dict, headers: dict) -> _Stream:
        _Client.calls.append(
            {"method": method, "url": url, "json": json, "headers": dict(headers), "client": self.kwargs}
        )
        step = _Client.script.pop(0)
        if isinstance(step, Exception):
            raise step
        return _Stream(step)  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def _reset_client(monkeypatch: pytest.MonkeyPatch) -> None:
    _Client.calls = []
    _Client.script = []
    monkeypatch.setattr(httpx, "Client", _Client)


def _ok_stream(text: str = "advisory text") -> _Response:
    return _Response(
        200,
        lines=[
            f'data: {{"choices":[{{"delta":{{"content":"{text}"}}}}]}}',
            "data: [DONE]",
        ],
    )


def test_chat_url_appends_v1_once() -> None:
    assert chat_completions_url("http://10.1.2.3:11434") == "http://10.1.2.3:11434/v1/chat/completions"
    assert chat_completions_url("https://1.1.1.1/v1") == "https://1.1.1.1/v1/chat/completions"


def test_generate_keeps_room_for_the_script() -> None:
    assert token_limit("generate", 2000) == 8192
    assert token_limit("generate", 16000) == 16000
    assert token_limit("explain", 2000) == 4000
    generate = system_prompt("generate")
    assert "performs the check" in generate
    assert "overview as several sentences" in generate


def test_system_prompts_differ_by_kind() -> None:
    explain = system_prompt("explain")
    assert explain != system_prompt("generate")
    assert "one sentence" not in explain
    assert "Do not invent a parameter" in explain
    with pytest.raises(AagClientError):
        system_prompt("chat")


def test_secret_is_redacted_before_http() -> None:
    _Client.script = [_ok_stream()]
    text = complete_chat(
        provider="internal",
        base_url="http://10.1.2.3:11434",
        model="qwen",
        fragment="explain password=s3cret-value please",
        kind="explain",
        retry_on_network_error=False,
    )
    assert text.text == "advisory text"
    body = _Client.calls[0]["json"]
    dumped = str(body)
    assert "s3cret-value" not in dumped
    assert "[REDACTED]" in dumped
    assert body["stream"] is True
    assert "password=[REDACTED]" in body["messages"][1]["content"]


def test_external_key_stays_out_of_body_and_errors() -> None:
    key = "sk-live-abc123"
    _Client.script = [httpx.ConnectError(f"dial {key}")]
    with pytest.raises(AagClientError) as caught:
        complete_chat(
            provider="external",
            base_url="https://1.1.1.1",
            model="gpt",
            fragment="explain the finding",
            kind="explain",
            api_key=key,
            retry_on_network_error=False,
        )
    assert key not in str(caught.value)
    body = str(_Client.calls[0]["json"])
    assert key not in body
    assert _Client.calls[0]["headers"]["Authorization"] == f"Bearer {key}"


def test_external_http_is_rejected_without_a_call() -> None:
    with pytest.raises(AagClientError, match="https"):
        complete_chat(
            provider="external",
            base_url="http://1.1.1.1",
            model="gpt",
            fragment="find hosts named db",
            kind="explain",
            api_key="sk-live-abc123",
        )
    assert _Client.calls == []


def test_provider_error_includes_the_safe_reason() -> None:
    _Client.script = [_Response(400, payload={"error": {"message": "Invalid max_tokens value"}}, content_type="application/json")]
    with pytest.raises(AagClientError, match="Invalid max_tokens value") as caught:
        complete_chat(
            provider="external",
            base_url="https://1.1.1.1/v1",
            model="gpt",
            fragment="explain the finding",
            kind="explain",
            api_key="sk-live-abc123",
            retry_on_network_error=False,
        )
    assert caught.value.error_code == "http_400"


def test_completion_keeps_the_token_count() -> None:
    _Client.script = [
        _Response(
            200,
            lines=[
                'data: {"choices":[{"delta":{"content":"advisory text"}}],"usage":{"total_tokens":48}}',
                "data: [DONE]",
            ],
        )
    ]
    result = complete_chat(
        provider="internal",
        base_url="http://10.1.2.3:11434",
        model="qwen",
        fragment="one paragraph",
        kind="explain",
        retry_on_network_error=False,
    )
    assert result.text == "advisory text"
    assert result.token_count == 48


def test_provider_error_body_is_not_returned() -> None:
    key = "sk-live-abc123"
    _Client.script = [_Response(500, payload={"error": key}, content_type="application/json")]
    with pytest.raises(AagClientError, match="Provider returned an error") as caught:
        complete_chat(
            provider="external",
            base_url="https://1.1.1.1/v1",
            model="gpt",
            fragment="find hosts named db",
            kind="explain",
            api_key=key,
            retry_on_network_error=False,
        )
    assert key not in str(caught.value)


def test_network_error_retries_once() -> None:
    _Client.script = [httpx.ConnectError("reset"), _ok_stream()]
    text = complete_chat(
        provider="internal",
        base_url="http://10.1.2.3:11434",
        model="qwen",
        fragment="one paragraph",
        kind="explain",
        retry_on_network_error=True,
    )
    assert text.text == "advisory text"
    assert len(_Client.calls) == 2
    assert _Client.calls[0]["client"]["follow_redirects"] is False


def test_cancel_aborts_the_stream() -> None:
    _Client.script = [_ok_stream("partial")]
    with pytest.raises(AagClientError) as caught:
        complete_chat(
            provider="internal",
            base_url="http://10.1.2.3:11434",
            model="qwen",
            fragment="one paragraph",
            kind="explain",
            retry_on_network_error=False,
            should_cancel=lambda: True,
        )
    assert caught.value.error_code == "cancelled"


def test_idle_timeout_uses_read_timeout() -> None:
    _Client.script = [_ok_stream()]
    complete_chat(
        provider="internal",
        base_url="http://10.1.2.3:11434",
        model="qwen",
        fragment="one paragraph",
        kind="explain",
        timeout_seconds=120,
        idle_read_timeout_seconds=45,
        retry_on_network_error=False,
    )
    timeout = _Client.calls[0]["client"]["timeout"]
    assert timeout.read == 45.0
