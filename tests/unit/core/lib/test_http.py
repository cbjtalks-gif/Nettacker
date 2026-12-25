import asyncio

from nettacker.core.lib import http as http_module
from nettacker.core.lib.http import (
    HttpEngine,
    perform_request_action,
    response_conditions_matched,
    send_request,
)


class _FakeContent:
    def __init__(self, payload: bytes):
        self._payload = payload

    async def read(self):
        return self._payload


class _FakeResponse:
    def __init__(
        self,
        status=200,
        reason="OK",
        url="http://example.com",
        content=b"ok",
        headers=None,
    ):
        self.status = status
        self.reason = reason
        self.url = url
        self.content = _FakeContent(content)
        self.headers = headers or {"Server": "nginx"}

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _FakeSession:
    def __init__(self, response):
        self._response = response
        self.last_kwargs = None

    def get(self, **kwargs):
        self.last_kwargs = kwargs
        return self._response

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


def test_perform_request_action_and_send_request(monkeypatch):
    fake_resp = _FakeResponse(
        status=200,
        reason="OK",
        url="http://example.com/test",
        content=b"hello",
        headers={"X-Powered-By": "Python"},
    )
    fake_session = _FakeSession(fake_resp)
    monkeypatch.setattr(http_module.aiohttp, "ClientSession", lambda: fake_session)

    direct = asyncio.run(
        perform_request_action(fake_session.get, {"url": "http://example.com/test"})
    )
    assert direct["status_code"] == "200"
    assert direct["content"] == b"hello"
    assert direct["headers"] == {"X-Powered-By": "Python"}

    via_send = asyncio.run(send_request({"url": "http://example.com/test"}, "get"))
    assert via_send["url"] == "http://example.com/test"
    assert via_send["reason"] == "OK"


def test_response_conditions_matched_empty_and_and_logic():
    assert response_conditions_matched({}, []) == {}

    sub_step = {
        "response": {
            "condition_type": "and",
            "log": "Found status response_dependent",
            "conditions": {
                "status_code": {"regex": "200", "reverse": False},
                "content": {"regex": "welcome", "reverse": False},
                "headers": {
                    "Server": {"regex": "nginx", "reverse": False},
                },
            },
        }
    }
    response = {
        "status_code": "200",
        "content": "welcome home",
        "reason": "OK",
        "url": "http://example.com",
        "headers": {"server": "nginx/1.24"},
        "responsetime": 0.05,
    }

    matched = response_conditions_matched(sub_step, response)
    assert matched["status_code"] == ["200"]
    assert matched["content"] == ["welcome"]
    assert matched["headers"]["Server"] == ["nginx"]
    assert "log" in matched


def test_response_conditions_matched_or_and_missing_header():
    sub_step = {
        "response": {
            "condition_type": "or",
            "conditions": {
                "status_code": {"regex": "404", "reverse": False},
                "headers": {
                    "X-Missing": {"regex": "abc", "reverse": False},
                },
            },
        }
    }
    response = {
        "status_code": "200",
        "content": "ok",
        "reason": "OK",
        "url": "http://example.com",
        "headers": {},
        "responsetime": 0.02,
    }
    assert response_conditions_matched(sub_step, response) == {}


def test_http_engine_run_handles_missing_headers_key(monkeypatch):
    engine = HttpEngine()
    monkeypatch.setattr(engine, "process_conditions", lambda *args: args[5])

    async def fake_send_request(request_options, method):
        assert request_options["headers"]["X-Custom"] == "test-val"
        assert request_options["headers"]["User-Agent"] == "CustomUA/1.0"
        return {
            "status_code": "200",
            "content": b"ok",
            "reason": "OK",
            "url": "http://example.com",
            "headers": {"Server": "nginx"},
            "responsetime": 0.01,
        }

    monkeypatch.setattr(http_module, "send_request", fake_send_request)

    sub_step = {
        "method": "get",
        "url": "http://example.com",
        "response": {
            "condition_type": "and",
            "conditions": {
                "status_code": {"regex": "200", "reverse": False},
            },
        },
    }
    options = {
        "http_header": ["X-Custom: test-val"],
        "user_agent": "random_user_agent",
        "user_agents": ["CustomUA/1.0"],
        "retries": 1,
    }

    result = engine.run(
        sub_step=sub_step,
        module_name="test_scan",
        target="example.com",
        scan_id="scan-1",
        options=options,
        process_number=0,
        module_thread_number=1,
        total_module_thread_number=1,
        request_number_counter=1,
        total_number_of_requests=1,
    )

    assert result["status_code"] == "200"
    assert sub_step["response"]["conditions_results"]["status_code"] == ["200"]
