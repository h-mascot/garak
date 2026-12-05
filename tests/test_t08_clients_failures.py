"""T08: Client output contracts, argument validation, and in-process queue limits."""

from __future__ import annotations

import io
import json
import subprocess
import threading
from types import SimpleNamespace

import pytest

from garak import client
from garak import admin_client
from garak.admin_client import AdminClient, AdminClientError
from garak.client import (
    EXIT_AUTH_OR_SOURCE,
    EXIT_NOT_FOUND_OR_UNSUPPORTED,
    EXIT_OK,
    EXIT_TRANSIENT_OR_TRANSPORT,
    EXIT_USAGE_OR_UNSAFE,
    ClientResult,
    run_get_command,
)
from tests.conftest import TestHarness


REQUEST_IDS = {
    "missing": "req_0123456789abcdef01234567",
    "auth": "req_1123456789abcdef01234567",
    "check": "req_2123456789abcdef01234567",
    "transient": "req_3123456789abcdef01234567",
    "value": "req_4123456789abcdef01234567",
}


def test_t08_cli_exact_bytes_tty_refusal_check_receipt_and_exit_codes(
    monkeypatch: pytest.MonkeyPatch,
):
    value = "first-line-fixture\nsecond-line-no-trailing-nl"
    calls: list[dict[str, object]] = []

    def fake_fetch_secret(**kwargs):
        calls.append(kwargs)
        item_name = kwargs["item_name"]
        if item_name == "does/not-exist":
            return ClientResult(
                exit_code=EXIT_NOT_FOUND_OR_UNSUPPORTED,
                http_status=404,
                request_id=REQUEST_IDS["missing"],
                label="not_found",
            )
        if kwargs["api_key"] == "bad":
            return ClientResult(
                exit_code=EXIT_AUTH_OR_SOURCE,
                http_status=401,
                request_id=REQUEST_IDS["auth"],
                label="unauthorized",
            )
        if kwargs["check"]:
            return ClientResult(
                exit_code=EXIT_OK,
                http_status=200,
                request_id=REQUEST_IDS["check"],
                label="ok",
                ok=True,
            )
        if item_name == "transient/item":
            return ClientResult(
                exit_code=EXIT_TRANSIENT_OR_TRANSPORT,
                http_status=503,
                request_id=REQUEST_IDS["transient"],
                label="unavailable",
            )
        return ClientResult(
            exit_code=EXIT_OK,
            http_status=200,
            request_id=REQUEST_IDS["value"],
            label="ok",
            value=value,
            ok=True,
        )

    monkeypatch.setattr(client, "fetch_secret", fake_fetch_secret)
    env = {"GARAK_URL": "http://127.0.0.1:18443", "GARAK_API_KEY": "fixture-key"}

    # TTY output is refused before the client call.
    out_buf, err_buf = io.BytesIO(), io.StringIO()
    rc = run_get_command(
        item_name="fixture/item",
        env=env,
        stdout_bin=out_buf,
        stderr_txt=err_buf,
        stdout_is_tty=True,
    )
    assert rc == EXIT_USAGE_OR_UNSAFE
    assert out_buf.getvalue() == b""
    assert "refused_tty_output" in err_buf.getvalue()
    assert calls == []

    # Value-free checks remain safe on TTY and never emit the value.
    out_buf, err_buf = io.BytesIO(), io.StringIO()
    rc = run_get_command(
        item_name="fixture/item",
        check=True,
        env=env,
        stdout_bin=out_buf,
        stderr_txt=err_buf,
        stdout_is_tty=True,
    )
    assert rc == EXIT_OK
    assert out_buf.getvalue() == b"ok\n"
    assert value not in out_buf.getvalue().decode("utf-8")

    # Piped output preserves exact UTF-8 bytes and writes a value-free receipt.
    read_fd, write_fd = __import__("os").pipe()
    try:
        out_buf, err_buf = io.BytesIO(), io.StringIO()
        rc = run_get_command(
            item_name="fixture/item",
            env=env,
            receipt_fd=write_fd,
            stdout_bin=out_buf,
            stderr_txt=err_buf,
            stdout_is_tty=False,
        )
        __import__("os").close(write_fd)
        write_fd = -1
        receipt_raw = __import__("os").read(read_fd, 4096)
    finally:
        __import__("os").close(read_fd)
        if write_fd != -1:
            __import__("os").close(write_fd)
    assert rc == EXIT_OK
    assert out_buf.getvalue() == value.encode("utf-8")
    receipt = json.loads(receipt_raw.decode("utf-8"))
    assert receipt == {
        "request_id": REQUEST_IDS["value"],
        "status": 200,
        "ok": True,
        "label": "ok",
    }
    assert value not in receipt_raw.decode("utf-8")

    # Fixed exit mapping stays stable without a transport.
    out_buf, err_buf = io.BytesIO(), io.StringIO()
    assert run_get_command(
        item_name="does/not-exist",
        env=env,
        stdout_bin=out_buf,
        stderr_txt=err_buf,
        stdout_is_tty=False,
    ) == EXIT_NOT_FOUND_OR_UNSUPPORTED
    assert out_buf.getvalue() == b""
    assert "not_found" in err_buf.getvalue()
    assert "request_id=" in err_buf.getvalue()

    out_buf, err_buf = io.BytesIO(), io.StringIO()
    assert run_get_command(
        item_name="fixture/item",
        env={"GARAK_URL": env["GARAK_URL"], "GARAK_API_KEY": "bad"},
        stdout_bin=out_buf,
        stderr_txt=err_buf,
        stdout_is_tty=False,
    ) == EXIT_AUTH_OR_SOURCE

    out_buf, err_buf = io.BytesIO(), io.StringIO()
    assert run_get_command(
        item_name="transient/item",
        env=env,
        stdout_bin=out_buf,
        stderr_txt=err_buf,
        stdout_is_tty=False,
    ) == EXIT_TRANSIENT_OR_TRANSPORT
    assert out_buf.getvalue() == b""


@pytest.mark.parametrize(
    "origin",
    [
        "",
        "ftp://127.0.0.1:18443",
        "http://fixture.invalid/path",
        "http://user:pass@127.0.0.1:18443",
        "http://127.0.0.1:0",
    ],
)
def test_t08_client_rejects_unsafe_origins_without_opening_a_socket(origin: str):
    result = client.fetch_secret(
        broker_url=origin,
        api_key="fixture-key",
        item_name="fixture/item",
    )
    assert result.exit_code == EXIT_USAGE_OR_UNSAFE
    assert result.label in {"missing_configuration", "invalid_broker_url"}


def test_t08_client_ignores_ambient_proxy_and_rejects_redirects_without_socket(
    monkeypatch: pytest.MonkeyPatch,
):
    class FakeResponse:
        def __init__(self, status: int, payload: bytes):
            self.status = status
            self._payload = payload

        def read(self, _limit: int = -1) -> bytes:
            return self._payload

    class FakeConnection:
        def __init__(self, host: str, port: int, timeout: float):
            self.host = host
            self.port = port
            self.timeout = timeout
            self.requests: list[tuple[str, str]] = []
            self.response = FakeResponse(
                200,
                b'{"request_id":"req_5123456789abcdef01234567","value":"synthetic-value"}',
            )

        def request(self, method: str, path: str, **_kwargs):
            self.requests.append((method, path))

        def getresponse(self):
            return self.response

        def close(self):
            return None

    connections: list[FakeConnection] = []

    def make_connection(host: str, port: int, timeout: float):
        connection = FakeConnection(host, port, timeout)
        connections.append(connection)
        return connection

    monkeypatch.setattr(client.http.client, "HTTPConnection", make_connection)
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:9")
    monkeypatch.setenv("ALL_PROXY", "http://proxy.invalid:9")

    result = client.fetch_secret(
        broker_url="http://127.0.0.1:18443",
        api_key="fixture-key",
        item_name="fixture/item",
    )
    assert result.exit_code == EXIT_OK
    assert result.value == "synthetic-value"
    assert len(connections) == 1
    assert (connections[0].host, connections[0].port) == ("127.0.0.1", 18443)
    assert connections[0].requests == [("POST", "/v1/secrets/fetch")]

    redirect_connection = FakeConnection("127.0.0.1", 18443, 1.0)
    redirect_connection.response = FakeResponse(
        302,
        b"",
    )

    def make_redirect_connection(host: str, port: int, timeout: float):
        del host, port, timeout
        connections.append(redirect_connection)
        return redirect_connection

    monkeypatch.setattr(client.http.client, "HTTPConnection", make_redirect_connection)
    redirected = client.fetch_secret(
        broker_url="http://127.0.0.1:18443",
        api_key="fixture-key",
        item_name="fixture/item",
    )
    assert redirected.exit_code == EXIT_TRANSIENT_OR_TRANSPORT
    assert redirected.label == "redirect_rejected"
    assert redirect_connection.requests == [("POST", "/v1/secrets/fetch")]


def test_t08_client_scrubs_unknown_http_error_and_request_marker(
    monkeypatch: pytest.MonkeyPatch,
):
    marker = "marker-http-response-never-printed"

    class FakeResponse:
        status = 500

        def read(self, _limit: int = -1) -> bytes:
            return json.dumps(
                {
                    "error": {"code": marker, "detail": marker},
                    "request_id": marker,
                    "exception": marker,
                }
            ).encode("utf-8")

    class FakeConnection:
        def __init__(self, _host: str, _port: int, _timeout: float = 0.0, **_kwargs):
            pass

        def request(self, _method: str, _path: str, **_kwargs):
            return None

        def getresponse(self):
            return FakeResponse()

        def close(self):
            return None

    monkeypatch.setattr(client.http.client, "HTTPConnection", FakeConnection)
    result = client.fetch_secret(
        broker_url="http://127.0.0.1:18443",
        api_key="synthetic-api-key",
        item_name="synthetic/item",
    )

    assert result.label == "error"
    assert result.request_id is None
    assert marker not in result.label

    out_buf, err_buf = io.BytesIO(), io.StringIO()
    monkeypatch.setattr(client, "fetch_secret", lambda **_kwargs: result)
    assert (
        run_get_command(
            item_name="synthetic/item",
            env={
                "GARAK_URL": "http://127.0.0.1:18443",
                "GARAK_API_KEY": "synthetic-api-key",
            },
            stdout_bin=out_buf,
            stderr_txt=err_buf,
            stdout_is_tty=False,
        )
        == EXIT_TRANSIENT_OR_TRANSPORT
    )
    assert err_buf.getvalue() == "error\n"
    assert marker not in err_buf.getvalue()


def test_t08_admin_client_scrubs_unknown_unix_error_and_request_marker(
    monkeypatch: pytest.MonkeyPatch, tmp_path
):
    marker = "marker-unix-response-never-printed"

    class FakeSocket:
        def __init__(self):
            self.response = json.dumps(
                {
                    "ok": False,
                    "error": {"code": marker, "detail": marker},
                    "request_id": marker,
                }
            ).encode("utf-8") + b"\n"
            self.sent = b""

        def settimeout(self, _value: float) -> None:
            return None

        def connect(self, _path: str) -> None:
            return None

        def sendall(self, payload: bytes) -> None:
            self.sent = payload

        def recv(self, _size: int) -> bytes:
            response, self.response = self.response, b""
            return response

        def close(self) -> None:
            return None

    fake = FakeSocket()
    monkeypatch.setattr(admin_client, "validate_private_file", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(admin_client.socket, "socket", lambda *_args, **_kwargs: fake)

    with pytest.raises(AdminClientError) as exc_info:
        AdminClient(tmp_path / "synthetic-admin.sock").request({"action": "status"})
    assert str(exc_info.value) == "admin_error"
    assert marker not in str(exc_info.value)


def test_t08_admin_client_pagination_and_ack_payload_contract(
    monkeypatch: pytest.MonkeyPatch, tmp_path
):
    calls: list[dict[str, object]] = []

    def capture(_self, payload: dict[str, object]) -> dict[str, object]:
        calls.append(payload)
        return {}

    monkeypatch.setattr(AdminClient, "request", capture)
    admin = AdminClient(tmp_path / "synthetic-admin.sock")
    admin.key_list(limit=3, offset=2)
    admin.alert_ack(event_id="synthetic-event")

    assert calls == [
        {"action": "key.list", "limit": 3, "offset": 2},
        {"action": "alert.ack", "event_id": "synthetic-event"},
    ]


def test_t08_openclaw_hook_preserves_exact_bytes_with_fake_cli(
    monkeypatch: pytest.MonkeyPatch,
):
    from examples import openclaw_hook

    secret_bytes = b"fixture-openclaw\nline-two\n"
    calls: list[tuple[list[str], dict]] = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(stdout=secret_bytes)

    monkeypatch.setattr(openclaw_hook.subprocess, "run", fake_run)
    received: list[bytes] = []
    openclaw_hook.hydrate_secret(
        "fixture/item",
        received.append,
        garak_bin="fixture-garak",
        timeout=3.0,
    )
    assert received == [secret_bytes]
    assert calls == [
        (
            ["fixture-garak", "get", "--", "fixture/item"],
            {
                "check": True,
                "stdout": openclaw_hook.subprocess.PIPE,
                "stderr": openclaw_hook.subprocess.DEVNULL,
                "timeout": 3.0,
            },
        )
    ]


@pytest.mark.parametrize(
    ("failure", "label"),
    [
        (subprocess.TimeoutExpired(["fixture-garak"], 1.0), "openclaw_timeout"),
        (subprocess.CalledProcessError(7, ["fixture-garak"]), "openclaw_fetch_failed"),
        (OSError("fixture child failure"), "openclaw_client_unavailable"),
    ],
)
def test_t08_openclaw_hook_uses_fixed_child_error_labels(
    monkeypatch: pytest.MonkeyPatch, failure: BaseException, label: str
):
    from examples import openclaw_hook

    def fail_run(*_args, **_kwargs):
        raise failure

    monkeypatch.setattr(openclaw_hook.subprocess, "run", fail_run)
    with pytest.raises(openclaw_hook.HookError) as exc_info:
        openclaw_hook.hydrate_secret("fixture/item", lambda _value: None)
    assert str(exc_info.value) == label


def test_t08_bounded_queue_full_returns_503(harness: TestHarness):
    uid = __import__("os").geteuid()
    key = harness.service.admin_create_key(
        agent_id="agent-q", agent_name="Queue", scopes=["*"], peer_uid=uid
    )["token"]

    # Hold worker busy while reads queue up; excess concurrent reads are rejected.
    harness.vault.lookup_delay_seconds = 0.4
    results: list[int] = []
    lock = threading.Lock()

    def do_one() -> None:
        resp = harness.service.handle_fetch(
            peer_ip="127.0.0.1",
            auth_header=f"Bearer {key}",
            content_type="application/json",
            raw_body=json.dumps({"name": "sample/credential"}).encode("utf-8"),
        )
        with lock:
            results.append(resp.status)

    threads = [threading.Thread(target=do_one) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15.0)
    harness.vault.lookup_delay_seconds = 0.0

    assert len(results) == 12
    assert 503 in results
    assert 200 in results
