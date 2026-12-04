"""Safe POSIX HTTP client for Garak fetch and value-free check."""

from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import sys
from dataclasses import dataclass
from typing import Any, BinaryIO, TextIO
from urllib.parse import urlsplit

from garak import DEFAULT_CLIENT_TIMEOUT_SECONDS

EXIT_OK = 0
EXIT_USAGE_OR_UNSAFE = 2
EXIT_AUTH_OR_SOURCE = 3
EXIT_NOT_FOUND_OR_UNSUPPORTED = 4
EXIT_RATE_LIMITED = 5
EXIT_TRANSIENT_OR_TRANSPORT = 6


@dataclass(frozen=True)
class ClientResult:
    exit_code: int
    http_status: int | None
    request_id: str | None
    label: str
    value: str | None = None
    ok: bool = False


def parse_broker_origin(url: str) -> tuple[str, str, int]:
    """Validate and parse GARAK_URL as a strict scheme://host:port origin."""
    if not url or not isinstance(url, str):
        raise ValueError("missing_url")
    parsed = urlsplit(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError("invalid_scheme")
    if parsed.username or parsed.password:
        raise ValueError("userinfo_forbidden")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("origin_must_not_contain_path_or_query")
    if not parsed.hostname:
        raise ValueError("missing_host")
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if port <= 0 or port > 65535:
        raise ValueError("invalid_port")
    return parsed.scheme, parsed.hostname, port


def fetch_secret(
    *,
    broker_url: str,
    api_key: str,
    item_name: str,
    field_name: str | None = None,
    check: bool = False,
    timeout: float = DEFAULT_CLIENT_TIMEOUT_SECONDS,
) -> ClientResult:
    """Perform a single fetch or value-free check against Garak without proxies or redirects."""
    if not broker_url or not api_key:
        return ClientResult(
            exit_code=EXIT_USAGE_OR_UNSAFE,
            http_status=None,
            request_id=None,
            label="missing_configuration",
        )
    if not item_name:
        return ClientResult(
            exit_code=EXIT_USAGE_OR_UNSAFE,
            http_status=None,
            request_id=None,
            label="missing_item_name",
        )
    try:
        scheme, host, port = parse_broker_origin(broker_url)
    except ValueError:
        return ClientResult(
            exit_code=EXIT_USAGE_OR_UNSAFE,
            http_status=None,
            request_id=None,
            label="invalid_broker_url",
        )

    payload: dict[str, Any] = {"name": item_name}
    if field_name is not None:
        payload["selector"] = {"kind": "custom", "name": field_name}
    if check:
        payload["check"] = True

    body_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": str(len(body_bytes)),
        "Accept": "application/json",
        "Connection": "close",
    }

    # Direct http.client connection ignores all ambient HTTP_PROXY/HTTPS_PROXY variables
    # and NEVER follows HTTP 3xx redirects.
    conn: http.client.HTTPConnection
    if scheme == "https":
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)

    try:
        conn.request("POST", "/v1/secrets/fetch", body=body_bytes, headers=headers)
        resp = conn.getresponse()
        status = int(resp.status)
        # Bound response read (64 KiB value + JSON envelope overhead).
        raw_resp = resp.read(256 * 1024)
    except (socket.timeout, TimeoutError):
        return ClientResult(
            exit_code=EXIT_TRANSIENT_OR_TRANSPORT,
            http_status=None,
            request_id=None,
            label="timeout",
        )
    except (http.client.HTTPException, OSError):
        return ClientResult(
            exit_code=EXIT_TRANSIENT_OR_TRANSPORT,
            http_status=None,
            request_id=None,
            label="transport_error",
        )
    finally:
        try:
            conn.close()
        except Exception:
            pass

    if 300 <= status < 400:
        return ClientResult(
            exit_code=EXIT_TRANSIENT_OR_TRANSPORT,
            http_status=status,
            request_id=None,
            label="redirect_rejected",
        )

    request_id: str | None = None
    data: dict[str, Any] | None = None
    try:
        parsed = json.loads(raw_resp.decode("utf-8"))
        if isinstance(parsed, dict):
            data = parsed
            rid = parsed.get("request_id")
            if isinstance(rid, str):
                request_id = rid
    except Exception:
        data = None

    if status == 200:
        if data is None:
            return ClientResult(
                exit_code=EXIT_TRANSIENT_OR_TRANSPORT,
                http_status=status,
                request_id=request_id,
                label="invalid_response",
            )
        if check:
            if data.get("ok") is True:
                return ClientResult(
                    exit_code=EXIT_OK,
                    http_status=status,
                    request_id=request_id,
                    label="ok",
                    ok=True,
                )
            return ClientResult(
                exit_code=EXIT_TRANSIENT_OR_TRANSPORT,
                http_status=status,
                request_id=request_id,
                label="invalid_response",
            )
        val = data.get("value")
        if isinstance(val, str):
            return ClientResult(
                exit_code=EXIT_OK,
                http_status=status,
                request_id=request_id,
                label="ok",
                value=val,
                ok=True,
            )
        return ClientResult(
            exit_code=EXIT_TRANSIENT_OR_TRANSPORT,
            http_status=status,
            request_id=request_id,
            label="invalid_response",
        )

    err_code = "error"
    if isinstance(data, dict) and isinstance(data.get("error"), dict):
        code_val = data["error"].get("code")
        if isinstance(code_val, str) and code_val:
            err_code = code_val

    if status in (401, 403):
        return ClientResult(
            exit_code=EXIT_AUTH_OR_SOURCE,
            http_status=status,
            request_id=request_id,
            label=err_code,
        )
    if status in (400, 404, 409):
        return ClientResult(
            exit_code=EXIT_NOT_FOUND_OR_UNSUPPORTED,
            http_status=status,
            request_id=request_id,
            label=err_code,
        )
    if status == 429:
        return ClientResult(
            exit_code=EXIT_RATE_LIMITED,
            http_status=status,
            request_id=request_id,
            label=err_code,
        )
    return ClientResult(
        exit_code=EXIT_TRANSIENT_OR_TRANSPORT,
        http_status=status,
        request_id=request_id,
        label=err_code,
    )


def write_receipt(receipt_fd: int, result: ClientResult) -> None:
    """Write a value-free QA receipt JSON line to the requested file descriptor."""
    receipt = {
        "request_id": result.request_id,
        "status": result.http_status,
        "ok": result.ok,
        "label": result.label,
    }
    raw = (json.dumps(receipt, separators=(",", ":")) + "\n").encode("utf-8")
    os.write(receipt_fd, raw)


def run_get_command(
    *,
    item_name: str,
    field_name: str | None = None,
    check: bool = False,
    timeout: float = DEFAULT_CLIENT_TIMEOUT_SECONDS,
    receipt_fd: int | None = None,
    env: dict[str, str] | None = None,
    stdout_bin: BinaryIO | None = None,
    stderr_txt: TextIO | None = None,
    stdout_is_tty: bool | None = None,
) -> int:
    """Execute `garak get` with TTY refusal, raw UTF-8 pipe output, and fixed failure labels."""
    env_map = os.environ if env is None else env
    out_b = sys.stdout.buffer if stdout_bin is None else stdout_bin
    err_t = sys.stderr if stderr_txt is None else stderr_txt
    is_tty = sys.stdout.isatty() if stdout_is_tty is None else stdout_is_tty

    if not check and is_tty:
        err_t.write("refused_tty_output\n")
        err_t.flush()
        return EXIT_USAGE_OR_UNSAFE

    broker_url = env_map.get("GARAK_URL", "")
    api_key = env_map.get("GARAK_API_KEY", "")
    if not broker_url or not api_key:
        err_t.write("missing_env\n")
        err_t.flush()
        return EXIT_USAGE_OR_UNSAFE

    result = fetch_secret(
        broker_url=broker_url,
        api_key=api_key,
        item_name=item_name,
        field_name=field_name,
        check=check,
        timeout=timeout,
    )

    if receipt_fd is not None:
        try:
            write_receipt(receipt_fd, result)
        except OSError:
            pass

    if result.exit_code == EXIT_OK:
        if check:
            out_b.write(b"ok\n")
            out_b.flush()
        else:
            assert result.value is not None
            # Exact UTF-8 bytes with NO added newline!
            out_b.write(result.value.encode("utf-8"))
            out_b.flush()
        return EXIT_OK

    if result.request_id:
        err_t.write(f"{result.label} request_id={result.request_id}\n")
    else:
        err_t.write(f"{result.label}\n")
    err_t.flush()
    return result.exit_code
