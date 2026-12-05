"""Fail-closed adapters for optional alert delivery routes."""

from __future__ import annotations

import errno
import ipaddress
import json
import math
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit


INVALID_DELIVERY_CONFIGURATION = "invalid_delivery_configuration"
_DEFAULT_TIMEOUT_SECONDS = 10.0
_MINIMAL_ENV = {"PATH": os.defpath}
_MISSING = object()
_WEBHOOK_EXIT_FAILED = 71
_WEBHOOK_EXIT_UNREACHABLE = 72
_WEBHOOK_EXIT_TIMEOUT = 73


class ReceiverFailedError(RuntimeError):
    """The configured receiver rejected or failed an alert."""


class ReceiverUnreachableError(RuntimeError):
    """The configured receiver could not be reached."""


class ReceiverTimeoutError(RuntimeError):
    """The configured receiver exceeded its deadline."""


class DeliveryAdapterError(RuntimeError):
    """The isolated webhook adapter failed without a receiver result."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Any,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, "redirect_rejected", headers, fp)


def _payload_bytes(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
        "utf-8"
    )


def _post_webhook(url: str, payload: dict[str, Any], timeout: float) -> None:
    """POST one JSON payload without proxying, redirecting, or reading a body."""
    request = urllib.request.Request(
        url,
        data=_payload_bytes(payload),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            status = int(response.getcode())
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        exc.close()
    if not 200 <= status < 300:
        raise RuntimeError("webhook_http_status")


def _webhook_child_main() -> None:
    envelope = json.load(sys.stdin)
    try:
        _post_webhook(
            envelope["url"],
            envelope["payload"],
            float(envelope["timeout_seconds"]),
        )
    except RuntimeError as exc:
        if str(exc) == "webhook_http_status":
            raise SystemExit(_WEBHOOK_EXIT_FAILED) from None
        raise SystemExit(1) from None
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", None)
        if (
            isinstance(reason, TimeoutError)
            or getattr(reason, "errno", None) == errno.ETIMEDOUT
        ):
            raise SystemExit(_WEBHOOK_EXIT_TIMEOUT) from None
        raise SystemExit(_WEBHOOK_EXIT_UNREACHABLE) from None
    except TimeoutError:
        raise SystemExit(_WEBHOOK_EXIT_TIMEOUT) from None


def _command_notifier(argv: tuple[str, ...], timeout: float) -> Callable[[dict[str, Any]], None]:
    def notify(payload: dict[str, Any]) -> None:
        subprocess.run(
            list(argv),
            input=_payload_bytes(payload),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=dict(_MINIMAL_ENV),
            shell=False,
            timeout=timeout,
            check=True,
        )

    return notify


def _webhook_notifier(url: str, timeout: float) -> Callable[[dict[str, Any]], None]:
    script = str(Path(__file__).resolve())

    def notify(payload: dict[str, Any]) -> None:
        envelope = {
            "url": url,
            "payload": payload,
            "timeout_seconds": timeout,
        }
        try:
            subprocess.run(
                [sys.executable, "-I", script, "--webhook-child"],
                input=(json.dumps(envelope, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
                    "utf-8"
                ),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=dict(_MINIMAL_ENV),
                shell=False,
                timeout=timeout,
                check=True,
            )
        except subprocess.CalledProcessError as exc:
            if exc.returncode == _WEBHOOK_EXIT_FAILED:
                raise ReceiverFailedError from exc
            if exc.returncode == _WEBHOOK_EXIT_UNREACHABLE:
                raise ReceiverUnreachableError from exc
            if exc.returncode == _WEBHOOK_EXIT_TIMEOUT:
                raise ReceiverTimeoutError from exc
            raise DeliveryAdapterError from exc

    return notify


def _timeout(raw: Any) -> float | None:
    if raw is _MISSING:
        return _DEFAULT_TIMEOUT_SECONDS
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    try:
        value = float(raw)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(value) or not 1.0 <= value <= 60.0:
        return None
    return value


def _webhook_url(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw or any(ord(c) < 0x20 or c.isspace() for c in raw):
        return None
    try:
        parts = urlsplit(raw)
        hostname = parts.hostname
        _ = parts.port
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if parts.scheme == "http":
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            return None
        if not (address.version == 4 and address.is_loopback or address == ipaddress.IPv6Address("::1")):
            return None
    return raw


def build_notifier(
    raw_delivery: Any,
) -> tuple[Callable[[dict[str, Any]], None] | None, str | None]:
    """Build a safe alert notifier, or return a fixed diagnostic on bad config."""
    if raw_delivery is None:
        return None, None
    if not isinstance(raw_delivery, dict):
        return None, INVALID_DELIVERY_CONFIGURATION

    kind = raw_delivery.get("type", "none")
    if kind is None:
        return None, INVALID_DELIVERY_CONFIGURATION
    if "timeout_seconds" in raw_delivery and "timeout" in raw_delivery:
        return None, INVALID_DELIVERY_CONFIGURATION
    timeout = _timeout(raw_delivery.get("timeout_seconds", raw_delivery.get("timeout", _MISSING)))
    if timeout is None:
        return None, INVALID_DELIVERY_CONFIGURATION
    if kind == "none":
        if set(raw_delivery) - {"type", "timeout_seconds", "timeout"}:
            return None, INVALID_DELIVERY_CONFIGURATION
        return None, None
    if kind == "command":
        if set(raw_delivery) - {"type", "command", "timeout_seconds", "timeout"}:
            return None, INVALID_DELIVERY_CONFIGURATION
        argv = raw_delivery.get("command")
        if (
            not isinstance(argv, list)
            or not argv
            or any(not isinstance(part, str) or not part or "\x00" in part for part in argv)
        ):
            return None, INVALID_DELIVERY_CONFIGURATION
        return _command_notifier(tuple(argv), timeout), None
    if kind == "webhook":
        if set(raw_delivery) - {"type", "webhook_url", "timeout_seconds", "timeout"}:
            return None, INVALID_DELIVERY_CONFIGURATION
        url = _webhook_url(raw_delivery.get("webhook_url"))
        if url is None:
            return None, INVALID_DELIVERY_CONFIGURATION
        return _webhook_notifier(url, timeout), None
    return None, INVALID_DELIVERY_CONFIGURATION


if __name__ == "__main__" and len(sys.argv) == 2 and sys.argv[1] == "--webhook-child":
    _webhook_child_main()
