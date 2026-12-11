"""Multi-listener IPv4 HTTP server with accept-time peer filtering, bounded header reading, and concurrency caps."""

from __future__ import annotations

import email.message
import json
import queue
import secrets
import select
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from garak.config import ListenerAddress
from garak.errors import ConfigError
from garak.service import GarakService, HttpResponse

MAX_REQUEST_LINE_BYTES = 2048
MAX_HEADER_LINE_BYTES = 8192
MAX_TOTAL_HEADER_BYTES = 32768
MAX_HEADERS = 64
MAX_CONCURRENT_CONNECTIONS = 64
HEADER_READ_DEADLINE_SECONDS = 15.0
SOCKET_READ_TIMEOUT = 15.0

_ALLOWED_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
)
# Every secret-bearing route is POST-only with a JSON body; the service method
# name is resolved here so the transport never builds a path from input.
_POST_ROUTES = {
    "/v1/secrets/fetch": "handle_fetch",
    "/v1/secrets/create": "handle_create",
    "/v1/secrets/rename": "handle_rename",
    "/v1/secrets/search": "handle_search",
    "/v1/secrets/list": "handle_list",
}


def _new_transport_request_id() -> str:
    return f"req_{secrets.token_hex(12)}"


def _start_disconnect_watcher(
    conn: socket.socket,
) -> tuple[threading.Event, threading.Event, threading.Thread]:
    """Monitor client socket for EOF/reset so queued or pre-release reads cancel promptly."""
    cancel_event = threading.Event()
    stop_event = threading.Event()

    def _watch() -> None:
        while not stop_event.is_set():
            try:
                rlist, _wlist, xlist = select.select([conn], [], [conn], 0.05)
            except (OSError, ValueError):
                if not stop_event.is_set():
                    cancel_event.set()
                break
            if stop_event.is_set():
                break
            if xlist:
                cancel_event.set()
                break
            if rlist:
                try:
                    peeked = conn.recv(1, socket.MSG_PEEK)
                except BlockingIOError:
                    continue
                except OSError:
                    if not stop_event.is_set():
                        cancel_event.set()
                    break
                if peeked == b"":
                    cancel_event.set()
                    break
                # Unexpected extra bytes on a Connection: close socket; avoid busy-spinning.
                stop_event.wait(0.05)

    t = threading.Thread(target=_watch, name="garak-disconnect-watch", daemon=True)
    t.start()
    return cancel_event, stop_event, t


class _GarakHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    address_family = socket.AF_INET

    def __init__(
        self,
        server_address: tuple[str, int],
        service: GarakService,
        *,
        max_connections: int = MAX_CONCURRENT_CONNECTIONS,
        header_read_deadline: float = HEADER_READ_DEADLINE_SECONDS,
    ) -> None:
        self.service = service
        self.header_read_deadline = header_read_deadline
        self._conn_sem = threading.BoundedSemaphore(max_connections)
        self._denied_queue: queue.Queue[str | None] = queue.Queue(maxsize=256)
        self._denied_coalesce_lock = threading.Lock()
        self._denied_last_enqueued: dict[str, float] = {}
        self._denied_worker = threading.Thread(
            target=self._run_denied_peer_worker,
            name="garak-denied-peer-audit",
            daemon=True,
        )
        self._denied_worker.start()
        super().__init__(server_address, _GarakRequestHandler)

    def _run_denied_peer_worker(self) -> None:
        while True:
            peer_ip = self._denied_queue.get()
            if peer_ip is None:
                break
            try:
                self.service.check_peer_allowed(peer_ip, _new_transport_request_id())
            except Exception:
                pass

    def _enqueue_denied_peer(self, peer_ip: str) -> None:
        now = time.monotonic()
        with self._denied_coalesce_lock:
            last = self._denied_last_enqueued.get(peer_ip)
            if last is not None and (now - last) < 1.0:
                return
            self._denied_last_enqueued[peer_ip] = now
            if len(self._denied_last_enqueued) > 1024:
                self._denied_last_enqueued.clear()
        try:
            self._denied_queue.put_nowait(peer_ip)
        except queue.Full:
            pass

    def server_bind(self) -> None:
        # Strict IPv4 explicit address bind — never wildcard.
        host, _port = self.server_address
        if host in ("", "0.0.0.0", "::"):
            raise ConfigError("listeners", "wildcard_bind")
        super().server_bind()

    def verify_request(self, request: Any, client_address: Any) -> bool:
        """Reject unlisted peers and excess connections at accept time before HTTP parsing."""
        peer_ip = str(client_address[0])
        if peer_ip not in self.service.config.allowed_peers:
            self._enqueue_denied_peer(peer_ip)
            return False
        if not self._conn_sem.acquire(blocking=False):
            return False
        return True

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()

    def server_close(self) -> None:
        try:
            self._denied_queue.put_nowait(None)
        except queue.Full:
            pass
        self._denied_worker.join(timeout=1.0)
        super().server_close()

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Never dump tracebacks, request data, or secret-bearing frames to launchd stderr.
        return


class _GarakRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Garak"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(SOCKET_READ_TIMEOUT)

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        # Never log raw HTTP request lines, paths, headers, or bodies!
        return

    def log_message(self, format: str, *args: Any) -> None:
        # Never log raw HTTP request lines, paths, headers, or bodies!
        return

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        # Fixed JSON error with zero reflection of request line, path, query, or message.
        # Always emit HTTP/1.1 headers even when request parsing failed early.
        self.request_version = self.protocol_version
        if not hasattr(self, "command"):
            self.command = ""
        if not hasattr(self, "requestline"):
            self.requestline = ""
        if code == 431:
            status = 431
            public_code = "bad_request"
        elif code in (405, 501):
            status = 405
            public_code = "method_not_allowed"
        elif 400 <= code < 500:
            status = 400
            public_code = "bad_request"
        else:
            status = 503
            public_code = "unavailable"
        self._send_http_response(
            HttpResponse(
                status=status,
                body={
                    "error": {"code": public_code},
                    "request_id": _new_transport_request_id(),
                },
                headers={"Cache-Control": "no-store"},
            )
        )

    def _readline_bounded(
        self, *, max_bytes: int, deadline: float
    ) -> tuple[bytes, bool]:
        """Read at most max_bytes + 1 bytes before whole-request deadline.

        Returns (data, is_oversized). Never reads unbounded data from slow or
        malicious peers.
        """
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("header_read_deadline_exceeded")
        self.connection.settimeout(rem)
        line = self.rfile.readline(max_bytes + 1)
        if not line:
            return b"", False
        if len(line) > max_bytes or (len(line) == max_bytes and not line.endswith(b"\n")):
            return line, True
        return line, False

    def _read_exact_bounded(self, length: int, *, deadline: float) -> bytes | None:
        chunks: list[bytes] = []
        remaining_bytes = length
        while remaining_bytes > 0:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("body_read_deadline_exceeded")
            self.connection.settimeout(rem)
            chunk = self.rfile.read(remaining_bytes)
            if not chunk:
                return None
            chunks.append(chunk)
            remaining_bytes -= len(chunk)
        return b"".join(chunks)

    def handle_one_request(self) -> None:
        """Read and validate request line + headers with strict byte, count, and deadline caps."""
        self.close_connection = True
        self.request_version = self.protocol_version
        self.command = ""
        self.requestline = ""
        self.path = ""
        self.headers = email.message.Message()

        deadline = time.monotonic() + float(
            getattr(self.server, "header_read_deadline", HEADER_READ_DEADLINE_SECONDS)
        )
        try:
            raw_reqline, oversized = self._readline_bounded(
                max_bytes=MAX_REQUEST_LINE_BYTES, deadline=deadline
            )
            if not raw_reqline:
                return
            if oversized:
                self.send_error(400)
                return

            try:
                reqline_str = raw_reqline.decode("iso-8859-1").rstrip("\r\n")
            except UnicodeDecodeError:
                self.send_error(400)
                return

            parts = reqline_str.split()
            if len(parts) != 3:
                self.send_error(400)
                return
            method, target, version = parts
            if version not in ("HTTP/1.0", "HTTP/1.1"):
                self.send_error(400)
                return
            if not method.isascii() or not method.isalpha():
                self.send_error(400)
                return

            self.command = method
            self.path = target
            self.request_version = version

            # Bounded streaming header reader: caps per-line bytes, total header bytes,
            # header count, and whole-request wall time BEFORE admitting the request.
            total_bytes = len(raw_reqline)
            header_count = 0
            headers = email.message.Message()

            while True:
                remaining_budget = MAX_TOTAL_HEADER_BYTES - total_bytes
                if remaining_budget <= 0:
                    self.send_error(431)
                    return
                line_cap = min(MAX_HEADER_LINE_BYTES, remaining_budget)
                hline, h_oversized = self._readline_bounded(
                    max_bytes=line_cap, deadline=deadline
                )
                if not hline:
                    self.send_error(400)
                    return
                if h_oversized:
                    self.send_error(431)
                    return
                total_bytes += len(hline)
                if total_bytes > MAX_TOTAL_HEADER_BYTES:
                    self.send_error(431)
                    return
                if hline in (b"\r\n", b"\n"):
                    break

                header_count += 1
                if header_count > MAX_HEADERS:
                    self.send_error(431)
                    return

                # Reject obs-fold (header line starting with whitespace) and malformed lines.
                if hline[:1] in (b" ", b"\t") or b":" not in hline:
                    self.send_error(400)
                    return
                raw_name, raw_val = hline.split(b":", 1)
                try:
                    name = raw_name.decode("ascii")
                    val = raw_val.decode("iso-8859-1").strip()
                except UnicodeDecodeError:
                    self.send_error(400)
                    return
                if not name or any(c.isspace() or ord(c) < 0x21 or ord(c) > 0x7E for c in name):
                    self.send_error(400)
                    return
                headers.add_header(name, val)

            self.headers = headers
            if method not in _ALLOWED_HTTP_METHODS:
                self.send_error(405)
                return
            self._dispatch(method, read_deadline=deadline)
        except (TimeoutError, socket.timeout):
            self.send_error(400)
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True
        except Exception:
            self.send_error(503)

    def _peer_ip(self) -> str:
        # Kernel peer address ONLY. Ignore X-Forwarded-For, Forwarded, X-Real-IP, etc.
        return str(self.client_address[0])

    def _send_http_response(self, resp: HttpResponse) -> None:
        payload = json.dumps(
            resp.body, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        try:
            self.send_response(resp.status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            for k, v in resp.headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)
            self.wfile.flush()
            try:
                self.connection.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.close_connection = True

    def _dispatch(self, method: str, *, read_deadline: float) -> None:
        try:
            self._dispatch_inner(method, read_deadline=read_deadline)
        except (TimeoutError, socket.timeout):
            self.send_error(400)
        except Exception:
            self._send_http_response(
                HttpResponse(
                    status=503,
                    body={
                        "error": {"code": "unavailable"},
                        "request_id": _new_transport_request_id(),
                    },
                    headers={"Cache-Control": "no-store"},
                )
            )

    def _dispatch_inner(self, method: str, *, read_deadline: float) -> None:
        service: GarakService = self.server.service  # type: ignore[attr-defined]
        peer_ip = self._peer_ip()

        if len(self.path.encode("utf-8", errors="replace")) > MAX_REQUEST_LINE_BYTES:
            resp = service.handle_unknown_route(peer_ip)
            self._send_http_response(resp)
            return

        parsed = urlsplit(self.path)
        path = parsed.path

        if path == "/health":
            if method != "GET":
                resp = service.handle_unknown_route(peer_ip, method_not_allowed=True)
            else:
                resp = service.handle_health(peer_ip)
            self._send_http_response(resp)
            return

        handler_name = _POST_ROUTES.get(path)
        if handler_name is not None:
            if method != "POST":
                resp = service.handle_unknown_route(peer_ip, method_not_allowed=True)
                self._send_http_response(resp)
                return

            # Reject Transfer-Encoding: chunked if oversized or read bounded body.
            if self.headers.get("Transfer-Encoding"):
                raw_body: bytes = b"\x00" * (service.config.max_body_bytes + 1)
            else:
                cl_raw = self.headers.get("Content-Length")
                if cl_raw is not None:
                    try:
                        cl = int(cl_raw.strip())
                    except ValueError:
                        cl = service.config.max_body_bytes + 1
                    if cl < 0 or cl > service.config.max_body_bytes:
                        # Do not read unbounded body; pass sentinel > max_body_bytes
                        # so peer & auth precedence still runs before 400.
                        raw_body = b"x" * (service.config.max_body_bytes + 1)
                    elif cl > 0:
                        read_data = self._read_exact_bounded(cl, deadline=read_deadline)
                        raw_body = b"" if read_data is None else read_data
                    else:
                        raw_body = b""
                else:
                    raw_body = b""

            cancel_event, stop_watch, watcher = _start_disconnect_watcher(
                self.connection
            )
            try:
                handler = getattr(service, handler_name)
                resp = handler(
                    peer_ip=peer_ip,
                    auth_header=self.headers.get("Authorization"),
                    content_type=self.headers.get("Content-Type"),
                    raw_body=raw_body,
                    cancel_event=cancel_event,
                )
            finally:
                stop_watch.set()
                watcher.join(timeout=0.5)

            if not cancel_event.is_set():
                self._send_http_response(resp)
            else:
                self.close_connection = True
            return

        resp = service.handle_unknown_route(peer_ip)
        self._send_http_response(resp)


class MultiListenerHTTPServer:
    """Binds all configured explicit IPv4 listeners; fails startup if ANY bind fails."""

    def __init__(
        self,
        listeners: tuple[ListenerAddress, ...],
        service: GarakService,
        *,
        max_connections: int = MAX_CONCURRENT_CONNECTIONS,
        header_read_deadline: float = HEADER_READ_DEADLINE_SECONDS,
    ) -> None:
        self._listeners = listeners
        self._service = service
        self._max_connections = max_connections
        self._header_read_deadline = header_read_deadline
        self._servers: list[_GarakHTTPServer] = []
        self._threads: list[threading.Thread] = []

    @property
    def bound_addresses(self) -> list[tuple[str, int]]:
        return [
            (str(srv.server_address[0]), int(srv.server_address[1]))
            for srv in self._servers
        ]

    def start(self) -> None:
        bound: list[_GarakHTTPServer] = []
        try:
            for listener in self._listeners:
                srv = _GarakHTTPServer(
                    (listener.host, listener.port),
                    self._service,
                    max_connections=self._max_connections,
                    header_read_deadline=self._header_read_deadline,
                )
                bound.append(srv)
        except Exception as exc:
            # Clean up any already-bound sockets if a subsequent required bind fails!
            for srv in bound:
                try:
                    srv.server_close()
                except Exception:
                    pass
            raise OSError(f"Failed to bind required listeners: {exc}") from exc

        self._servers = bound
        self._service.set_bound_listeners(self.bound_addresses)
        for idx, srv in enumerate(self._servers):
            t = threading.Thread(
                target=srv.serve_forever,
                kwargs={"poll_interval": 0.1},
                name=f"garak-http-{idx}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        for srv in self._servers:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        for t in self._threads:
            t.join(timeout=3.0)
        self._servers.clear()
        self._threads.clear()
