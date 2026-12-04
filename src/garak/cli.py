"""Unified `garak` CLI: agent secret fetch (`garak get`) and local admin (`garak key|status|alert`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from garak import DEFAULT_CLIENT_TIMEOUT_SECONDS
from garak.admin_client import AdminClient, AdminClientError, is_fd_tty
from garak.client import EXIT_USAGE_OR_UNSAFE, run_get_command


def _default_socket_path() -> Path:
    env_sock = os.environ.get("GARAK_ADMIN_SOCKET")
    if env_sock:
        return Path(env_sock)
    return Path.home() / ".garak" / "admin.sock"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="garak",
        description="Garak secrets broker client and local admin CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- garak get ---
    p_get = sub.add_parser("get", help="Fetch a single secret field from Garak")
    p_get.add_argument("name", help="Exact case-sensitive Vaultwarden item name")
    p_get.add_argument(
        "--field",
        dest="field_name",
        default=None,
        help="Optional exact custom field name (default: login password)",
    )
    p_get.add_argument(
        "--check",
        action="store_true",
        help="Perform a value-free availability/scope check (prints only 'ok' or error label)",
    )
    p_get.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_CLIENT_TIMEOUT_SECONDS,
        help=f"Request timeout in seconds (default: {int(DEFAULT_CLIENT_TIMEOUT_SECONDS)})",
    )
    p_get.add_argument(
        "--receipt-fd",
        type=int,
        default=None,
        help="Optional file descriptor for writing a value-free JSON request receipt",
    )

    # --- garak key ---
    p_key = sub.add_parser("key", help="Manage per-agent keys over the local Unix socket")
    p_key.add_argument(
        "--socket",
        type=Path,
        default=None,
        help="Path to Garak admin Unix socket (default: ~/.garak/admin.sock)",
    )
    key_sub = p_key.add_subparsers(dest="key_cmd", required=True)

    p_kcreate = key_sub.add_parser(
        "create",
        help="Create a per-agent key; writes raw key once to a non-TTY descriptor",
    )
    p_kcreate.add_argument("--agent", required=True, help="Agent ID (e.g. my-agent)")
    p_kcreate.add_argument(
        "--agent-name",
        default=None,
        help="Human-readable agent name (defaults to --agent)",
    )
    p_kcreate.add_argument(
        "--scope",
        action="append",
        dest="scopes",
        default=None,
        help="Explicit item name scope or '*' (repeat for multiple; omit with --empty-scope for none)",
    )
    p_kcreate.add_argument(
        "--empty-scope",
        action="store_true",
        help="Explicitly grant an empty scope list (permits nothing)",
    )
    p_kcreate.add_argument(
        "--key-fd",
        type=int,
        default=None,
        help="Protected non-terminal file descriptor for raw key output (default: stdout if non-TTY)",
    )

    key_sub.add_parser("list", help="List issued agent keys and scopes (never raw keys)")

    p_krevoke = key_sub.add_parser("revoke", help="Revoke an agent key by public key ID")
    p_krevoke.add_argument("key_id", help="Public key ID (e.g. gk_...)")

    # --- garak status ---
    p_status = sub.add_parser("status", help="Show broker health and operational metrics")
    p_status.add_argument("--socket", type=Path, default=None)

    # --- garak alert ---
    p_alert = sub.add_parser("alert", help="Inspect or acknowledge local anomaly alerts")
    p_alert.add_argument("--socket", type=Path, default=None)
    alert_sub = p_alert.add_subparsers(dest="alert_cmd", required=True)

    p_alist = alert_sub.add_parser("list", help="List recorded alerts")
    p_alist.add_argument("--pending", action="store_true", help="Show pending alerts only")

    p_aack = alert_sub.add_parser("ack", help="Acknowledge an alert by event ID")
    p_aack.add_argument("event_id", help="Alert event ID (e.g. alrt_...)")
    p_aack.add_argument("--by", dest="operator", default="local-operator")

    alert_sub.add_parser("retry", help="Retry delivery of pending alerts")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "get":
        return run_get_command(
            item_name=args.name,
            field_name=args.field_name,
            check=args.check,
            timeout=args.timeout,
            receipt_fd=args.receipt_fd,
        )

    sock_path: Path = args.socket if args.socket is not None else _default_socket_path()
    client = AdminClient(sock_path)

    if args.command == "key":
        if args.key_cmd == "create":
            if args.empty_scope:
                scopes: list[str] = []
            elif args.scopes is not None:
                scopes = list(args.scopes)
            else:
                sys.stderr.write(
                    "error: explicit --scope <name|*> (or --empty-scope) is required\n"
                )
                return EXIT_USAGE_OR_UNSAFE

            # Raw key material is emitted once to a protected non-terminal descriptor.
            if args.key_fd is not None:
                if is_fd_tty(args.key_fd):
                    sys.stderr.write("refused_tty_key_output\n")
                    return EXIT_USAGE_OR_UNSAFE
                target_fd = args.key_fd
                meta_stream = sys.stdout
            else:
                if sys.stdout.isatty():
                    sys.stderr.write(
                        "refused_tty_key_output: redirect stdout or pass --key-fd\n"
                    )
                    return EXIT_USAGE_OR_UNSAFE
                target_fd = sys.stdout.fileno()
                meta_stream = sys.stderr

            try:
                resp = client.key_create(
                    agent_id=args.agent,
                    agent_name=args.agent_name or args.agent,
                    scopes=scopes,
                )
            except AdminClientError as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 1

            raw_token = resp["token"]
            key_id = resp["key"]["key_id"]
            meta = {"request_id": resp["request_id"], "key": resp["key"]}
            token_bytes = raw_token.encode("utf-8")
            try:
                view = memoryview(token_bytes)
                written = 0
                while written < len(view):
                    n = os.write(target_fd, view[written:])
                    if n <= 0:
                        raise OSError("short_write")
                    written += n
            except BaseException as exc:
                # If delivery is interrupted for ANY reason (OSError,
                # KeyboardInterrupt, SystemExit, etc.), revoke the issued ID immediately.
                revoked_ok = False
                try:
                    client.key_revoke(key_id=key_id)
                    revoked_ok = True
                except Exception:
                    revoked_ok = False
                if revoked_ok:
                    sys.stderr.write(
                        f"error: key_delivery_interrupted key_id={key_id} rollback=revoked\n"
                    )
                else:
                    sys.stderr.write(
                        f"error: key_delivery_interrupted key_id={key_id} rollback=revoke_failed\n"
                    )
                sys.stderr.flush()
                if isinstance(exc, OSError):
                    return 1
                raise
            meta_stream.write(json.dumps(meta, indent=2) + "\n")
            meta_stream.flush()
            return 0

        if args.key_cmd == "list":
            try:
                resp = client.key_list()
            except AdminClientError as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 1
            sys.stdout.write(json.dumps(resp, indent=2) + "\n")
            return 0

        if args.key_cmd == "revoke":
            try:
                resp = client.key_revoke(key_id=args.key_id)
            except AdminClientError as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 1
            sys.stdout.write(json.dumps(resp, indent=2) + "\n")
            return 0

    if args.command == "status":
        try:
            resp = client.status()
        except AdminClientError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1
        sys.stdout.write(json.dumps(resp, indent=2) + "\n")
        return 0 if resp.get("ready") else 1

    if args.command == "alert":
        try:
            if args.alert_cmd == "list":
                resp = client.alert_list(pending_only=args.pending)
            elif args.alert_cmd == "ack":
                resp = client.alert_ack(event_id=args.event_id, operator=args.operator)
            else:
                resp = client.alert_retry()
        except AdminClientError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1
        sys.stdout.write(json.dumps(resp, indent=2) + "\n")
        return 0

    return EXIT_USAGE_OR_UNSAFE


if __name__ == "__main__":
    raise SystemExit(main())
