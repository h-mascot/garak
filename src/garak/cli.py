"""Unified `garak` CLI: fetch, local admin, and read-only operational report."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from garak import DEFAULT_CLIENT_TIMEOUT_SECONDS, __version__
from garak.admin_client import AdminClient, AdminClientError, is_fd_tty
from garak.client import (
    LIST_FILTERS,
    LIST_LIMIT_MAX,
    SEARCH_LIMIT_MAX,
    EXIT_USAGE_OR_UNSAFE,
    run_get_command,
    run_list_command,
    run_rename_command,
    run_search_command,
)
from garak.errors import ConfigError, render_config_error
from garak.report import (
    ReportError,
    admin_socket_from_config,
    build_report_from_config,
    default_report_range,
    parse_report_datetime,
    render_human,
    render_inventory,
)


def _default_socket_path() -> Path:
    env_sock = os.environ.get("GARAK_ADMIN_SOCKET")
    if env_sock:
        return Path(env_sock)
    from garak.config import default_home_dir

    return default_home_dir() / "admin.sock"


def _report_datetime(value: str, *, end_of_date: bool = False):
    try:
        return parse_report_datetime(value, end_of_date=end_of_date)
    except (ValueError, OverflowError) as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _report_from_datetime(value: str):
    return _report_datetime(value)


def _report_to_datetime(value: str):
    return _report_datetime(value, end_of_date=True)


def _nonnegative_limit(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("limit must be a positive integer") from exc
    if parsed < 1 or parsed > 10_000:
        raise argparse.ArgumentTypeError("limit must be between 1 and 10000")
    return parsed


def _nonnegative_offset(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("offset must be a non-negative integer") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("offset must be a non-negative integer")
    return parsed


def _search_limit(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("limit must be a positive integer") from exc
    if parsed < 1 or parsed > SEARCH_LIMIT_MAX:
        raise argparse.ArgumentTypeError(f"limit must be between 1 and {SEARCH_LIMIT_MAX}")
    return parsed


def _list_limit(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("limit must be a positive integer") from exc
    if parsed < 1 or parsed > LIST_LIMIT_MAX:
        raise argparse.ArgumentTypeError(f"limit must be between 1 and {LIST_LIMIT_MAX}")
    return parsed


def _item_id(value: str) -> str:
    import re as _re

    if _re.fullmatch(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        value.strip(),
    ) is None:
        raise argparse.ArgumentTypeError("item id must be a UUID")
    return value.strip().lower()


def _add_item_selector(parser: argparse.ArgumentParser) -> None:
    """``--match-username``/``--item-id``: mutually exclusive item disambiguators."""
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--match-username",
        dest="match_username",
        default=None,
        help="Case-insensitive exact login.username used to pick one of several items with the same name",
    )
    group.add_argument(
        "--item-id",
        dest="item_id",
        type=_item_id,
        default=None,
        help="Vault item UUID; the item must still carry the requested name",
    )


def _reject_removed_alert_ack_option(argv: list[str]) -> bool:
    """Reject the removed operator option without echoing supplied arguments."""

    if not argv or argv[0] != "alert":
        return False
    try:
        ack_index = argv.index("ack", 1)
    except ValueError:
        return False
    if any(
        token == "--by" or token.startswith("--by=")
        for token in argv[ack_index + 1 :]
    ):
        sys.stderr.write("error: alert ack no longer accepts an operator option\n")
        return True
    return False


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="garak",
        description="Garak secrets broker client and local admin CLI",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"garak {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- garak get ---
    p_get = sub.add_parser("get", help="Fetch a single secret field from Garak")
    p_get.add_argument("name", help="Exact case-sensitive Vaultwarden item name")
    sel_group = p_get.add_mutually_exclusive_group()
    sel_group.add_argument(
        "--field",
        dest="field_name",
        default=None,
        help="Optional exact custom field name (default: login password)",
    )
    sel_group.add_argument(
        "--username",
        action="store_true",
        help="Fetch the built-in login username instead of the login password",
    )
    _add_item_selector(p_get)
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

    # --- garak rename ---
    p_rename = sub.add_parser(
        "rename", help="Change only the name of one in-scope vault item (read-write key)"
    )
    p_rename.add_argument("name", help="Exact current Vaultwarden item name")
    p_rename.add_argument("new_name", help="New item name (must not already exist)")
    _add_item_selector(p_rename)
    p_rename.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_CLIENT_TIMEOUT_SECONDS,
        help=f"Request timeout in seconds (default: {int(DEFAULT_CLIENT_TIMEOUT_SECONDS)})",
    )

    # --- garak search ---
    p_search = sub.add_parser(
        "search", help="Find in-scope items by name substring and/or tag (no values)"
    )
    p_search.add_argument("--query", default=None, help="Case-insensitive substring of the item name")
    p_search.add_argument(
        "--tag",
        default=None,
        help="Case-insensitive tag: folder name, collection name, or a non-hidden tag/tags custom field",
    )
    p_search.add_argument(
        "--limit",
        type=_search_limit,
        default=None,
        help=f"Maximum matches to return (default 50, max {SEARCH_LIMIT_MAX})",
    )
    p_search.add_argument("--json", action="store_true", help="Emit the response object as JSON")
    p_search.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_CLIENT_TIMEOUT_SECONDS,
        help=f"Request timeout in seconds (default: {int(DEFAULT_CLIENT_TIMEOUT_SECONDS)})",
    )

    # --- garak list ---
    p_list = sub.add_parser("list", help="List in-scope vault items with readability (no values)")
    p_list.add_argument(
        "--filter",
        dest="item_filter",
        choices=LIST_FILTERS,
        default="all",
        help="Which visible items to return (default: all)",
    )
    p_list.add_argument(
        "--summary-only",
        action="store_true",
        help="Print only the inventory summary counts",
    )
    p_list.add_argument(
        "--limit",
        type=_list_limit,
        default=None,
        help=f"Maximum items to return (default 200, max {LIST_LIMIT_MAX})",
    )
    p_list.add_argument(
        "--offset",
        type=_nonnegative_offset,
        default=None,
        help="Number of sorted items to skip (default: 0)",
    )
    p_list.add_argument("--json", action="store_true", help="Emit the response object as JSON")
    p_list.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_CLIENT_TIMEOUT_SECONDS,
        help=f"Request timeout in seconds (default: {int(DEFAULT_CLIENT_TIMEOUT_SECONDS)})",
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

    p_klist = key_sub.add_parser("list", help="List issued agent keys and scopes (never raw keys)")
    p_klist.add_argument(
        "--limit",
        type=_nonnegative_limit,
        default=None,
        help="Maximum keys to return (omit for the legacy unpaged list)",
    )
    p_klist.add_argument(
        "--offset",
        type=_nonnegative_offset,
        default=None,
        help="Number of keys to skip (default: 0)",
    )

    p_krevoke = key_sub.add_parser("revoke", help="Revoke an agent key by public key ID")
    p_krevoke.add_argument("key_id", help="Public key ID (e.g. gk_...)")
    p_krevoke.add_argument(
        "--replaced-by",
        dest="replaced_by",
        default=None,
        help="Explicit active replacement key ID completing a same-agent rotation",
    )

    p_role = sub.add_parser("role", help="Manage agent roles")
    p_role.add_argument("--socket", type=Path, default=None)
    role_sub = p_role.add_subparsers(dest="role_cmd", required=True)
    p_role_set = role_sub.add_parser("set")
    p_role_set.add_argument("--agent", required=True)
    p_role_set.add_argument("--role", required=True, choices=("read-only", "read-write"))
    role_sub.add_parser("list")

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

    alert_sub.add_parser("retry", help="Retry delivery of pending alerts")

    # --- garak report ---
    p_report = sub.add_parser(
        "report",
        help="Read a bounded, sanitized report from private audit and alert state",
    )
    p_report.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to non-secret JSON configuration (default: ~/.garak/config.json when present)",
    )
    p_report.add_argument("--from", dest="from_utc", type=_report_from_datetime, default=None)
    p_report.add_argument("--to", dest="to_utc", type=_report_to_datetime, default=None)
    p_report.add_argument("--agent", default=None, help="Filter to one exact agent ID")
    p_report.add_argument(
        "--result",
        default=None,
        help="Filter by result or stable reason (for example denied, scope_denied, rate_limited)",
    )
    p_report.add_argument(
        "--limit",
        type=_nonnegative_limit,
        default=25,
        help=(
            "Maximum displayed rows in the capped agents, item-digests, and "
            "lifecycle-event sections; aggregate counts remain complete for "
            "scanned input (input truncation is reported separately; default: 25)"
        ),
    )
    p_report.add_argument("--json", action="store_true", help="Emit the report object as JSON")
    p_report.add_argument(
        "--inventory",
        action="store_true",
        help=(
            "Instead of an audit report, read the unscoped full-vault inventory "
            "(names, types, duplicate groups; never values) over the local admin socket"
        ),
    )
    p_report.add_argument(
        "--socket",
        type=Path,
        default=None,
        help="Admin socket path for --inventory (default: the config's home, else ~/.garak/admin.sock)",
    )

    # --- garak doctor ---
    p_doctor = sub.add_parser("doctor", help="Validate the installed private runtime")
    p_doctor.add_argument("--json", action="store_true", help="Emit machine-readable diagnostics")
    p_doctor.add_argument("--home", type=Path, default=None)
    p_doctor.add_argument("--config", type=Path, default=None)
    p_doctor.add_argument("--service-label", default="garak")

    # --- garak install ---
    p_install = sub.add_parser("install", help="Install a private Garak runtime")
    p_install.add_argument("--config", type=Path, required=True)
    p_install.add_argument("--home", type=Path, default=None)
    p_install.add_argument("--launch-agent", action="store_true")
    p_install.add_argument("--dry-run", action="store_true")
    p_install.add_argument("--apply", action="store_true")
    p_install.add_argument("--service-label", default="garak")
    p_install.add_argument("--release-dir", type=Path, default=None)
    p_install.add_argument("--python", dest="python_path", default=None)
    p_install.add_argument("--service-path", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    supplied_argv = list(sys.argv[1:] if argv is None else argv)
    if _reject_removed_alert_ack_option(supplied_argv):
        return EXIT_USAGE_OR_UNSAFE
    parser = _build_parser()
    args = parser.parse_args(supplied_argv)

    if args.command == "get":
        return run_get_command(
            item_name=args.name,
            field_name=args.field_name,
            username=args.username,
            check=args.check,
            match_username=args.match_username,
            item_id=args.item_id,
            timeout=args.timeout,
            receipt_fd=args.receipt_fd,
        )

    if args.command == "rename":
        return run_rename_command(
            item_name=args.name,
            new_name=args.new_name,
            match_username=args.match_username,
            item_id=args.item_id,
            timeout=args.timeout,
        )

    if args.command == "search":
        if args.query is None and args.tag is None:
            sys.stderr.write("error: search requires --query and/or --tag\n")
            return EXIT_USAGE_OR_UNSAFE
        return run_search_command(
            query=args.query,
            tag=args.tag,
            limit=args.limit,
            as_json=args.json,
            timeout=args.timeout,
        )

    if args.command == "list":
        return run_list_command(
            item_filter=args.item_filter,
            limit=args.limit,
            offset=args.offset,
            summary_only=args.summary_only,
            as_json=args.json,
            timeout=args.timeout,
        )

    if args.command == "report" and args.inventory:
        try:
            if args.socket is not None:
                sock_path: Path = args.socket
            elif args.config is not None:
                sock_path = admin_socket_from_config(args.config)
            else:
                sock_path = _default_socket_path()
        except ConfigError as exc:
            sys.stderr.write(render_config_error(exc))
            return EXIT_USAGE_OR_UNSAFE
        try:
            inventory = AdminClient(sock_path).inventory()
        except AdminClientError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1
        if args.json:
            sys.stdout.write(json.dumps(inventory, indent=2, sort_keys=True) + "\n")
        else:
            sys.stdout.write(render_inventory(inventory))
        return 0

    if args.command == "report":
        try:
            start, end = default_report_range()
            to_utc = args.to_utc or end
            from_utc = args.from_utc or (
                to_utc - (end - start) if args.to_utc else start
            )
        except (OverflowError, ValueError):
            sys.stderr.write("error: invalid report date range\n")
            return EXIT_USAGE_OR_UNSAFE
        try:
            report = build_report_from_config(
                args.config,
                from_utc=from_utc,
                to_utc=to_utc,
                agent=args.agent,
                result=args.result,
                limit=args.limit,
            )
        except ValueError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return EXIT_USAGE_OR_UNSAFE
        except ConfigError as exc:
            sys.stderr.write(render_config_error(exc))
            return EXIT_USAGE_OR_UNSAFE
        except ReportError as exc:
            sys.stderr.write(f"error: {exc.code}\n")
            return 1
        if args.json:
            sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
        else:
            sys.stdout.write(render_human(report))
        return 0

    if args.command == "doctor":
        try:
            from garak.config import default_home_dir
            from garak.doctor import run_doctor

            if args.home is not None:
                effective_home = args.home
            else:
                effective_home = default_home_dir()
            return int(
                run_doctor(
                    effective_home,
                    config_path=args.config,
                    json_output=args.json,
                    service_label=args.service_label,
                )
            )
        except ConfigError as exc:
            sys.stderr.write(render_config_error(exc))
            return EXIT_USAGE_OR_UNSAFE
        except Exception:  # noqa: BLE001 - doctor must not leak implementation errors
            sys.stderr.write("error: doctor unavailable\n")
            return 1

    if args.command == "install":
        from garak.install import run_install

        return run_install(
            args.config,
            home=args.home,
            launch_agent=args.launch_agent,
            dry_run=args.dry_run,
            apply=args.apply,
            service_label=args.service_label,
            release_dir=args.release_dir,
            python=args.python_path,
            service_path=args.service_path,
        )

    try:
        sock_path: Path = (
            args.socket if args.socket is not None else _default_socket_path()
        )
    except ConfigError as exc:
        sys.stderr.write(render_config_error(exc))
        return EXIT_USAGE_OR_UNSAFE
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
                    agent_name=(
                        args.agent_name if args.agent_name is not None else args.agent
                    ),
                    scopes=scopes,
                )
            except AdminClientError as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 1

            raw_token = resp["token"]
            key_id = resp["key"]["key_id"]
            meta = {"request_id": resp["request_id"], "key": resp["key"]}
            if not isinstance(raw_token, str) or not raw_token:
                # A replay can identify an existing pending operation but can
                # never recover the one-time secret bytes.
                sys.stderr.write(
                    "error: key_handoff_pending; list and revoke the issued key "
                    "before retrying\n"
                )
                return 1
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
                # If delivery is interrupted for any reason (OSError,
                # KeyboardInterrupt, SystemExit, etc.), revoke the issued ID immediately.
                revoked_ok = False
                try:
                    client.key_revoke(key_id=key_id)
                    revoked_ok = True
                except Exception:  # noqa: BLE001 - rollback must cover delivery failures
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
            handoff_id = resp.get("handoff_id")
            if isinstance(handoff_id, str) and handoff_id:
                try:
                    client.key_handoff(key_id=key_id, handoff_id=handoff_id)
                except AdminClientError:
                    # The protected write succeeded; leave the key pending and
                    # report a fixed, actionable receipt without reflecting
                    # key IDs, handoff IDs, or server details.
                    sys.stderr.write(
                        "error: key_handoff_unconfirmed; list and revoke the "
                        "issued key before retrying\n"
                    )
                    return 1
            meta_stream.write(json.dumps(meta, indent=2) + "\n")
            meta_stream.flush()
            return 0

        if args.key_cmd == "list":
            try:
                resp = client.key_list(limit=args.limit, offset=args.offset)
            except AdminClientError as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 1
            sys.stdout.write(json.dumps(resp, indent=2) + "\n")
            return 0

        if args.key_cmd == "revoke":
            try:
                if args.replaced_by is not None:
                    rotate = getattr(client, "key_rotate", None)
                    if callable(rotate):
                        resp = rotate(
                            key_id=args.key_id,
                            replacement_key_id=args.replaced_by,
                        )
                    else:
                        # Keep older in-process adapters source-compatible;
                        # the shipped AdminClient always takes key.rotate.
                        resp = client.key_revoke(
                            key_id=args.key_id,
                            replacement_key_id=args.replaced_by,
                        )
                else:
                    resp = client.key_revoke(key_id=args.key_id)
            except AdminClientError as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 1
            sys.stdout.write(json.dumps(resp, indent=2) + "\n")
            return 0

    if args.command == "role":
        try:
            resp = client.role_set(agent_id=args.agent, role=args.role) if args.role_cmd == "set" else client.role_list()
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
                resp = client.alert_ack(event_id=args.event_id)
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
