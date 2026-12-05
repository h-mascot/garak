"""Startup configuration diagnostics stay typed and value-free."""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

import garak.server as garak_server
import garak.cli as cli_module
from garak.admin_client import AdminClient
from garak.server import GarakDaemon
from garak.config import (
    CONFIG_MAX_BYTES,
    CONFIG_MAX_DEPTH,
    GarakConfig,
    _reject_duplicate_keys,
    parse_config_bytes,
    validate_account,
)
from garak.errors import ConfigError, SecurityPathError, render_config_error


_REPO_ROOT = Path(__file__).resolve().parents[1]
_TEMP_ROOT = Path(tempfile.gettempdir()).resolve()
_FIXED_HINT = "hint: Check the configuration and try again.\n"


def _subprocess_environment(root: Path, guard_dir: Path) -> dict[str, str]:
    fake_home = root / "fake-home"
    fake_home.mkdir(exist_ok=True)
    env = os.environ.copy()
    env.update(
        {
            "HOME": str(fake_home),
            "GARAK_HOME": str(root / "garak-home"),
            "XDG_CONFIG_HOME": str(root / "xdg-config"),
            "XDG_DATA_HOME": str(root / "xdg-data"),
            "XDG_STATE_HOME": str(root / "xdg-state"),
            "XDG_CACHE_HOME": str(root / "xdg-cache"),
            "PYTHONPATH": os.pathsep.join((str(guard_dir), str(_REPO_ROOT / "src"))),
        }
    )
    return env


def _write_network_guard(root: Path) -> Path:
    guard_dir = root / "network-guard"
    guard_dir.mkdir()
    (guard_dir / "sitecustomize.py").write_text(
        """import socket

def _blocked(*_args, **_kwargs):
    raise AssertionError("network access is forbidden in config diagnostics")

socket.getaddrinfo = _blocked
socket.create_connection = _blocked
_socket = socket.socket

class _GuardedSocket(_socket):
    def __init__(self, family=socket.AF_INET, *args, **kwargs):
        if family in (socket.AF_INET, socket.AF_INET6):
            raise AssertionError("network access is forbidden in config diagnostics")
        super().__init__(family, *args, **kwargs)

socket.socket = _GuardedSocket
""",
        encoding="utf-8",
    )
    return guard_dir


def _base_subprocess_config(root: Path) -> dict[str, object]:
    master_file = root / "master.txt"
    master_file.write_text("synthetic-master\n", encoding="utf-8")
    master_file.chmod(0o600)
    return {
        "home_dir": str(root / "configured-home"),
        "listeners": [{"host": "127.0.0.1", "port": 18110}],
        "allowed_peers": ["127.0.0.1"],
        "vault_url": "https://127.0.0.1:8443",
        "vault_account": "agent@example.invalid",
        "vault_ca_cert": None,
        "bw_binary": "/bin/false",
        "master_source": "file",
        "master_file": str(master_file),
        "alerts": {"delivery": {"type": "none"}},
    }


def _malformed_config(kind: str, base: dict[str, object]) -> tuple[str, str, str]:
    if kind == "account":
        payload = dict(base)
        payload["vault_account"] = "synthetic-account"
        return json.dumps(payload), "vault_account", "invalid_account"
    if kind == "url":
        payload = dict(base)
        payload["vault_url"] = "https://127.0.0.1:8443/?synthetic=1"
        return json.dumps(payload), "vault_url", "origin_required"
    if kind == "duplicate":
        rest = dict(base)
        rest.pop("vault_account")
        raw = (
            '{"vault_account":"first@example.invalid",'
            '"vault_account":"second@example.invalid",'
            + json.dumps(rest, separators=(",", ":"))[1:]
        )
        return raw, "configuration", "duplicate_key"
    if kind == "unknown":
        payload = dict(base)
        payload["synthetic_unknown"] = "synthetic-value"
        return json.dumps(payload), "configuration", "unknown_key"
    if kind == "nonfinite":
        payload = dict(base)
        payload["read_timeout_seconds"] = "synthetic-number"
        raw = json.dumps(payload).replace('"synthetic-number"', "1e1000", 1)
        return raw, "configuration", "non_finite_number"
    if kind == "delivery":
        payload = dict(base)
        payload["alerts"] = {"delivery": {"type": "synthetic-unknown"}}
        return json.dumps(payload), "alerts.delivery", "invalid_delivery"
    if kind == "delivery_overflow":
        payload = dict(base)
        payload["alerts"] = {
            "delivery": {
                "type": "command",
                "command": ["true"],
                "timeout_seconds": "synthetic-overflow",
            }
        }
        raw = json.dumps(payload).replace('"synthetic-overflow"', "1e400", 1)
        return raw, "alerts.delivery", "invalid_delivery"
    if kind == "precedence":
        payload = dict(base)
        payload["read_timeout_seconds"] = -1
        payload["alerts"] = {"delivery": {"type": "synthetic-unknown"}}
        return json.dumps(payload), "read_timeout_seconds", "out_of_range"
    raise AssertionError(f"unknown malformed config kind: {kind}")


def _write_private_config(path: Path, raw: str) -> None:
    path.write_text(raw + "\n", encoding="utf-8")
    path.chmod(0o600)


def _assert_config_error_process(
    process: subprocess.CompletedProcess[str], *, field: str, reason: str
) -> None:
    assert process.returncode == 2
    assert process.stdout == ""
    assert process.stderr == (
        f"garak: config error: {field}: {reason}\n" + _FIXED_HINT
    )


@pytest.mark.parametrize(
    "malformation",
    # The daemon deliberately keeps running for malformed notifier config;
    # the notifier-only entrypoint cases remain covered below.
    ["account", "url", "duplicate", "unknown", "nonfinite", "precedence"],
)
@pytest.mark.parametrize(
    ("entrypoint", "arguments"),
    [
        ("daemon", ["-m", "garak.server", "--config"]),
        ("doctor", ["-m", "garak.cli", "doctor", "--json", "--config"]),
        ("report", ["-m", "garak.cli", "report", "--json", "--config"]),
        ("install-dry-run", ["-m", "garak.cli", "install", "--config"]),
        ("install-apply", ["-m", "garak.cli", "install", "--config"]),
    ],
)
def test_installed_entrypoints_render_six_malformed_configs(
    tmp_path: Path,
    malformation: str,
    entrypoint: str,
    arguments: list[str],
) -> None:
    """Exercise each real module entrypoint in a hermetic subprocess."""

    with tempfile.TemporaryDirectory(prefix="garak-matrix-", dir=_TEMP_ROOT) as raw_root:
        root = Path(raw_root)
        guard_dir = _write_network_guard(root)
        base = _base_subprocess_config(root)
        raw, field, reason = _malformed_config(malformation, base)
        config_path = root / "config.json"
        _write_private_config(config_path, raw)
        command = [sys.executable, *arguments, str(config_path)]
        if entrypoint == "doctor":
            command.extend(["--home", str(root / "doctor-home")])
        elif entrypoint == "install-dry-run":
            command.extend(["--home", str(root / "install-home"), "--dry-run"])
        elif entrypoint == "install-apply":
            install_home = root / "install-home"
            command.extend(
                [
                    "--home",
                    str(install_home),
                    "--launch-agent",
                    "--apply",
                    "--release-dir",
                    str(root),
                ]
            )
        process = subprocess.run(
            command,
            cwd=_REPO_ROOT,
            env=_subprocess_environment(root, guard_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        _assert_config_error_process(process, field=field, reason=reason)
        if entrypoint == "install-apply":
            assert not (root / "install-home" / "config.json").exists()


@pytest.mark.parametrize(
    ("entrypoint", "arguments"),
    [
        ("doctor", ["-m", "garak.cli", "doctor", "--json", "--config"]),
        ("report", ["-m", "garak.cli", "report", "--json", "--config"]),
        ("install-dry-run", ["-m", "garak.cli", "install", "--config"]),
        ("install-apply", ["-m", "garak.cli", "install", "--config"]),
    ],
)
@pytest.mark.parametrize("malformation", ["delivery", "delivery_overflow"])
def test_malformed_notifier_stays_a_config_error_at_non_daemon_entrypoints(
    tmp_path: Path,
    entrypoint: str,
    arguments: list[str],
    malformation: str,
) -> None:
    with tempfile.TemporaryDirectory(
        prefix="garak-notifier-matrix-", dir=_TEMP_ROOT
    ) as raw_root:
        root = Path(raw_root)
        guard_dir = _write_network_guard(root)
        base = _base_subprocess_config(root)
        raw, field, reason = _malformed_config(malformation, base)
        config_path = root / "config.json"
        _write_private_config(config_path, raw)
        command = [sys.executable, *arguments, str(config_path)]
        if entrypoint == "doctor":
            command.extend(["--home", str(root / "doctor-home")])
        elif entrypoint == "install-dry-run":
            command.extend(["--home", str(root / "install-home"), "--dry-run"])
        elif entrypoint == "install-apply":
            command.extend(
                [
                    "--home",
                    str(root / "install-home"),
                    "--launch-agent",
                    "--apply",
                    "--release-dir",
                    str(root),
                ]
            )
        process = subprocess.run(
            command,
            cwd=_REPO_ROOT,
            env=_subprocess_environment(root, guard_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        _assert_config_error_process(process, field=field, reason=reason)
        if entrypoint == "install-apply":
            assert not (root / "install-home" / "config.json").exists()


@pytest.mark.parametrize(
    ("entrypoint", "arguments"),
    [
        ("daemon", ["-m", "garak.server", "--config"]),
        ("doctor", ["-m", "garak.cli", "doctor", "--json", "--config"]),
        ("report", ["-m", "garak.cli", "report", "--json", "--config"]),
        ("install", ["-m", "garak.cli", "install", "--config"]),
    ],
)
def test_unexpandable_active_default_has_typed_entrypoint_error(
    tmp_path: Path,
    entrypoint: str,
    arguments: list[str],
) -> None:
    with tempfile.TemporaryDirectory(prefix="garak-active-default-", dir=_TEMP_ROOT) as raw_root:
        root = Path(raw_root)
        guard_dir = _write_network_guard(root)
        base = _base_subprocess_config(root)
        base.pop("master_file")
        base["master_source"] = "keychain"
        config_path = root / "config.json"
        _write_private_config(config_path, json.dumps(base))
        command = [sys.executable, *arguments, str(config_path)]
        if entrypoint == "doctor":
            command.extend(["--home", str(root / "doctor-home")])
        elif entrypoint == "install":
            command.extend(["--home", str(root / "install-home"), "--dry-run"])
        env = _subprocess_environment(root, guard_dir)
        env["GARAK_KEYCHAIN_HELPER"] = "~missing-synthetic-user/helper"
        process = subprocess.run(
            command,
            cwd=_REPO_ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        _assert_config_error_process(
            process,
            field="keychain_helper",
            reason="invalid_path",
        )


@pytest.mark.parametrize(
    ("name", "command"),
    [
        ("status", ["-m", "garak.cli", "status"]),
        ("key", ["-m", "garak.cli", "key", "list"]),
        ("alert", ["-m", "garak.cli", "alert", "list"]),
        ("report", ["-m", "garak.cli", "report", "--json"]),
        ("doctor", ["-m", "garak.cli", "doctor", "--json"]),
        ("install", ["-m", "garak.cli", "install", "--config"]),
    ],
)
def test_lazy_invalid_home_config_consumers_render_fixed_error(
    tmp_path: Path,
    name: str,
    command: list[str],
) -> None:
    """Invalid GARAK_HOME is diagnosed only by commands that resolve it lazily."""

    with tempfile.TemporaryDirectory(prefix="garak-home-matrix-", dir=_TEMP_ROOT) as raw_root:
        root = Path(raw_root)
        guard_dir = _write_network_guard(root)
        base = _base_subprocess_config(root)
        config_path = root / "config.json"
        _write_private_config(config_path, json.dumps(base))
        if name == "install":
            command = [*command, str(config_path), "--dry-run"]
        env = _subprocess_environment(root, guard_dir)
        env["GARAK_HOME"] = "~garak-user-that-does-not-exist"
        process = subprocess.run(
            [sys.executable, *command],
            cwd=_REPO_ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        _assert_config_error_process(process, field="home_dir", reason="invalid_path")


@pytest.mark.parametrize(
    ("name", "reason"),
    [("oversized", "too_large"), ("deep", "too_deep"), ("utf16", "invalid_encoding")],
)
@pytest.mark.parametrize(
    ("entrypoint", "arguments"),
    [
        ("daemon", ["-m", "garak.server", "--config"]),
        ("doctor", ["-m", "garak.cli", "doctor", "--json", "--config"]),
        ("report", ["-m", "garak.cli", "report", "--json", "--config"]),
        ("install-dry-run", ["-m", "garak.cli", "install", "--config"]),
        ("install-apply", ["-m", "garak.cli", "install", "--config"]),
    ],
)
def test_all_config_entrypoints_share_bounded_utf8_contract(
    tmp_path: Path,
    name: str,
    reason: str,
    entrypoint: str,
    arguments: list[str],
) -> None:
    """Every reader rejects the same bounded/depth/encoding violations."""

    with tempfile.TemporaryDirectory(prefix="garak-bounds-", dir=_TEMP_ROOT) as raw_root:
        root = Path(raw_root)
        guard_dir = _write_network_guard(root)
        base = _base_subprocess_config(root)
        if name == "oversized":
            payload = json.dumps({"padding": "x" * CONFIG_MAX_BYTES}).encode("utf-8")
            field = "configuration"
        elif name == "deep":
            payload = (
                "[" * (CONFIG_MAX_DEPTH + 1)
                + "0"
                + "]" * (CONFIG_MAX_DEPTH + 1)
            ).encode("utf-8")
            field = "configuration"
        else:
            payload = json.dumps(base).encode("utf-16")
            field = "configuration"
        config_path = root / "config.json"
        config_path.write_bytes(payload)
        config_path.chmod(0o600)
        command = [sys.executable, *arguments, str(config_path)]
        install_home = root / "install-home"
        if entrypoint == "doctor":
            command.extend(["--home", str(root / "doctor-home")])
        elif entrypoint == "install-dry-run":
            command.extend(["--home", str(install_home), "--dry-run"])
        elif entrypoint == "install-apply":
            command.extend(
                [
                    "--home",
                    str(install_home),
                    "--launch-agent",
                    "--apply",
                    "--release-dir",
                    str(root),
                ]
            )
        process = subprocess.run(
            command,
            cwd=_REPO_ROOT,
            env=_subprocess_environment(root, guard_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        _assert_config_error_process(process, field=field, reason=reason)
        if entrypoint == "install-apply":
            assert not (install_home / "config.json").exists()


def test_config_error_renderer_is_fixed_and_value_free() -> None:
    rendered = render_config_error(
        ConfigError("vault_account", "invalid_account", hint="do not print this")
    )

    assert rendered == (
        "garak: config error: vault_account: invalid_account\n"
        "hint: Check the configuration and try again.\n"
    )
    assert "do not print this" not in rendered


def test_malformed_notifier_is_degraded_only_for_daemon_config_validation() -> None:
    payload = {"alerts": {"delivery": {"type": "synthetic-unknown"}}}

    daemon_config = GarakConfig.from_dict(payload, strict=False)
    assert daemon_config.alerts == payload["alerts"]

    with pytest.raises(ConfigError) as caught:
        GarakConfig.from_dict(payload, strict=True)
    assert (caught.value.field, caught.value.reason_code) == (
        "alerts.delivery",
        "invalid_delivery",
    )


def test_notifier_overflow_is_semantic_for_daemon_but_strict_elsewhere() -> None:
    payload = (
        b'{"alerts":{"delivery":{"type":"command",'
        b'"command":["true"],"timeout_seconds":1e400}}}'
    )
    raw = parse_config_bytes(payload, strict=False)
    assert math.isinf(raw["alerts"]["delivery"]["timeout_seconds"])
    config = GarakConfig.from_dict(raw, strict=False)
    assert math.isinf(config.alerts["delivery"]["timeout_seconds"])

    with pytest.raises(ConfigError) as caught:
        parse_config_bytes(payload, strict=True)
    assert (caught.value.field, caught.value.reason_code) == (
        "alerts.delivery",
        "invalid_delivery",
    )

    outside = payload.replace(
        b'"alerts":{"delivery":{"type":"command","command":["true"],"timeout_seconds":1e400}}',
        b'"read_timeout_seconds":1e400',
    )
    with pytest.raises(ConfigError) as outside_error:
        parse_config_bytes(outside, strict=False)
    assert (outside_error.value.field, outside_error.value.reason_code) == (
        "configuration",
        "non_finite_number",
    )


def test_daemon_accepts_notifier_overflow_as_degraded_delivery(
    short_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_path = short_home.parent / "overflow.json"
    raw = json.dumps(
        {
            "home_dir": str(short_home),
            "listeners": [{"host": "127.0.0.1", "port": 18110}],
            "allowed_peers": ["127.0.0.1"],
            "vault_url": "https://127.0.0.1:18223",
            "vault_account": "fixture@example.invalid",
            "vault_ca_cert": None,
            "bw_binary": "/bin/false",
            "master_source": "file",
            "master_file": str(short_home.parent / "master.txt"),
            "alerts": {
                "delivery": {
                    "type": "command",
                    "command": ["true"],
                    "timeout_seconds": "synthetic-overflow",
                }
            },
        },
        separators=(",", ":"),
    ).replace('"synthetic-overflow"', "1e400", 1)
    config_path.write_text(raw + "\n", encoding="utf-8")
    config_path.chmod(0o600)
    config = GarakConfig.from_file(config_path, strict=False)

    class _HTTPStub:
        def __init__(self, listeners: tuple[object, ...], service: object):
            self._service = service
            self.bound_addresses = [
                (listener.host, listener.port) for listener in listeners
            ]

        def start(self) -> None:
            self._service.set_bound_listeners(self.bound_addresses)

        def stop(self) -> None:
            return None

    monkeypatch.setattr(garak_server, "MultiListenerHTTPServer", _HTTPStub)

    class ConfigProbeVault:
        def check_health(self) -> tuple[bool, str]:
            return True, "ready"

        def fetch_field(self, *_args: object, **_kwargs: object) -> str:
            return "synthetic-value"

        def lock_on_shutdown(self) -> None:
            return None

        def last_sync_age_seconds(self) -> float | None:
            return None

        def metrics(self) -> dict[str, object]:
            return {"last_sync_age_seconds": None}

    daemon = GarakDaemon(config, vault=ConfigProbeVault())
    try:
        daemon.start()
        status = AdminClient(config.admin_socket_path).status()
        assert status["metrics"]["alert_delivery_config_error"] == (
            "invalid_delivery_configuration"
        )
    finally:
        daemon.stop()


def test_non_notifier_configuration_error_precedes_notifier_overflow() -> None:
    payload = (
        b'{"read_timeout_seconds":"bad",'
        b'"alerts":{"delivery":{"type":"command",'
        b'"command":["true"],"timeout_seconds":1e400}}}'
    )
    for strict in (False, True):
        with pytest.raises(ConfigError) as caught:
            parse_config_bytes(payload, strict=strict)
        assert (caught.value.field, caught.value.reason_code) == (
            "read_timeout_seconds",
            "invalid_number",
        )


@pytest.mark.parametrize(
    "value",
    ["agent@example.com", "agent@example"],
)
def test_account_validation_accepts_one_nonempty_local_and_domain(value: str) -> None:
    assert validate_account(value) == value


@pytest.mark.parametrize(
    "value",
    ["", "agent", "@example.com", "agent@", "agent@@example.com", "agent@example..com"],
)
def test_account_validation_rejects_missing_or_ambiguous_parts(value: str) -> None:
    with pytest.raises(ConfigError) as caught:
        validate_account(value)
    assert (caught.value.field, caught.value.reason_code) == (
        "vault_account",
        "invalid_account",
    )


def test_file_master_ignores_unused_keychain_settings() -> None:
    config = GarakConfig.from_dict(
        {
            "master_source": "file",
            "master_file": "/tmp/garak-master",
            "keychain_service": "",
            "keychain_account": 7,
            "keychain_helper": "relative-helper",
        },
        strict=True,
    )

    assert config.master_source == "file"


def test_report_date_range_overflow_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    result = cli_module.main(["report", "--to", "0001-01-01T00:00:00+00:00"])

    assert result == 2
    assert capsys.readouterr().err == "error: invalid report date range\n"


def test_report_help_names_capped_sections_and_complete_aggregates(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as caught:
        cli_module.main(["report", "--help"])

    assert caught.value.code == 0
    help_text = capsys.readouterr().out
    normalized_help = " ".join(help_text.split())
    assert "capped agents, item-digests, and lifecycle-event" in normalized_help
    assert "aggregate counts remain complete" in normalized_help


def test_key_list_pagination_and_blank_agent_name_are_parsed() -> None:
    parser = cli_module._build_parser()
    listed = parser.parse_args(["key", "list", "--limit", "3", "--offset", "2"])
    created = parser.parse_args(
        ["key", "create", "--agent", "agent", "--agent-name", "", "--empty-scope"]
    )

    assert (listed.limit, listed.offset) == (3, 2)
    assert created.agent_name == ""


def test_alert_ack_rejects_removed_operator_option_without_echoing_it(
    capsys: pytest.CaptureFixture[str],
) -> None:
    result = cli_module.main(
        ["alert", "--socket", "/tmp/admin.sock", "ack", "event", "--by=operator-marker"]
    )

    assert result == 2
    stderr = capsys.readouterr().err
    assert stderr == "error: alert ack no longer accepts an operator option\n"
    assert "--by" not in stderr
    assert "operator-marker" not in stderr


@pytest.mark.parametrize(
    ("field", "value", "reason_code"),
    [
        ("vault_account", "fixture-secret-account", "invalid_account"),
        ("vault_url", "https://127.0.0.1:18444/?token=fixture-secret-url", "origin_required"),
    ],
)
def test_config_validators_return_fixed_typed_errors(
    field: str, value: str, reason_code: str
) -> None:
    with pytest.raises(ConfigError) as caught:
        GarakConfig.from_dict({field: value})

    error = caught.value
    assert error.field == field
    assert error.reason_code == reason_code
    assert error.hint == "Check the configuration and try again."
    assert value not in str(error)
    assert value not in error.hint


def test_legacy_one_message_config_error_does_not_retain_input() -> None:
    error = ConfigError("fixture-secret-legacy-message")

    assert error.field == "configuration"
    assert error.reason_code == "invalid"
    assert "fixture-secret-legacy-message" not in str(error)
    assert "fixture-secret-legacy-message" not in repr(error)


def test_duplicate_unknown_and_overflow_config_errors_have_fixed_shape() -> None:
    with pytest.raises(ConfigError) as duplicate:
        _reject_duplicate_keys(
            [
                ("vault_account", "fixture@example.invalid"),
                ("vault_account", "fixture-secret-duplicate"),
            ]
        )
    assert (duplicate.value.field, duplicate.value.reason_code) == (
        "configuration",
        "duplicate_key",
    )
    assert "fixture-secret-duplicate" not in str(duplicate.value)

    with pytest.raises(ConfigError) as unknown:
        GarakConfig.from_dict({"fixture-secret-key": "fixture-secret-value"})
    assert (unknown.value.field, unknown.value.reason_code) == (
        "configuration",
        "unknown_key",
    )
    assert "fixture-secret" not in str(unknown.value)

    with pytest.raises(ConfigError) as overflow:
        GarakConfig.from_dict({"read_timeout_seconds": 10**1000})
    assert (overflow.value.field, overflow.value.reason_code) == (
        "read_timeout_seconds",
        "out_of_range",
    )


@pytest.mark.parametrize(
    ("field", "value", "reason_code"),
    [
        ("vault_account", "fixture-secret-account-from-daemon", "invalid_account"),
        (
            "vault_url",
            "https://127.0.0.1:18444/?token=fixture-secret-url-from-daemon",
            "origin_required",
        ),
    ],
)
def test_daemon_config_error_stderr_is_value_free(
    tmp_path: Path, field: str, value: str, reason_code: str
) -> None:
    scratch_home = tmp_path / "scratch-home"
    scratch_home.mkdir()
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({field: value}) + "\n", encoding="utf-8")
    env = os.environ.copy()
    env.update(
        {
            "HOME": str(scratch_home),
            "GARAK_HOME": str(scratch_home / ".garak"),
            "XDG_CONFIG_HOME": str(scratch_home / "config"),
            "XDG_DATA_HOME": str(scratch_home / "data"),
            "XDG_STATE_HOME": str(scratch_home / "state"),
            "XDG_CACHE_HOME": str(scratch_home / "cache"),
            "GARAK_BW_BINARY": str(tmp_path / "missing-bw"),
            "GARAK_VAULT_ACCOUNT": "fixture@example.invalid",
            "PYTHONPATH": str(Path(__file__).parents[1] / "src"),
        }
    )

    result = subprocess.run(
        [sys.executable, "-m", "garak.server", "--config", str(config_path)],
        cwd=Path(__file__).parents[1],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )

    assert result.returncode == 2
    # Superseded one-line assertion: config diagnostics now include the fixed hint line.
    assert result.stderr == (
        f"garak: config error: {field}: {reason_code}\n"
        "hint: Check the configuration and try again.\n"
    )
    assert value not in result.stderr
    assert result.stdout == ""


def test_security_path_error_string_is_value_free(tmp_path: Path) -> None:
    secret_path = tmp_path / "fixture-secret-path"
    error = SecurityPathError("path", "symlink")

    assert error.field == "path"
    assert error.reason_code == "symlink"
    assert str(error) == "path: symlink"
    assert str(secret_path) not in str(error)
