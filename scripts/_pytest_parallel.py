#!/usr/bin/env python3
"""Stdlib bounded-parallel pytest runner for scripts/check.

Uses structured pytest collection (immune to PYTEST_ADDOPTS/verbosity flags),
shards collected node IDs round-robin across a polite worker count (default
min(4, cpu_count), configurable via GARAK_CHECK_WORKERS), isolates each shard's
basetemp, terminates and reaps child process groups (with SIGKILL escalation)
on SIGINT/SIGTERM without acquiring locks inside signal handlers, and verifies
complete execution parity without requiring third-party pytest plugins.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any


class _SignalInterrupt(BaseException):
    """Raised from the main-thread signal handler without acquiring any lock."""

    def __init__(self, signum: int) -> None:
        self.signum = signum
        super().__init__(f"signal {signum}")


_COLLECT_SNIPPET = r"""
import json, sys, pytest

out_path = sys.argv[1]
target = sys.argv[2]

class _Collector:
    def __init__(self):
        self.node_ids = []
    def pytest_collection_modifyitems(self, items):
        self.node_ids = [item.nodeid for item in items]

collector = _Collector()
rc = pytest.main([target, "--collect-only", "-q", "-o", "addopts="], plugins=[collector])
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump({"returncode": int(rc), "node_ids": collector.node_ids}, fh)
raise SystemExit(int(rc))
"""

_RUN_SHARD_SNIPPET = r"""
import json, sys, pytest

result_path = sys.argv[1]
basetemp = sys.argv[2]
node_ids = sys.argv[3:]

class _Counter:
    def __init__(self):
        self.counts = {}
    def pytest_runtest_logreport(self, report):
        if report.when == "call":
            if report.passed:
                key = "xpassed" if getattr(report, "wasxfail", False) else "passed"
            elif report.failed:
                key = "failed"
            else:
                key = "xfailed" if getattr(report, "wasxfail", False) else "skipped"
            self.counts[key] = self.counts.get(key, 0) + 1
        elif report.when == "setup" and report.skipped:
            key = "xfailed" if getattr(report, "wasxfail", False) else "skipped"
            self.counts[key] = self.counts.get(key, 0) + 1
        elif report.when in ("setup", "teardown") and report.failed:
            self.counts["error"] = self.counts.get("error", 0) + 1

counter = _Counter()
rc = pytest.main(
    ["-q", "-o", "addopts=", f"--basetemp={basetemp}", "--", *node_ids],
    plugins=[counter],
)
with open(result_path, "w", encoding="utf-8") as fh:
    json.dump({"returncode": int(rc), "counts": counter.counts}, fh)
raise SystemExit(int(rc))
"""


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTEST_ADDOPTS", None)
    return env


def _default_workers() -> int:
    raw = os.environ.get("GARAK_CHECK_WORKERS", "").strip()
    if raw:
        try:
            parsed = int(raw)
            if parsed >= 1:
                return parsed
        except ValueError:
            pass
    cpus = os.cpu_count() or 1
    return max(1, min(4, cpus))


class _ProcessRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._procs: set[subprocess.Popen[str]] = set()
        self._cancelled = False

    def register(self, proc: subprocess.Popen[str]) -> bool:
        """Register proc; returns False if already cancelled (and terminates proc)."""
        with self._lock:
            if self._cancelled:
                self._terminate_proc(proc)
                return False
            self._procs.add(proc)
            return True

    def unregister(self, proc: subprocess.Popen[str]) -> None:
        with self._lock:
            self._procs.discard(proc)

    @staticmethod
    def _group_alive(pgid: int) -> bool:
        try:
            os.killpg(pgid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False

    @staticmethod
    def _terminate_proc(proc: subprocess.Popen[str]) -> None:
        # Signal the entire process group even if the leader already exited,
        # because a descendant may still be alive and holding stdout open.
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except OSError:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    return

    @staticmethod
    def _kill_proc(proc: subprocess.Popen[str]) -> None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except OSError:
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    return

    @classmethod
    def terminate_and_reap_group(
        cls, proc: subprocess.Popen[str], *, grace_seconds: float = 2.0
    ) -> None:
        """Signal an entire process group with SIGTERM, wait, and escalate to SIGKILL."""
        cls._terminate_proc(proc)
        deadline = time.monotonic() + grace_seconds
        rem = max(0.0, deadline - time.monotonic())
        if proc.poll() is None:
            try:
                proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                pass
        while cls._group_alive(proc.pid) and time.monotonic() < deadline:
            time.sleep(0.02)
        if proc.poll() is None or cls._group_alive(proc.pid):
            cls._kill_proc(proc)
            if proc.poll() is None:
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
            kill_deadline = time.monotonic() + 1.0
            while cls._group_alive(proc.pid) and time.monotonic() < kill_deadline:
                time.sleep(0.02)

    def cancel_all(self, *, grace_seconds: float = 2.0) -> None:
        """Terminate and reap all tracked child process groups (escalating to SIGKILL)."""
        with self._lock:
            self._cancelled = True
            procs = list(self._procs)
            self._procs.clear()
        for proc in procs:
            self._terminate_proc(proc)
        deadline = time.monotonic() + grace_seconds
        for proc in procs:
            rem = max(0.0, deadline - time.monotonic())
            if proc.poll() is None:
                try:
                    proc.wait(timeout=rem)
                except subprocess.TimeoutExpired:
                    pass
            # Also wait for any surviving descendants in the process group until deadline.
            while self._group_alive(proc.pid) and time.monotonic() < deadline:
                time.sleep(0.02)
            if proc.poll() is None or self._group_alive(proc.pid):
                self._kill_proc(proc)
                if proc.poll() is None:
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass
                kill_deadline = time.monotonic() + 1.0
                while self._group_alive(proc.pid) and time.monotonic() < kill_deadline:
                    time.sleep(0.02)


def _run_managed(
    cmd: list[str], registry: _ProcessRegistry, *, env: dict[str, str]
) -> tuple[int, str]:
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
        start_new_session=True,
    )
    if not registry.register(proc):
        registry.terminate_and_reap_group(proc, grace_seconds=1.0)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        return 130, ""
    output, _ = proc.communicate()
    rc = int(proc.returncode)
    registry.unregister(proc)
    return rc, output


def _collect_node_ids(
    target: str, workdir: str, registry: _ProcessRegistry, env: dict[str, str]
) -> tuple[int, list[str], str]:
    out_path = os.path.join(workdir, "collected.json")
    rc, output = _run_managed(
        [sys.executable, "-c", _COLLECT_SNIPPET, out_path, target],
        registry,
        env=env,
    )
    if rc != 0 or not os.path.exists(out_path):
        return (rc if rc != 0 else 1), [], output
    with open(out_path, encoding="utf-8") as fh:
        payload = json.load(fh)
    return int(payload["returncode"]), list(payload["node_ids"]), output


def _run_shard(
    shard_idx: int,
    node_ids: list[str],
    workdir: str,
    registry: _ProcessRegistry,
    env: dict[str, str],
) -> dict[str, Any]:
    t0 = time.monotonic()
    shard_tmp = os.path.join(workdir, f"shard-{shard_idx}")
    result_path = os.path.join(workdir, f"result-{shard_idx}.json")
    rc, output = _run_managed(
        [sys.executable, "-c", _RUN_SHARD_SNIPPET, result_path, shard_tmp, *node_ids],
        registry,
        env=env,
    )
    elapsed = time.monotonic() - t0
    counts: dict[str, int] = {}
    if os.path.exists(result_path):
        try:
            with open(result_path, encoding="utf-8") as fh:
                counts = dict(json.load(fh).get("counts", {}))
        except Exception:
            counts = {}
    return {
        "shard": shard_idx,
        "expected": len(node_ids),
        "returncode": rc,
        "elapsed": elapsed,
        "counts": counts,
        "output": output,
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    target = args[0] if args else "tests/"
    workers = _default_workers()
    env = _clean_env()
    registry = _ProcessRegistry()

    def _on_signal(signum: int, _frame: Any) -> None:
        # Pure exception raise: acquires zero locks, never deadlocks on
        # re-entrant signals, and immediately interrupts blocking waits.
        raise _SignalInterrupt(signum)

    prev_sigint = signal.signal(signal.SIGINT, _on_signal)
    prev_sigterm = signal.signal(signal.SIGTERM, _on_signal)
    try:
        if workers <= 1:
            rc, output = _run_managed(
                [sys.executable, "-m", "pytest", target, "-q", "-o", "addopts="],
                registry,
                env=env,
            )
            sys.stdout.write(output)
            return rc

        t0 = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="garak-pytest-shards-") as workdir:
            rc, node_ids, collect_out = _collect_node_ids(
                target, workdir, registry, env
            )
            if rc != 0:
                sys.stdout.write(collect_out)
                return rc
            if not node_ids:
                sys.stderr.write("pytest-parallel: no tests collected\n")
                return 5

            worker_count = min(workers, len(node_ids))
            shards = [node_ids[i::worker_count] for i in range(worker_count)]

            results: list[dict[str, Any]] = []
            pool = concurrent.futures.ThreadPoolExecutor(max_workers=worker_count)
            try:
                futures = [
                    pool.submit(_run_shard, idx, shard, workdir, registry, env)
                    for idx, shard in enumerate(shards)
                ]
                for fut in concurrent.futures.as_completed(futures):
                    results.append(fut.result())
            finally:
                # Kill and reap any remaining children before waiting for pool threads.
                signal.signal(signal.SIGINT, signal.SIG_IGN)
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                registry.cancel_all()
                pool.shutdown(wait=True, cancel_futures=True)

        results.sort(key=lambda item: item["shard"])
        totals: dict[str, int] = {}
        failed = False
        for res in results:
            for key, value in res["counts"].items():
                totals[key] = totals.get(key, 0) + value
            if res["returncode"] != 0:
                failed = True
                sys.stdout.write(
                    f"\n--- shard {res['shard']} FAILED (rc={res['returncode']}, "
                    f"{res['elapsed']:.2f}s) ---\n{res['output']}\n"
                )

        executed = sum(totals.values())
        elapsed = time.monotonic() - t0
        if executed != len(node_ids):
            failed = True
            sys.stderr.write(
                f"pytest-parallel: collected {len(node_ids)} tests, executed {executed}\n"
            )
        parts = [f"{totals[k]} {k}" for k in sorted(totals)]
        summary = ", ".join(parts) if parts else "0 ran"
        sys.stdout.write(
            f"{summary} in {elapsed:.2f}s ({len(node_ids)} collected, {worker_count} workers)\n"
        )
        return 1 if failed else 0
    except _SignalInterrupt as exc:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        registry.cancel_all()
        return 128 + exc.signum
    except KeyboardInterrupt:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        registry.cancel_all()
        return 130
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        registry.cancel_all()
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)


if __name__ == "__main__":
    raise SystemExit(main())
