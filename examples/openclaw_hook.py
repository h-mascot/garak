"""OpenClaw / Python startup hook example.

Captures exact raw UTF-8 bytes without shell expansion or newline stripping,
and passes them directly to an in-process consumer callback.
"""

from __future__ import annotations

import subprocess
from typing import Callable


class HookError(RuntimeError):
    """Stable, value-free error raised when the Garak child cannot fetch."""


def hydrate_secret(
    item_name: str,
    consume: Callable[[bytes], None],
    *,
    garak_bin: str = "garak",
    timeout: float = 120.0,
) -> None:
    """Fetch item_name via the Garak CLI and deliver exact bytes in-process."""
    # No shell, no argv secrets, no newline stripping; the terminator keeps a
    # configured item beginning with '-' in the positional argument slot.
    try:
        result = subprocess.run(
            [garak_bin, "get", "--", item_name],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise HookError("openclaw_timeout") from None
    except subprocess.CalledProcessError:
        raise HookError("openclaw_fetch_failed") from None
    except (OSError, ValueError):
        raise HookError("openclaw_client_unavailable") from None
    consume(result.stdout)
