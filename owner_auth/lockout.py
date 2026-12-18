"""Wrong passphrases on `/login`, counted per source address and kept across restarts.

Five failures from one source within 15 minutes lock that source. Past 20 failures from all
sources in the window, every source that has failed at least once is locked too, while one
with no failure (the owner, in the normal case) can still sign in: a prober with many
addresses gets one guess per address, and can't lock the owner out.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import logging
import os
import tempfile
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

    from starlette.requests import Request

logger = logging.getLogger(__name__)

LOCKOUT_FAILURES = 5
LOCKOUT_WINDOW = 900
LOCKOUT_GLOBAL_FAILURES = 20
MAX_LOCKOUT_SOURCES = 1000

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address
_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_trusted_proxies(value: str) -> list[_Network]:
    """The networks in a comma-separated list; an entry that isn't one is logged and skipped."""
    nets: list[_Network] = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid OAUTH_TRUSTED_PROXIES entry %r", item)
    return nets


def _address(value: str | None) -> _Address | None:
    if not value:
        return None
    value = value.strip()
    if value.startswith("[") and "]" in value:  # [v6]:port
        value = value[1 : value.index("]")]
    elif value.count(":") == 1:  # v4:port
        value = value.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def _source_key(addr: _Address | None) -> str:
    """One IPv4 address, or one IPv6 /64 (one client usually holds a whole /64)."""
    if addr is None:
        return "unknown"
    if isinstance(addr, ipaddress.IPv6Address):
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


def client_source(request: Request, trusted_proxies: list[_Network]) -> str:
    """The address a sign-in attempt comes from.

    The right-most X-Forwarded-For entry counts, and only when the TCP peer is a trusted proxy
    (the Tailscale sidecar, on 127.0.0.1 in the same network namespace): that entry is the one
    the proxy added, whereas entries further left come from the client and can be forged.
    """
    peer = _address(request.client.host if request.client else None)
    if peer is not None and any(peer in net for net in trusted_proxies):
        forwarded = request.headers.get("x-forwarded-for", "")
        forwarded_addr = _address(forwarded.split(",")[-1] if forwarded else "")
        if forwarded_addr is not None:
            return _source_key(forwarded_addr)
    return _source_key(peer)


class Lockout:
    """The failure record: {source: [time, ...]}, oldest first, saved to ``path``."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.failures: dict[str, list[float]] = self._load()

    def _load(self) -> dict[str, list[float]]:
        try:
            with self.path.open(encoding="utf-8") as fh:
                raw = json.load(fh)
        except FileNotFoundError:
            return {}
        except (ValueError, OSError) as exc:
            logger.warning("Cannot read %s (%s); starting with no failed sign-ins", self.path, exc)
            return {}
        items = raw.get("failures", {}) if isinstance(raw, dict) else {}
        if not isinstance(items, dict):
            return {}
        cutoff = time.time() - LOCKOUT_WINDOW
        out: dict[str, list[float]] = {}
        for source, times in items.items():
            if not isinstance(source, str) or not isinstance(times, list):
                continue
            kept = sorted(float(t) for t in times if isinstance(t, int | float) and t >= cutoff)
            if kept:
                out[source[:64]] = kept[-LOCKOUT_GLOBAL_FAILURES:]
        return out

    def _save(self) -> None:
        """Atomic, mode 0600. A failed write is logged and the record stays in memory, so a
        full disk never opens the sign-in page wider than it was."""
        tmp: str | None = None
        try:
            fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".oauth-lockout.")
            with contextlib.suppress(OSError):  # some ACL file systems refuse chmod
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"failures": self.failures}, fh)
            os.replace(tmp, self.path)
            tmp = None
        except OSError as exc:
            logger.warning("Cannot save the sign-in lockout state: %s", exc)
        finally:
            if tmp:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)

    def _prune(self, now: float) -> bool:
        cutoff = now - LOCKOUT_WINDOW
        changed = False
        for source in list(self.failures):
            kept = [t for t in self.failures[source] if t >= cutoff]
            if len(kept) != len(self.failures[source]):
                changed = True
                if kept:
                    self.failures[source] = kept
                else:
                    del self.failures[source]
        return changed

    def record(self, source: str, now: float) -> None:
        self._prune(now)
        times = self.failures.setdefault(source, [])
        times.append(now)
        del times[:-LOCKOUT_GLOBAL_FAILURES]
        while len(self.failures) > MAX_LOCKOUT_SOURCES:
            oldest = min(self.failures, key=lambda s: self.failures[s][-1])
            del self.failures[oldest]
        self._save()

    def wait(self, source: str, now: float) -> float:
        """Seconds until ``source`` may try again (0 when it may try now)."""
        if self._prune(now):
            self._save()
        own = self.failures.get(source, [])
        if len(own) >= LOCKOUT_FAILURES:
            return own[-LOCKOUT_FAILURES] + LOCKOUT_WINDOW - now
        if own:
            everyone = sorted(t for times in self.failures.values() for t in times)
            if len(everyone) >= LOCKOUT_GLOBAL_FAILURES:
                # Until the overall count drops below the ceiling, or this source's own
                # failures expire, whichever is first.
                return (
                    min(
                        everyone[-LOCKOUT_GLOBAL_FAILURES] + LOCKOUT_WINDOW,
                        own[-1] + LOCKOUT_WINDOW,
                    )
                    - now
                )
        return 0.0
