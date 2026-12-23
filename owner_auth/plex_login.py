"""A regular test of PLEX_TOKEN against the Plex server itself, for `data/login-status`."""

from __future__ import annotations

import time

import requests

CHECK_SECONDS = 1800
CONFIRM_SECONDS = 300


class PlexLogin:
    """Calling an instance returns "ok", "refused", "unreachable" or "unknown" (no result yet).

    A state other than "ok" is returned only after two consecutive tests with the same result, since
    a Plex server that restarts can refuse or miss a single request.
    """

    def __init__(self, url: str, token: str) -> None:
        self._url = url.rstrip("/") + "/library/sections"
        self._token = token
        self._state = "unknown"
        self._latest = ""
        self._due = 0.0

    def __call__(self) -> str:
        if time.monotonic() >= self._due:
            latest = self._test()
            if latest in ("ok", self._latest):
                self._state = latest
            self._latest = latest
            self._due = time.monotonic() + (CHECK_SECONDS if latest == "ok" else CONFIRM_SECONDS)
        return self._state

    def _test(self) -> str:
        try:
            # The token travels in a header, and a redirect would send it to another address.
            code = requests.get(
                self._url,
                headers={"X-Plex-Token": self._token, "Accept": "application/json"},
                timeout=15,
                allow_redirects=False,
            ).status_code
        except requests.RequestException:
            return "unreachable"
        return {200: "ok", 401: "refused", 403: "refused"}.get(code, "unreachable")
