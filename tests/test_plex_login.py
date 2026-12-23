"""The test of PLEX_TOKEN and data/login-status, against a small local server instead of Plex."""

import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from owner_auth import login_status, plex_login
from owner_auth.plex_login import CHECK_SECONDS, CONFIRM_SECONDS, PlexLogin


class PlexLoginTests(unittest.TestCase):
    def setUp(self):
        case = self
        self.code, self.seen, self.now = 200, [], 1000.0

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                case.seen.append((self.path, self.headers.get("X-Plex-Token")))
                self.send_response(case.code)
                if case.code == 302:
                    self.send_header("Location", "/elsewhere")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        clock = mock.patch.object(plex_login.time, "monotonic", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        proxies = mock.patch.dict("os.environ", {"no_proxy": "*", "NO_PROXY": "*"})
        proxies.start()
        self.addCleanup(proxies.stop)
        self.login = PlexLogin(f"http://127.0.0.1:{self.server.server_port}/", "invented-token")

    def later(self, seconds, code):
        self.now += seconds
        self.code = code
        return self.login()

    def test_the_token_travels_in_a_header_only(self):
        self.assertEqual(self.login(), "ok")
        self.assertEqual(self.seen, [("/library/sections", "invented-token")])

    def test_one_test_every_thirty_minutes(self):
        for _ in range(120):
            self.login()
            self.now += 30
        self.assertEqual(len(self.seen), 3600 // CHECK_SECONDS)

    def test_a_refusal_requires_a_confirmation(self):
        self.login()
        self.assertEqual(self.later(CHECK_SECONDS, 401), "ok")
        self.assertEqual(self.later(CONFIRM_SECONDS, 401), "refused")
        self.assertEqual(self.later(CONFIRM_SECONDS, 200), "ok")

    def test_a_restart_of_plex_is_not_reported(self):
        self.login()
        self.assertEqual(self.later(CHECK_SECONDS, 503), "ok")
        self.assertEqual(self.later(CONFIRM_SECONDS, 401), "ok")
        self.assertEqual(self.later(CONFIRM_SECONDS, 200), "ok")

    def test_an_absent_plex_server(self):
        self.login()
        self.server.shutdown()
        self.server.server_close()
        self.assertEqual(self.later(CHECK_SECONDS, 0), "ok")
        self.assertEqual(self.later(CONFIRM_SECONDS, 0), "unreachable")

    def test_a_redirect_does_not_receive_the_token(self):
        self.later(0, 302)
        self.assertEqual(self.later(CONFIRM_SECONDS, 302), "unreachable")
        self.assertEqual({path for path, _ in self.seen}, {"/library/sections"})

    def test_the_file_is_written_by_the_thread_and_errors_do_not_end_it(self):
        answers = iter(["ok", RuntimeError("x"), "refused"])

        def state():
            answer = next(answers, "refused")
            if isinstance(answer, Exception):
                raise answer
            return answer

        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(login_status, "STEP_SECONDS", 0.05), \
                self.assertLogs("login-status", "WARNING") as logs:
            login_status.watch(Path(folder), state)
            file, end = Path(folder) / "login-status", time.time() + 5
            while time.time() < end and not (file.exists() and file.read_text().startswith("refused ")):
                time.sleep(0.02)
            self.assertRegex(file.read_text(), r"\Arefused \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\n\Z")
        self.assertEqual(len(logs.output), 1)
        self.assertNotIn("x", logs.output[0].split(":")[-1].replace("RuntimeError", ""))


if __name__ == "__main__":
    unittest.main()
