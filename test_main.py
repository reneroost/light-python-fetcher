"""
Runs main.py as the server does and asks it for pages of a small local site. Nothing leaves this
machine: no proxy account, no real site. Whether a real site accepts a profile is not tested here.

    .venv/bin/python -m unittest -v

What the tests hold still is what news-scraper relies on. Its own half of the same agreement is in
CurlCffiFetchRequestWireTest and SidecarClientContractTest: change both, and deploy this service first.
"""
from __future__ import annotations

import gzip
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Every curlCffiName in news-scraper's BrowserProfile.
PROFILES = ["chrome151_macos", "chrome154", "firefox153", "firefox160", "safari260", "safari2601"]

MIB = 1024 * 1024
# More than main.py's MAX_PAGE_BYTES.
TOO_MANY_MIB = 17

PAGE = "<html><body>Õhtu uudised</body></html>"


class Site(BaseHTTPRequestHandler):
    """The local site, and the proxy: a proxied http:// request names the whole address."""

    protocol_version = "HTTP/1.1"
    # (address asked for, headers as sent), oldest first.
    seen: list[tuple[str, list[tuple[str, str]]]] = []
    # The bodies of the POSTs, oldest first.
    posted: list[bytes] = []

    def do_POST(self) -> None:
        Site.posted.append(self.rfile.read(int(self.headers["Content-Length"])))
        self.do_GET()

    def do_GET(self) -> None:
        Site.seen.append((self.path, self.headers.items()))
        match self.path:
            case "/moved":
                self.answer(302, b"", Location="/page")
            case "/moved-to-a-file":
                self.answer(302, b"", Location=f"file://{HERE}/main.py")
            case "/missing":
                self.answer(404, b"no such page")
            case "/broken":
                self.answer(503, b"try later")
            case "/slow":
                time.sleep(4)
                self.answer(200, PAGE.encode())
            case "/large":
                self.answer(200, b"x" * (15 * MIB))
            case "/too-large-declared":
                self.answer(200, b"x" * (TOO_MANY_MIB * MIB))
            case "/too-large-unpacked":
                self.answer(200, gzip.compress(b"x" * (TOO_MANY_MIB * MIB)), Content_Encoding="gzip")
            case "/too-large-undeclared":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for _ in range(TOO_MANY_MIB):
                    self.wfile.write(b"%x\r\n%s\r\n" % (MIB, b"x" * MIB))
                self.wfile.write(b"0\r\n\r\n")
            case _:
                self.answer(200, PAGE.encode())

    def answer(self, status: int, body: bytes, **headers: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


class SiteServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *_: object) -> None:
        """The sidecar hanging up on a page is what several tests are about."""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class SidecarTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        site = SiteServer(("127.0.0.1", 0), Site)
        cls.addClassCleanup(site.server_close)
        threading.Thread(target=site.serve_forever, daemon=True).start()
        cls.addClassCleanup(site.shutdown)
        cls.site = f"http://127.0.0.1:{site.server_port}"

        port = free_port()
        cls.sidecar = f"http://127.0.0.1:{port}"
        cls.log = tempfile.TemporaryFile("w+")
        cls.addClassCleanup(cls.log.close)
        process = subprocess.Popen(
            [sys.executable, "main.py"],
            cwd=HERE,
            env={**os.environ, "SIDECAR_HOST": "127.0.0.1", "SIDECAR_PORT": str(port)},
            stdout=cls.log,
            stderr=subprocess.STDOUT,
        )
        cls.addClassCleanup(process.wait)
        cls.addClassCleanup(process.terminate)

        deadline = time.monotonic() + 30
        while True:
            try:
                cls.call("/health")
                return
            except OSError:
                if process.poll() is not None or time.monotonic() > deadline:
                    cls.log.seek(0)
                    raise RuntimeError(f"The sidecar did not start:\n{cls.log.read()}") from None
                time.sleep(0.1)

    def setUp(self) -> None:
        Site.seen.clear()
        Site.posted.clear()

    # ── Helpers ───────────────────────────────────────────────────────────────

    @classmethod
    def call(cls, path: str, body: dict | None = None) -> dict:
        request = urllib.request.Request(
            cls.sidecar + path,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        # No proxy, whatever the environment says.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=30) as response:
            return json.load(response)

    def fetch(self, url: str, **changes: object) -> dict:
        """A fetch with every field news-scraper sends."""
        return self.call("/api/v1/fetch", {
            "url": url if "://" in url else self.site + url,
            "impersonate": "chrome151_macos",
            "timeout": 10,
            "locale": "et-EE,et;q=0.9",
            "referrer_hint": "direct",
            **changes,
        })

    def refusal(self, **changes: object) -> int:
        """The HTTP status of a request the sidecar does not take."""
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.fetch("/page", **changes)
        caught.exception.close()
        return caught.exception.code

    def assertNoAnswer(self, result: dict, why: str) -> None:
        self.assertEqual((0, None), (result["status_code"], result["html"]))
        self.assertRegex(result["error"], why)

    # ── The page and its status ───────────────────────────────────────────────

    def test_a_page_comes_back_whole(self):
        self.assertEqual(
            {"html": PAGE, "final_url": self.site + "/page", "status_code": 200, "error": None},
            self.fetch("/page"),
        )

    def test_a_redirect_is_followed_and_its_end_named(self):
        result = self.fetch("/moved")
        self.assertEqual((200, self.site + "/page"), (result["status_code"], result["final_url"]))

    def test_the_sites_own_error_status_is_passed_on(self):
        for path, status, body in [("/missing", 404, "no such page"), ("/broken", 503, "try later")]:
            with self.subTest(path):
                result = self.fetch(path)
                self.assertEqual((status, body, None), (result["status_code"], result["html"], result["error"]))

    # ── No answer ─────────────────────────────────────────────────────────────

    def test_the_timeout_asked_for_is_the_one_used(self):
        start = time.monotonic()
        self.assertNoAnswer(self.fetch("/slow", timeout=1), "timed out")
        self.assertLess(time.monotonic() - start, 3)

    def test_a_site_that_is_down_is_no_answer(self):
        self.assertNoAnswer(self.fetch(f"http://127.0.0.1:{free_port()}/"), "connect")

    def test_only_web_addresses_are_opened(self):
        self.assertNoAnswer(self.fetch(f"file://{HERE}/main.py"), "file")
        self.assertNoAnswer(self.fetch("/moved-to-a-file"), "file")

    def test_a_page_over_the_limit_is_too_large(self):
        for path in ("/too-large-declared", "/too-large-undeclared", "/too-large-unpacked"):
            with self.subTest(path):
                self.assertNoAnswer(self.fetch(path), "^too_large$")

    def test_a_page_under_the_limit_is_not(self):
        self.assertEqual(15 * MIB, len(self.fetch("/large")["html"]))

    # ── The request ───────────────────────────────────────────────────────────

    def test_what_the_model_does_not_know_is_refused(self):
        self.assertEqual(422, self.refusal(timeout_seconds=10))
        self.assertEqual(422, self.refusal(referrer_hint="facebook"))
        self.assertEqual(422, self.refusal(json_body=""))
        self.assertEqual([], Site.seen)

    def test_the_proxy_is_used(self):
        # A name that only a proxy could reach.
        result = self.fetch("http://site.test/page", proxy_url=self.site.replace("://", "://user:secret@"))
        self.assertEqual(200, result["status_code"])
        [(address, headers)] = Site.seen
        self.assertEqual("http://site.test/page", address)
        self.assertIn(("Proxy-Authorization", "Basic dXNlcjpzZWNyZXQ="), headers)

    def test_a_dead_proxy_is_not_gone_around(self):
        self.assertNoAnswer(self.fetch("/page", proxy_url=f"http://127.0.0.1:{free_port()}"), "connect")
        self.assertEqual([], Site.seen)

    def test_the_headers_of_a_visit(self):
        # firefox153's own headers are not a page load's, so main.py must supply each of these.
        for hint, referrer in [
            ("direct", None),
            ("google_search", "https://www.google.com/"),
            ("google_news", "https://news.google.com/"),
            ("twitter", "https://t.co/"),
        ]:
            with self.subTest(hint):
                Site.seen.clear()
                self.fetch("/page", impersonate="firefox153", referrer_hint=hint)
                self.assertSent({
                    "referer": referrer,
                    "sec-fetch-site": "cross-site" if referrer else "none",
                    "sec-fetch-mode": "navigate",
                    "sec-fetch-user": "?1",
                    "sec-fetch-dest": "document",
                    "accept-language": "et-EE,et;q=0.9",
                    "content-type": None,
                    "origin": None,
                })
        self.assertEqual([], Site.posted)

    def test_a_json_body_is_posted_as_the_sites_own_page_would(self):
        body = '{"query":"{ uudised(piirkond: \\"Õismäe\\") }"}'
        for profile in PROFILES:
            with self.subTest(profile):
                self.setUp()
                result = self.fetch("/page", impersonate=profile, referrer_hint="google_search", json_body=body)
                self.assertEqual((200, PAGE), (result["status_code"], result["html"]))
                self.assertEqual([body.encode()], Site.posted)
                self.assertSent({
                    "content-type": "application/json",
                    "accept": "application/json",
                    "origin": self.site,
                    "referer": self.site + "/",
                    "sec-fetch-site": "same-origin",
                    "sec-fetch-mode": "cors",
                    "sec-fetch-dest": "empty",
                    "sec-fetch-user": None,
                    "upgrade-insecure-requests": None,
                    "accept-language": "et-EE,et;q=0.9",
                })

    def assertSent(self, expected: dict[str, str | None]) -> None:
        """The one request the site saw carried these headers once each, and none where None is expected."""
        [(_, headers)] = Site.seen
        for name, value in expected.items():
            sent = [v for key, v in headers if key.lower() == name]
            self.assertEqual([] if value is None else [value], sent, name)

    # ── Profiles ──────────────────────────────────────────────────────────────

    def test_every_profile_news_scraper_asks_for_is_offered_and_worn(self):
        self.assertEqual({"profiles": PROFILES}, self.call("/api/v1/profiles"))
        for profile in PROFILES:
            with self.subTest(profile):
                self.assertRegex(self.user_agent_of(profile), self.browser(profile))

    def test_a_profile_not_offered_becomes_the_fallback(self):
        self.assertEqual(self.user_agent_of("chrome151_macos"), self.user_agent_of("chrome1"))

    def user_agent_of(self, profile: str) -> str:
        Site.seen.clear()
        self.assertEqual(200, self.fetch("/page", impersonate=profile)["status_code"])
        [(_, headers)] = Site.seen
        [user_agent] = [value for key, value in headers if key.lower() == "user-agent"]
        return user_agent

    @staticmethod
    def browser(profile: str) -> str:
        """What the profile's User-Agent must hold: safari2601 is Safari 26.0.1, sent as Version/26.0."""
        name, version = re.match(r"([a-z]+)(\d+)", profile).groups()
        return rf"Version/{version[:2]}\.\d.* Safari/" if name == "safari" else rf"(?i){name}/{version}\."

    # ── Health ────────────────────────────────────────────────────────────────

    def test_health_names_the_pinned_curl_cffi(self):
        [pinned] = re.findall(r"^curl_cffi==(\S+)$", (HERE / "requirements.in").read_text(), re.MULTILINE)
        self.assertEqual({"status": "ok", "curl_cffi": pinned}, self.call("/health"))


if __name__ == "__main__":
    unittest.main()
