"""
curl_cffi sidecar: fetches one page per request, as a browser would.

news-scraper sends nearly all its fetches here (its CurlCffiSidecarFetcher). A
curl_cffi profile is one browser version's TLS handshake, HTTP/2 settings and
headers in one bundle. This service adds the headers that depend on the visit and
returns the page with the site's status. Retries, the choice of profile, proxy
sessions and challenge pages are news-scraper's business.

  POST /api/v1/fetch     one page
  GET  /api/v1/profiles  the profiles on offer; news-scraper checks them at startup
  GET  /health           liveness, and the curl_cffi version in use

Nothing here authenticates, and it opens any http(s) address it is given: it must
listen on loopback only.

Which profile passes at which site, and how to test and ship a curl_cffi upgrade:
FETCHERS.md in news-scraper. Why something is as it is: this repository's git log.
"""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from enum import Enum
from urllib.parse import urlsplit

import curl_cffi
import uvicorn
from curl_cffi import CurlECode, CurlOpt, get_fingerprint
from curl_cffi.requests import AsyncSession
from curl_cffi.requests.exceptions import RequestException, Timeout
from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field

# ── Logging ───────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
log = logging.getLogger(__name__)

# ── Profiles ──────────────────────────────────────────────────────────────────

# What is offered to news-scraper: every curlCffiName in its BrowserProfile. A new
# name goes here first, and an old one leaves here last, so that news-scraper never
# asks for a name this service lacks.
_PROFILE_CANDIDATES: frozenset[str] = frozenset({
    "chrome154",
    "chrome151_macos",
    "firefox160",
    "firefox153",
    "safari2601",
    "safari260",
})

# Fetches for a name that is not offered.
FALLBACK_IMPERSONATE_PROFILE = "chrome151_macos"


def _supported_profiles() -> frozenset[str]:
    """
    The candidates the installed curl_cffi knows. One it lacks is left out: its
    fetches get the fallback, and news-scraper's startup check reports it.
    """
    supported: set[str] = set()
    for name in sorted(_PROFILE_CANDIDATES):
        try:
            get_fingerprint(name)
            supported.add(name)
        except Exception as exc:
            log.error("Profile %r is not in curl_cffi %s: %s", name, curl_cffi.__version__, exc)

    if not supported:
        raise RuntimeError(f"curl_cffi {curl_cffi.__version__} knows none of {sorted(_PROFILE_CANDIDATES)}")
    return frozenset(supported)


SUPPORTED_IMPERSONATE_PROFILES: frozenset[str] = _supported_profiles()

# ── Constants ─────────────────────────────────────────────────────────────────

# Upstream budget when a request omits `timeout`. The Java caller always sends it
# (scraper.fetcher.curl-cffi-sidecar.default-timeout-seconds, sized from measured fetch
# durations), so this only matches that value rather than deciding it.
DEFAULT_TIMEOUT_SECONDS = 10

# ── App / lifespan ────────────────────────────────────────────────────────────


@asynccontextmanager
async def lifespan(_: FastAPI):
    log.info(
        "curl_cffi sidecar ready: curl_cffi %s, profiles %s",
        curl_cffi.__version__, sorted(SUPPORTED_IMPERSONATE_PROFILES),
    )
    yield


app = FastAPI(title="curl-cffi-sidecar", lifespan=lifespan)

# ── ReferrerHint ──────────────────────────────────────────────────────────────


class ReferrerHint(str, Enum):
    """
    Where the visitor came from. The values are the Java ReferrerHint's
    sidecarValue(): any other is an HTTP 422, so add a new one here first.
    """
    GOOGLE_SEARCH = "google_search"
    GOOGLE_NEWS   = "google_news"
    TWITTER       = "twitter"
    DIRECT        = "direct"


# The Referer header. Empty: none is sent.
_REFERRER_URL: dict[ReferrerHint, str] = {
    ReferrerHint.GOOGLE_SEARCH: "https://www.google.com/",
    ReferrerHint.GOOGLE_NEWS:   "https://news.google.com/",
    ReferrerHint.TWITTER:       "https://t.co/",
    ReferrerHint.DIRECT:        "",
}


# ── DTOs ──────────────────────────────────────────────────────────────────────


class CurlCffiFetchRequest(BaseModel):
    """
    The Java CurlCffiFetchRequest, field for field.

    An unknown field is an HTTP 422. The Java side once sent the timeout as
    ``timeout_seconds``; ignored, that name left every fetch on
    DEFAULT_TIMEOUT_SECONDS for months.
    """
    model_config = ConfigDict(extra="forbid")

    url:           str
    proxy_url:     str | None   = Field(default=None)
    impersonate:   str          = Field(default=FALLBACK_IMPERSONATE_PROFILE)
    timeout:       int          = Field(default=DEFAULT_TIMEOUT_SECONDS, ge=1, le=120)
    # The Accept-Language value, for the country of the proxy's exit.
    locale:        str          = Field(default="en-US,en;q=0.9")
    referrer_hint: ReferrerHint = Field(default=ReferrerHint.DIRECT)
    # Sent as it is in a POST, which then goes out as the call of the site's own
    # page: referrer_hint does not apply. Without it the fetch is a GET.
    json_body:     str | None   = Field(default=None, min_length=1)


class CurlCffiFetchResponse(BaseModel):
    html:        str | None = None
    final_url:   str | None = None
    # The site's status; 0 when no answer of it arrived.
    status_code: int
    # Why there is no answer, in curl's words, for the Java log. Java acts on one
    # value alone: it retries everything but ERROR_TOO_LARGE.
    error:       str | None = None


# Must match SidecarClient.ERROR_TOO_LARGE in the Java codebase.
ERROR_TOO_LARGE: str = "too_large"


# ── Sessions ──────────────────────────────────────────────────────────────────

# The largest page read, in unpacked bytes. Without it a 1.2 MB gzip page that
# unpacks to 1.5 GB got both workers killed at the unit's MemoryMax. libcurl
# 8.23.0 stops declared, chunked, gzip, br and zstd bodies alike. Java refuses an
# answer over 16 MB too (scraper.outbound.max-document-bytes), so nothing it
# would accept is lost.
MAX_PAGE_BYTES: int = 16 * 1024 * 1024


def _new_session(profile: str) -> AsyncSession:
    """
    A session for one fetch, to be closed when the fetch ends.

    Not pooled: the Java caller sends a fresh proxy session with every fetch and
    another profile with a retry, so a pool never hits. It only held finished
    sessions, about 1.2 MB each, until the service ran out of memory.

    tls_permute_extensions shuffles the ClientHello extensions as Chrome does, on
    Safari and Firefox too, which do not. Leave it there: in their real order
    safari260 passed 0/20 at thehill.com, against 7/20 shuffled. Sites seem to know
    curl_cffi's own handshakes (news-scraper's FETCHERS.md, "Do not make a profile
    more like its browser without a paired test").
    """
    return AsyncSession(
        impersonate=profile,
        extra_fp={"tls_permute_extensions": True},
        curl_options={
            CurlOpt.MAXFILESIZE_LARGE: MAX_PAGE_BYTES,
            # libcurl also opens file:// and other schemes unless told not to.
            CurlOpt.PROTOCOLS_STR: "http,https",
            CurlOpt.REDIR_PROTOCOLS_STR: "http,https",
        },
    )


def _contextual_headers(locale: str, hint: ReferrerHint) -> dict[str, str]:
    """
    The headers that depend on the visit. All others, User-Agent and sec-ch-ua
    among them, come with the profile and match its handshake: never set them here.

    A browser sends all four Sec-Fetch-* headers on a page load, so all four go out.
    Two oddities stay: Safari sends no Sec-Fetch-User (WebKit bug 247697), and
    firefox153's own headers were recorded from a script's request (Priority u=4, no
    Upgrade-Insecure-Requests). With a page load's, firefox153 passed 1/10 at
    www.ft.com and 0/10 at www.politico.com, against 10/10.
    """
    referrer = _REFERRER_URL[hint]
    headers = {
        "Accept-Language": locale,
        "Sec-Fetch-Site":  "cross-site" if referrer else "none",
        "Sec-Fetch-Mode":  "navigate",
        "Sec-Fetch-User":  "?1",
        "Sec-Fetch-Dest":  "document",
    }
    if referrer:
        headers["Referer"] = referrer
    return headers


def _api_call_headers(locale: str, url: str) -> dict[str, str | None]:
    """
    The headers of a POST that the site's own page would send with fetch(). None
    takes out a header the profile has for a page load.
    """
    address = urlsplit(url)
    origin = f"{address.scheme}://{address.netloc}"
    return {
        "Accept":                    "application/json",
        "Accept-Language":           locale,
        "Content-Type":              "application/json",
        "Origin":                    origin,
        "Referer":                   origin + "/",
        "Sec-Fetch-Site":            "same-origin",
        "Sec-Fetch-Mode":            "cors",
        "Sec-Fetch-Dest":            "empty",
        "Sec-Fetch-User":            None,
        "Upgrade-Insecure-Requests": None,
    }


def _resolve_profile(requested: str) -> str:
    """The requested profile; the fallback for one that is not offered; any, if curl_cffi lacks the fallback too."""
    offered = SUPPORTED_IMPERSONATE_PROFILES
    if requested in offered:
        return requested
    fallback = FALLBACK_IMPERSONATE_PROFILE if FALLBACK_IMPERSONATE_PROFILE in offered else min(offered)
    log.warning("Profile %r is not offered, only %s: using %r", requested, sorted(offered), fallback)
    return fallback


def _no_answer(error: str) -> CurlCffiFetchResponse:
    """
    A result and not an HTTP error: the sidecar is up, and Java's circuit breaker
    must not count this against it.
    """
    return CurlCffiFetchResponse(status_code=0, error=error)


def _in_curls_words(exc: RequestException) -> str:
    """The message without curl_cffi's lead-in and its pointer to the manual."""
    return str(exc).removeprefix("Failed to perform, ").split(" See https://curl.se/", 1)[0]


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.post("/api/v1/fetch", response_model=CurlCffiFetchResponse)
async def execute_fetch(request_dto: CurlCffiFetchRequest) -> CurlCffiFetchResponse:
    active_profile = _resolve_profile(request_dto.impersonate)
    if request_dto.json_body is None:
        method, body = "GET", None
        headers = _contextual_headers(request_dto.locale, request_dto.referrer_hint)
    else:
        method, body = "POST", request_dto.json_body.encode()
        headers = _api_call_headers(request_dto.locale, request_dto.url)

    proxies = (
        {"https": request_dto.proxy_url, "http": request_dto.proxy_url}
        if request_dto.proxy_url
        else None
    )

    async with _new_session(active_profile) as session:
        try:
            response = await session.request(
                method,
                request_dto.url,
                data=body,
                headers=headers,
                proxies=proxies,
                timeout=request_dto.timeout,
                allow_redirects=True,
            )

            log.info(
                "fetch OK  profile=%-10s status=%d url=%s",
                active_profile, response.status_code, request_dto.url,
            )

            return CurlCffiFetchResponse(
                html=response.text,
                final_url=str(response.url),
                status_code=response.status_code,
            )

        except Timeout as exc:
            # Transient: proxy routing delay or target slow to respond.
            # The Java retry layer handles this — no traceback needed at this level.
            log.warning(
                "fetch TIMEOUT  profile=%-10s url=%s",
                active_profile, request_dto.url,
            )
            return _no_answer(_in_curls_words(exc))

        except RequestException as exc:
            # Known curl_cffi transport error (connection reset, proxy error, etc.).
            # Still recoverable via Java retry — log at ERROR without traceback.
            log.error(
                "fetch ERR  profile=%-10s url=%s  error=%s",
                active_profile, request_dto.url, exc,
            )
            too_large = exc.code == CurlECode.FILESIZE_EXCEEDED
            return _no_answer(ERROR_TOO_LARGE if too_large else _in_curls_words(exc))

        except Exception as exc:
            # Unexpected — not a curl_cffi transport error. Full traceback warranted.
            log.exception(
                "fetch UNEXPECTED  profile=%-10s url=%s  error=%s",
                active_profile, request_dto.url, exc,
            )
            return _no_answer(f"{type(exc).__name__}: {exc}")


@app.get("/api/v1/profiles")
async def get_profiles() -> dict[str, list[str]]:
    return {"profiles": sorted(SUPPORTED_IMPERSONATE_PROFILES)}


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "curl_cffi": curl_cffi.__version__}


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    host = os.getenv("SIDECAR_HOST", "127.0.0.1")
    port = int(os.getenv("SIDECAR_PORT", "8082"))
    uvicorn.run(app, host=host, port=port, log_level="info")
