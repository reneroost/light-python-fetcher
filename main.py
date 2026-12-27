"""
curl_cffi sidecar — FastAPI service providing TLS-impersonating HTTP fetches.

VERSION: 1.9.0  (curl_cffi 0.17.1; offers chrome154 and firefox160)

The sidecar's sole responsibility is low-level network execution:
  - Running each fetch in its own curl_cffi session with a browser-matching
    TLS fingerprint, closed as soon as the response is read.
  - Assembling the small set of context-dependent header overrides
    (Accept-Language, Referer, Sec-Fetch-*) on top of the profile baseline.
  - Returning raw HTML and upstream HTTP status to the Java layer.

All orchestration (retry logic, challenge detection, proxy session rotation,
strategy selection) lives in the Java news-scraper service.

KEY FIX (session isolation, v1.0.0):
  Previously DomainSessionPool used (profile, domain) as the key. Cookies
  minted on residential exit-IP-A were silently replayed on exit-IP-B when the
  Java layer rotated the proxy session, creating a cross-IP cookie replay that
  CDN bot-detection systems flag as an automation tell. The key is now a
  3-tuple (profile, domain, exit_id) where exit_id is derived from the
  DataImpulse sticky-session username, binding each session to the specific
  residential exit that created it.

KEY FIX (memory, v1.5.0):
  DomainSessionPool kept up to 80 sessions per worker, keyed by
  (profile, domain, proxy exit). The Java caller gives every fetch a fresh
  DataImpulse session and rotates the profile between retries, so the key
  never repeated: the pool had no hits, and only kept finished sessions — each
  ~1.2 MB of live connections, TLS state and cookies against real sites — until
  eviction. Two busy workers plus that dead state reached the unit's 512 MB
  MemoryMax and the process was OOM-killed every 10 h to 2.5 days, dropping
  in-flight fetches. Measured locally against real sites through DataImpulse:
  RSS rose 51 -> 148 MB over the first 100 fetches and stayed there. Each fetch
  now opens and closes its own session, which is what it was getting anyway —
  a new TLS handshake and a cookie jar that lives for the fetch and its
  redirect chain — without the retained state.

KEY FIX (stale Chrome fingerprint, v1.6.0):
  Cloudflare learned the TLS fingerprint curl_cffi 0.15.0 sends for chrome145
  and chrome146 (one JA4 for both, t13d1516h2_8daaf6152771_d8a2da3f94cd), and
  www.ft.com began answering it with a challenge 403: ~20% of attempts until
  2026-09-12, 45-70% after, ~80% from 2026-10-07, when FT lost 7 hours a day.
  curl_cffi 0.16.3 adds chrome150, whose JA4 differs in the extension hash
  (..._806a8c22fdea). On the same sticky DataImpulse exits, chrome150 passed
  17/17 where chrome146 passed 1/17. Swapping only the User-Agent changed
  nothing: chrome146's TLS with Chrome 150 headers passed 0/12, and chrome150's
  TLS with Chrome 146 headers passed 11/12. phys.org showed the same split.
  chrome145 is no longer a candidate: news-scraper dropped it from its
  BrowserProfile enum, as it sent no fingerprint chrome146 does not.

KEY FIX (Brotli decoder, v1.7.0):
  curl_cffi 0.16.3's libcurl-impersonate bundles Brotli 1.2.0, inside the
  range (1.0.3-1.2.0) of CVE-2026-111497, "HTTP2Shell": an out-of-bounds write
  in the decoder, with public RCE proofs of concept, exploited in the wild.
  Every profile in use sends "br" in Accept-Encoding, and sites answer with it
  (www.nytimes.com/trending/ does), so libcurl decodes third-party Brotli in
  this process. curl_cffi 0.17.0 bundles Brotli 1.2.1. It also requires
  certifi >= 2026.10.19, which drops the compromised eMudhra root that
  2026.06.17 still trusted. The fingerprints are unchanged: chrome150,
  safari2601, firefox147 and safari260 send the same JA4 and HTTP/2 hash on
  both versions.

KEY FIX (aging browser versions, v1.8.0):
  Paired on the same DataImpulse exits (one fresh exit per round, every
  profile once in random order, 20 rounds), the Forbes list's DataDome passed
  0-5% of fetches on every profile in use and ~85% on every target of a newer
  browser version. It scores the version the User-Agent claims, not the
  handshake: safari270 sends safari2601's handshake with a Version/27.0 UA and
  passed 17/20 where safari2601 passed 0/20. www.ft.com's Cloudflare scores the
  handshake instead, and refuses chrome152's new one (JA4 ..._cb7bf5808d99):
  0/20 against chrome150's 19/20. chrome151_macos sends chrome150's handshake
  with a Chrome/151 UA, so it passes both: FT 20/20, Forbes 17/20, and it lost
  no round to chrome150 anywhere. firefox153 (JA4 t13d1617h2_86a278354501_...)
  replaces firefox147: FT 20/20 vs 1/20, Forbes 17/20 vs 0/20, phys.org 14/20
  vs 6/20; firefox155 matched it except on phys.org (2/20). On 33 other trend
  routes every profile passed every round. chrome151_macos is the fallback.

NEW (curl_cffi 0.17.1 targets, v1.9.0):
  curl_cffi 0.17.1 adds chrome154 and firefox160; both are offered. Since
  2026-12-04 the Forbes list's DataDome refuses chrome151_macos's Chrome/151
  User-Agent (0/113 in production) and passes chrome154 (12/12 on the same
  exits). But chrome154 sends chrome152's handshake (JA4
  t13d1517h2_8daaf6152771_cb7bf5808d99), and firefox160 sends firefox155's
  (t13d1517h2_8daaf6152771_3cbfd9057e0d). Paired on the same DataImpulse
  exits, with 12 rounds per host and every profile once per round:
    www.ft.com     chrome154 3/12 vs chrome151_macos 9/12, firefox160 0/12 vs firefox153 12/12
    www.wsj.com    chrome154 0/12 vs chrome151_macos 9/12, firefox160 10/12 vs 9/12
    phys.org       firefox160 3/12 vs firefox153 10/12
    politico.com   firefox160 2/12 vs firefox153 11/12
  The other ~40 trend routes passed alike on all four. The profiles already
  in use send the same JA4 on 0.17.1 as on 0.17.0. chrome146, chrome150 and
  firefox147 are no longer candidates: no request has named them since
  2026-11-07. chrome151_macos stays the fallback.

KEY FIX (profile probe, v1.1.0):
  Previously SUPPORTED_IMPERSONATE_PROFILES was a hand-maintained frozenset
  that included profiles the installed curl_cffi version did not actually
  support (e.g. "firefox144"). The SidecarProfileValidator on the Java side
  checked Java-enum ⊆ sidecar-set, but the sidecar-set was wrong — validation
  appeared green while every Firefox-profile fetch failed silently via the
  FALLBACK_IMPERSONATE_PROFILE path.

  The supported set is now derived at startup by probing each candidate via
  curl_cffi.get_fingerprint(). Profiles the installed library rejects are
  dropped from SUPPORTED_IMPERSONATE_PROFILES with an ERROR log and are
  excluded from the /api/v1/profiles response. The Java SidecarProfileValidator
  then correctly flags any Java BrowserProfile entry whose curl_cffi name is
  absent from the sidecar's supported set, surfacing the drift at startup
  rather than silently degrading fetch quality at runtime.

  firefox144 has been removed from PROFILE_CANDIDATES: it was never present in
  any curl_cffi release. firefox147 is retained and probed — it was added with
  HTTP/3 fingerprints in curl_cffi 0.15.0; the probe confirms its availability.

KEY FIX (Sec-Fetch quartet, v1.2.0):
  Previously build_contextual_headers emitted only Sec-Fetch-Site alongside
  Accept-Language and an optional Referer. A real top-level Chrome navigation
  always sends four Sec-Fetch-* headers as a coherent unit:

    Sec-Fetch-Site: <context-dependent — driven by ReferrerHint>
    Sec-Fetch-Mode: navigate
    Sec-Fetch-User: ?1
    Sec-Fetch-Dest: document

  Sec-Fetch-Mode, Sec-Fetch-User, and Sec-Fetch-Dest are constant for every
  top-level page fetch regardless of referrer or country — they are not
  context-dependent and could not have been sent from the Java side without
  adding dead wire fields to the DTO. Emitting only Sec-Fetch-Site while
  omitting the other three produces a partial Sec-Fetch context that real
  Chrome never emits, which is a detectable anomaly for vendors that inspect
  HTTP/2 header presence as a unit (Cloudflare, DataDome). All four are now
  always emitted together.

  Sec-Fetch-User: ?1 warrants a note: real Chrome emits this only on
  user-initiated top-level navigations. A programmatic session.get() is not
  user-initiated, but sending ?1 is the lesser anomaly — omitting it while
  sending the other three is a partial set that real Chrome never produces.
  The full quartet is the only pattern a browser actually emits.

NEW (fingerprint probe, v1.3.0):
  A TLS/JA4 self-verification probe runs at startup and periodically
  thereafter (default every 24 hours). For every supported profile it
  fires one request to https://tls.peet.ws/api/all through the egress
  proxy and logs the observed JA4, JA3 hash, and HTTP version at INFO.
  If the request fails it logs at ERROR.

  The probe is OBSERVATIONAL, not assertional. Expected JA4 values are
  not hardcoded because they change with every curl_cffi release. The
  intent is to surface "our fingerprint changed" in the journal so a
  human can correlate a block-rate spike against a library upgrade rather
  than hunting blind. The probe never prevents the sidecar from starting
  or serving requests.

  Configuration (environment variables):
    SIDECAR_PROBE_PROXY_URL       — full DataImpulse proxy URL used for
                                    probe requests (no session suffix;
                                    anonymous sticky session per probe).
                                    Omit to probe without proxy (direct).
    SIDECAR_PROBE_INTERVAL_HOURS  — hours between periodic probe runs
                                    (default 24; set to 0 to disable
                                    periodic runs after startup).

  Manual trigger: GET /api/v1/fingerprint-probe returns the most recent
  probe result set without waiting for the next scheduled run.

TLS extension order randomisation (v1.2.0, measured 2026-12-26):
  Every session sets tls_permute_extensions, which shuffles the ClientHello
  extensions on each handshake. Chrome does that, and its profiles do it
  without the option. Safari and Firefox keep one order, and so do their
  profiles, so there the option makes a handshake no browser sends. For
  Firefox it also makes the padding extension come and go, so the probe shows
  two JA4s for one profile. That is not a library change.

  KEEP IT, and the two header oddities below, unless a paired test on the same
  proxy exits says otherwise. Matching the real browsers made things worse:
    safari260 in Safari's fixed order    thehill.com       0/20 against 7/20
    firefox153 with a page load's        www.ft.com        1/10 against 10/10
    headers                              www.politico.com  0/10 against 10/10
  On the other hosts tested (Forbes, WSJ, phys.org, Japan Times, NYT, ERR, DW,
  Toronto Star) nothing changed. The likely reason is that the protection knows
  curl_cffi's own exact fingerprints.
  The header oddities: Safari gets Sec-Fetch-User, which no Safari sends
  (WebKit bug 247697), and curl_cffi recorded firefox153's headers from a
  script's request (Priority u=4, no Upgrade-Insecure-Requests).

NEW (post-quantum key-share assertion, v1.4.0):
  As of early 2026, Chrome, Firefox, and Safari send a hybrid post-quantum
  key share (X25519MLKEM768, TLS supported_group 0x11EC / decimal 4588) by
  default in every TLS 1.3 ClientHello. Akamai made PQ key exchange the
  default for all origin connections on 2026-01-31; Cloudflare, Akamai, and
  DataDome cross-reference key-share presence against the claimed browser
  identity. A ClientHello claiming a current Chrome/Safari version while
  omitting the PQ group has no matching "known-good" fingerprint in these
  vendors' baselines and is scored before a single byte of HTTP traffic is
  exchanged — this fires earlier than any header- or behaviour-based check.

  Unlike JA4/JA3 drift, this is not merely observational: a missing PQ group
  on a profile that is expected to carry one is an active, actionable signal
  that the pinned curl-impersonate build is stale relative to the browser
  version it claims to be. The existing fingerprint probe is extended to
  assert PQ group presence per profile and log ERROR when absent, without
  changing the probe's non-blocking nature — a failed assertion never
  prevents the sidecar from starting or serving requests, same as every
  other probe failure mode.

  Detection method: tls.peet.ws/api/all returns the negotiated JA3 string at
  tls.ja3. JA3 format is version,ciphers,extensions,supported_groups,
  ec_point_formats (comma-separated); supported_groups is the 4th field,
  hyphen-separated decimal values. Presence of "4588" in that field means the
  ClientHello offered the X25519MLKEM768 hybrid group. Parsing the raw JA3
  string (rather than assuming a specific nested-JSON shape for the TLS
  extension list) is deliberate: the JA3-string field name and format are
  documented and stable across peet.ws API versions, whereas the shape of any
  more granular "extensions" object is not something this service should
  depend on without direct confirmation.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from urllib.parse import urlparse

import uvicorn
from curl_cffi import CurlECode, CurlOpt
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

# ── Profile probe ─────────────────────────────────────────────────────────────

# Candidate profiles we ASK the probe about. Every entry here must have a
# corresponding BrowserProfile enum member in the Java CurlCffiFetcher.
#
# Rules for maintaining this list:
#   ADD    — only after confirming the target name appears in curl_cffi's
#            supported-targets documentation for the pinned version.
#   REMOVE — when the Java BrowserProfile enum drops the entry, or when the
#            probe has been erroring on it for multiple releases.
#
# "firefox144" was removed: it was never present in any curl_cffi release.
# "chrome154" and "firefox160" are offered for news-scraper's BrowserProfile
#              to adopt; "chrome151_macos" and "firefox153" stay while it
#              asks for them. See v1.9.0 above.
_PROFILE_CANDIDATES: frozenset[str] = frozenset({
    "chrome154",
    "chrome151_macos",
    "firefox160",
    "firefox153",
    "safari2601",
    "safari260",
})


def _curl_cffi_version() -> str:
    """Returns the installed curl_cffi version string for log context."""
    try:
        import curl_cffi as _cc
        return getattr(_cc, "__version__", "unknown")
    except Exception:
        return "unknown"


def _build_supported_profiles() -> frozenset[str]:
    """
    Derives SUPPORTED_IMPERSONATE_PROFILES by probing each candidate against
    the installed curl_cffi version at startup.

    Uses ``curl_cffi.get_fingerprint()`` (available since v0.6.0) to validate
    a profile name synchronously without network access. Profiles the library
    rejects are excluded with an ERROR log so the Java SidecarProfileValidator
    immediately surfaces the drift.

    Falls back to returning all candidates unchanged when ``get_fingerprint``
    is unavailable (pre-v0.6.0 install), with a WARNING. In that case the Java
    validator is the last line of defence.

    Raises a startup-blocking RuntimeError when the probe rejects every
    candidate, because no meaningful fetch can be served with an empty
    supported set.
    """
    version = _curl_cffi_version()

    try:
        from curl_cffi import get_fingerprint  # available since curl_cffi 0.6.0
    except ImportError:
        log.warning(
            "curl_cffi.get_fingerprint unavailable (version: %s, expected >= 0.6.0). "
            "Skipping startup profile probe — all %d candidates assumed valid. "
            "Upgrade curl_cffi to enable the probe.",
            version,
            len(_PROFILE_CANDIDATES),
        )
        return _PROFILE_CANDIDATES

    accepted: set[str] = set()

    for name in sorted(_PROFILE_CANDIDATES):  # sorted for deterministic log output
        try:
            get_fingerprint(name)
            accepted.add(name)
            log.debug("Profile probe accepted: %r (curl_cffi %s)", name, version)
        except Exception as exc:
            log.error(
                "Profile probe REJECTED %r (curl_cffi %s): %s. "
                "Profile dropped from SUPPORTED_IMPERSONATE_PROFILES. "
                "Either remove the matching BrowserProfile entry from the Java "
                "CurlCffiFetcher enum, or upgrade to a curl_cffi version that "
                "includes this profile.",
                name, version, exc,
            )

    if not accepted:
        raise RuntimeError(
            f"curl_cffi {version} probe rejected ALL {len(_PROFILE_CANDIDATES)} "
            f"candidates {sorted(_PROFILE_CANDIDATES)}. "
            "No impersonate profiles are available — every fetch will fail. "
            "Check PROFILE_CANDIDATES and the pinned curl_cffi version."
        )

    log.info(
        "Profile probe complete (curl_cffi %s): %d/%d accepted — %s",
        version,
        len(accepted),
        len(_PROFILE_CANDIDATES),
        sorted(accepted),
    )
    return frozenset(accepted)


# Derived at module import time. The probe runs once and the result is
# immutable for the lifetime of the process.
SUPPORTED_IMPERSONATE_PROFILES: frozenset[str] = _build_supported_profiles()

# Fallback profile for _resolve_profile() when the requested profile is absent
# from SUPPORTED_IMPERSONATE_PROFILES. "chrome151_macos" is always expected to be
# in _PROFILE_CANDIDATES and to pass the probe. _resolve_profile() handles the
# edge case where even this fallback is absent after the probe.
FALLBACK_IMPERSONATE_PROFILE = "chrome151_macos"

# ── Constants ─────────────────────────────────────────────────────────────────

# Upstream budget when a request omits `timeout`. The Java caller always sends it
# (scraper.fetcher.curl-cffi-sidecar.default-timeout-seconds, sized from measured fetch
# durations), so this only matches that value rather than deciding it.
DEFAULT_TIMEOUT_SECONDS = 10

# ── App / lifespan ────────────────────────────────────────────────────────────


@asynccontextmanager
async def lifespan(_: FastAPI):
    # _build_supported_profiles() already ran at import time and would have
    # raised if no profiles were accepted. Log the final supported set here for
    # visibility in the service journal at startup.
    log.info(
        "curl_cffi sidecar ready — %d supported profile(s): %s",
        len(SUPPORTED_IMPERSONATE_PROFILES),
        sorted(SUPPORTED_IMPERSONATE_PROFILES),
    )

    # Launch the startup fingerprint probe as a background task so it does not
    # block the server from accepting its first real request. The probe output
    # lands in the journal within a few seconds of startup.
    probe_task = asyncio.create_task(_run_fingerprint_probe())
    # Schedule the periodic probe loop regardless of whether the startup probe
    # has finished — the loop waits SIDECAR_PROBE_INTERVAL_HOURS before its
    # first iteration, so there is no double-fire on startup.
    loop_task = asyncio.create_task(_fingerprint_probe_loop())

    yield

    # Cancel background tasks gracefully on shutdown.
    for task in (probe_task, loop_task):
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):
            pass


app = FastAPI(title="curl-cffi-sidecar", version="1.5.0", lifespan=lifespan)

# ── Fingerprint probe configuration ───────────────────────────────────────────

# Full DataImpulse proxy URL for probe requests (no session suffix; the probe
# uses a fresh one-off anonymous session per profile). Unset → direct (no proxy).
_PROBE_PROXY_URL: str | None = os.environ.get("SIDECAR_PROBE_PROXY_URL") or None

# Hours between periodic probe runs. 0 → disabled after startup.
_PROBE_INTERVAL_HOURS: float = float(
    os.environ.get("SIDECAR_PROBE_INTERVAL_HOURS", "24")
)

# Public endpoint used by the probe. Returns JSON with nested "tls" and
# "http_version" keys — see _run_fingerprint_probe for field extraction.
_PROBE_TARGET_URL: str = "https://tls.peet.ws/api/all"

# Per-request timeout for probe fetches. Kept short because tls.peet.ws is
# a lightweight JSON API; a long hang here would delay the startup log line.
_PROBE_TIMEOUT_SECONDS: int = 15

# TLS supported_group codepoint for the X25519MLKEM768 hybrid post-quantum key
# exchange (0x11EC), expressed as JA3 renders it: decimal, in the 4th
# comma-separated JA3 field (supported_groups / elliptic_curves). Chrome,
# Firefox, and Safari all send this by default as of early 2026 — see the
# v1.4.0 module docstring section for the detection rationale.
_PQ_KEY_SHARE_GROUP_ID: str = "4588"

# ── DTOs ──────────────────────────────────────────────────────────────────────


class CurlCffiFetchRequest(BaseModel):
    """
    Wire-format request from the Java CurlCffiFetcher.

    Fields deliberately limited to what the sidecar actually needs —
    the Java layer owns retry state, backoff, session rotation, and
    challenge detection; these do not appear here.

    Unknown fields are rejected (HTTP 422) rather than ignored. The Java side
    once sent the timeout as ``timeout_seconds``; with the default ``ignore``
    that name was dropped silently and every fetch ran on
    DEFAULT_TIMEOUT_SECONDS for months. A mismatch now fails the first request.
    """
    model_config = ConfigDict(extra="forbid")

    url:           str
    proxy_url:     str | None = Field(default=None)
    impersonate:   str        = Field(default=FALLBACK_IMPERSONATE_PROFILE)
    timeout:       int        = Field(default=DEFAULT_TIMEOUT_SECONDS, ge=1, le=120)
    # Accept-Language value derived from the proxy exit country on the Java side.
    locale:        str        = Field(default="en-US,en;q=0.9")
    # Semantic referrer hint — resolved to concrete headers in build_contextual_headers.
    # Values must match ReferrerHint.sidecarValue() in the Java enum exactly.
    referrer_hint: str        = Field(default="direct")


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


# ── ReferrerHint ──────────────────────────────────────────────────────────────


class ReferrerHint(str, Enum):
    """
    Mirror of the Java ReferrerHint enum.

    Member values must stay in sync with ReferrerHint.sidecarValue() in the
    Java codebase — the Java side sends these wire strings and this class
    resolves them to concrete header values.
    """
    GOOGLE_SEARCH = "google_search"
    GOOGLE_NEWS   = "google_news"
    TWITTER       = "twitter"
    DIRECT        = "direct"


# Referrer URL to inject as the Referer header. Empty string → no header.
_REFERRER_URL: dict[ReferrerHint, str] = {
    ReferrerHint.GOOGLE_SEARCH: "https://www.google.com/",
    ReferrerHint.GOOGLE_NEWS:   "https://news.google.com/",
    ReferrerHint.TWITTER:       "https://t.co/",
    ReferrerHint.DIRECT:        "",
}

# Sec-Fetch-Site is the only Sec-Fetch-* header that varies per request —
# it is driven by the ReferrerHint. The other three members of the quartet
# (Mode, User, Dest) are constant for every top-level page navigation and
# are assembled directly in build_contextual_headers.
_SEC_FETCH_SITE: dict[ReferrerHint, str] = {
    ReferrerHint.GOOGLE_SEARCH: "cross-site",
    ReferrerHint.GOOGLE_NEWS:   "cross-site",
    ReferrerHint.TWITTER:       "cross-site",
    ReferrerHint.DIRECT:        "none",
}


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

    Not pooled: the Java caller sends a fresh DataImpulse session with every
    fetch and rotates the profile between retries, so no two fetches could share
    a session without replaying one exit's cookies on another — and a pool that
    can never hit only holds finished sessions in memory (see KEY FIX v1.5.0).

    tls_permute_extensions shuffles the ClientHello extensions, on Safari and
    Firefox too, which do not. Removing it there cost fetches: see "TLS
    extension order randomisation" above.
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


# ── TLS/JA4 fingerprint probe ─────────────────────────────────────────────────

@dataclass
class ProfileProbeResult:
    """
    Observed fingerprint for one impersonation profile during a probe run.

    All fields are populated on success. On failure only ``profile`` and
    ``error`` are set; the fingerprint fields are empty strings and
    ``pq_key_share_offered`` is ``False``.
    """
    profile:              str
    ja4:                  str  = ""
    ja3_hash:              str  = ""
    http_version:          str  = ""
    pq_key_share_offered:  bool = False
    error:                str  = ""
    timestamp:            str  = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


# Most recent probe results, indexed by profile name. Initialised empty;
# populated on first probe run. Exposed via GET /api/v1/fingerprint-probe.
_last_probe_results: dict[str, ProfileProbeResult] = {}


def _ja3_offers_pq_group(ja3: str) -> bool:
    """
    Determines whether a JA3 string's supported_groups field includes the
    X25519MLKEM768 hybrid post-quantum group (decimal 4588 / hex 0x11EC).

    JA3 format: ``version,ciphers,extensions,supported_groups,ec_point_formats``
    (comma-separated top level; hyphen-separated within each field).
    ``supported_groups`` is the 4th field. Presence of "4588" there means the
    ClientHello offered the PQ hybrid key-share group.

    Returns False (rather than raising) on any malformed or empty input, so a
    parsing surprise degrades to "PQ not confirmed" — logged as an assertion
    failure — instead of crashing the probe.
    """
    if not ja3:
        return False
    fields = ja3.split(",")
    if len(fields) < 4:
        return False
    supported_groups = fields[3].split("-")
    return _PQ_KEY_SHARE_GROUP_ID in supported_groups


async def _probe_one_profile(
    profile:   str,
    proxy_url: str | None,
) -> ProfileProbeResult:
    """
    Fires a single request to tls.peet.ws/api/all for the given profile and
    returns the observed fingerprint fields, including whether the ClientHello
    offered the post-quantum hybrid key-share group.

    Uses a fresh one-off AsyncSession per call so each probe sees a clean TLS
    handshake unreused by any real fetch.

    The proxy is a raw DataImpulse base URL (no session suffix); each probe
    request obtains its own residential exit via DataImpulse's default
    round-robin allocation.
    """
    try:
        proxies = (
            {"https": proxy_url, "http": proxy_url}
            if proxy_url
            else None
        )

        async with AsyncSession(
            impersonate=profile,
            extra_fp={"tls_permute_extensions": True},
        ) as session:
            response = await session.get(
                _PROBE_TARGET_URL,
                proxies=proxies,
                timeout=_PROBE_TIMEOUT_SECONDS,
                allow_redirects=True,
            )
            response.raise_for_status()
            data: dict = response.json()

        tls_block    = data.get("tls", {})
        ja4          = tls_block.get("ja4", "")
        ja3_raw      = tls_block.get("ja3", "")
        ja3_hash     = tls_block.get("ja3_hash", "")
        http_version = data.get("http_version", "")
        pq_offered   = _ja3_offers_pq_group(ja3_raw)

        return ProfileProbeResult(
            profile=profile,
            ja4=ja4,
            ja3_hash=ja3_hash,
            http_version=http_version,
            pq_key_share_offered=pq_offered,
        )

    except Exception as exc:
        return ProfileProbeResult(profile=profile, error=str(exc))


async def _run_fingerprint_probe() -> None:
    """
    Probes every supported profile against tls.peet.ws/api/all through the
    egress proxy and logs the observed TLS fingerprint, including a
    post-quantum key-share assertion.

    The JA4/JA3 portion remains OBSERVATIONAL, not assertional — expected
    values are not hardcoded because they change with each curl_cffi release.

    The post-quantum key-share check IS assertional: every profile in
    SUPPORTED_IMPERSONATE_PROFILES claims a browser version that, as of early
    2026, sends the X25519MLKEM768 hybrid group by default. A profile missing
    it is logged at ERROR as an actionable drift signal — the pinned
    curl-impersonate build is stale relative to the browser version it claims
    to impersonate. This still never blocks startup or serving; see the
    v1.4.0 module docstring section.

  On success logs INFO per profile:
      [fingerprint-probe] chrome146 | JA4: t13d... | JA3: aa56... | HTTP/2 | PQ: yes

  On missing PQ key share logs ERROR per profile (in addition to the INFO line):
      [fingerprint-probe] chrome146 | PQ KEY SHARE MISSING — ClientHello did not
      offer X25519MLKEM768 (group 4588). Fingerprint may be stale relative to
      the claimed browser version; expect vendor-side scoring as an
      unrecognised/inconsistent fingerprint on PQ-enforcing targets (Akamai,
      Cloudflare Bot Management).

    On request failure logs ERROR per profile:
        [fingerprint-probe] chrome146 | ERROR: <reason>

    Never raises — all exceptions are caught so a probe failure cannot
    affect normal fetch availability.
    """
    profiles = sorted(SUPPORTED_IMPERSONATE_PROFILES)
    proxy_display = (
        urlparse(_PROBE_PROXY_URL).hostname if _PROBE_PROXY_URL else "direct"
    )
    log.info(
        "[fingerprint-probe] starting run — %d profile(s), proxy: %s",
        len(profiles),
        proxy_display,
    )

    results = await asyncio.gather(
        *[_probe_one_profile(p, _PROBE_PROXY_URL) for p in profiles],
        return_exceptions=False,
    )

    for result in results:
        _last_probe_results[result.profile] = result
        if result.error:
            log.error(
                "[fingerprint-probe] %-12s | ERROR: %s",
                result.profile,
                result.error,
            )
            continue

        log.info(
            "[fingerprint-probe] %-12s | JA4: %s | JA3: %s | %s | PQ: %s",
            result.profile,
            result.ja4      or "(absent)",
            result.ja3_hash or "(absent)",
            result.http_version or "(unknown)",
            "yes" if result.pq_key_share_offered else "no",
        )

        if not result.pq_key_share_offered:
            log.error(
                "[fingerprint-probe] %-12s | PQ KEY SHARE MISSING — ClientHello did not "
                "offer X25519MLKEM768 (group %s). Fingerprint may be stale relative to "
                "the claimed browser version; expect vendor-side scoring as an "
                "unrecognised/inconsistent fingerprint on PQ-enforcing targets "
                "(Akamai, Cloudflare Bot Management). Check for a newer curl-impersonate "
                "build that includes this profile's post-quantum ClientHello.",
                result.profile,
                _PQ_KEY_SHARE_GROUP_ID,
            )

    errors     = sum(1 for r in results if r.error)
    missing_pq = sum(1 for r in results if not r.error and not r.pq_key_share_offered)
    log.info(
        "[fingerprint-probe] run complete — %d/%d profiles succeeded, "
        "%d/%d succeeded profile(s) missing PQ key share",
        len(results) - errors,
        len(results),
        missing_pq,
        len(results) - errors,
    )


async def _fingerprint_probe_loop() -> None:
    """
    Background task that runs _run_fingerprint_probe periodically.

    Skips periodic runs when SIDECAR_PROBE_INTERVAL_HOURS is 0.
    The startup run is launched separately in lifespan so this loop
    only handles subsequent scheduled runs.
    """
    if _PROBE_INTERVAL_HOURS <= 0:
        log.info("[fingerprint-probe] periodic runs disabled (interval=0).")
        return

    interval_seconds = _PROBE_INTERVAL_HOURS * 3600
    log.info(
        "[fingerprint-probe] periodic probe scheduled every %.1f hour(s).",
        _PROBE_INTERVAL_HOURS,
    )

    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await _run_fingerprint_probe()
        except Exception as exc:
            # Should never reach here — _run_fingerprint_probe catches its own
            # exceptions. Belt-and-suspenders so the loop never dies silently.
            log.error(
                "[fingerprint-probe] unhandled exception in periodic run: %s", exc
            )



def build_contextual_headers(locale: str, hint: ReferrerHint) -> dict[str, str]:
    """
    Assembles the context-dependent header overrides on top of the curl_cffi
    impersonate profile's baseline.

    WHY ONLY THESE FIELDS:
    The impersonate profile already provides a complete, browser-matched header
    set — User-Agent, sec-ch-ua, Accept, Accept-Encoding, and the underlying
    TLS fingerprint (cipher suites, extensions, ALPN, JA4) — as a single
    atomic bundle. Adding UA or sec-ch-ua from here would create a second,
    lower-priority signal that curl_cffi ignores at the TLS level while the
    Java side believes it was applied.

    The values assembled here are those that are legitimately context-dependent
    (varying per exit country or per navigation attempt) plus the constant
    Sec-Fetch-* members that must always accompany Sec-Fetch-Site to form a
    valid top-level navigation context:

    - ``Accept-Language``: changes per exit country; must match the apparent
      IP geolocation to avoid the language/IP inconsistency signal.

    - ``Referer`` + ``Sec-Fetch-Site``: vary per attempt via ReferrerHint.
      Both are derived from the same hint so they cannot disagree.

    - ``Sec-Fetch-Mode: navigate``, ``Sec-Fetch-User: ?1``,
      ``Sec-Fetch-Dest: document``: constant for every top-level page fetch.
      Real Chrome always emits all four Sec-Fetch-* headers as a unit on a
      top-level navigation; emitting only Sec-Fetch-Site while omitting the
      other three produces a partial context that Chrome never generates and
      that vendors inspecting HTTP/2 header presence as a group will flag.

      Sec-Fetch-User: ?1 is technically correct only for user-initiated
      navigations; a programmatic get() is not user-initiated. However,
      omitting ?1 while sending the rest of the quartet is a partial pattern
      that real browsers never produce. The full quartet is always correct.

      These three are constant and therefore do not belong in the Java DTO
      or in any per-request decision logic — they live here as stable
      infrastructure alongside the context-dependent fields.
    """
    headers: dict[str, str] = {
        "Accept-Language": locale,
        # ── Sec-Fetch quartet ──────────────────────────────────────────────
        "Sec-Fetch-Site":  _SEC_FETCH_SITE[hint],   # context-dependent
        "Sec-Fetch-Mode":  "navigate",               # constant: top-level nav
        "Sec-Fetch-User":  "?1",                     # constant: treat as user-initiated
        "Sec-Fetch-Dest":  "document",               # constant: full-page document
    }

    referrer_url = _REFERRER_URL[hint]
    if referrer_url:
        headers["Referer"] = referrer_url

    return headers


def _resolve_hint(raw: str) -> ReferrerHint:
    """Parses the referrer_hint wire value, defaulting to DIRECT on unknown input."""
    try:
        return ReferrerHint(raw)
    except ValueError:
        log.warning("Unknown referrer_hint value %r — defaulting to DIRECT.", raw)
        return ReferrerHint.DIRECT


def _resolve_profile(requested: str) -> str:
    """
    Validates the requested impersonate profile against the probe-derived
    SUPPORTED_IMPERSONATE_PROFILES, falling back gracefully.

    Priority order:
      1. Requested profile is supported → return it.
      2. Requested profile is absent, FALLBACK_IMPERSONATE_PROFILE is present
         → warn and return fallback.
      3. Both absent (only possible if probe dropped the fallback) → pick any
         available profile rather than raising, and log at ERROR.
      4. SUPPORTED_IMPERSONATE_PROFILES is empty → raise RuntimeError.
         (_build_supported_profiles already raises at import time for this
         case, so this branch is a belt-and-suspenders guard.)
    """
    if requested in SUPPORTED_IMPERSONATE_PROFILES:
        return requested

    log.warning(
        "Requested impersonate profile %r is not in SUPPORTED_IMPERSONATE_PROFILES %s "
        "— this should have been flagged by SidecarProfileValidator at Java startup.",
        requested,
        sorted(SUPPORTED_IMPERSONATE_PROFILES),
    )

    if FALLBACK_IMPERSONATE_PROFILE in SUPPORTED_IMPERSONATE_PROFILES:
        log.warning("Falling back to %r.", FALLBACK_IMPERSONATE_PROFILE)
        return FALLBACK_IMPERSONATE_PROFILE

    # Fallback itself was also dropped by the probe — pick any available profile.
    available = next(iter(SUPPORTED_IMPERSONATE_PROFILES), None)
    if available is None:
        raise RuntimeError(
            "SUPPORTED_IMPERSONATE_PROFILES is empty. "
            "No impersonate profiles available — cannot serve this request."
        )
    log.error(
        "Fallback profile %r also absent after probe. "
        "Using emergency fallback %r.",
        FALLBACK_IMPERSONATE_PROFILE, available,
    )
    return available


def _no_answer(error: str) -> CurlCffiFetchResponse:
    """
    A result and not an HTTP error: the sidecar is up, and Java's circuit breaker
    must not count this against it.
    """
    return CurlCffiFetchResponse(status_code=0, error=error)


def _in_curls_words(exc: RequestException) -> str:
    """The message without curl_cffi's lead-in and its pointer to the manual."""
    return str(exc).removeprefix("Failed to perform, ").split(" See https://curl.se/", 1)[0]


# ── Endpoint ──────────────────────────────────────────────────────────────────

@app.post("/api/v1/fetch", response_model=CurlCffiFetchResponse)
async def execute_fetch(request_dto: CurlCffiFetchRequest) -> CurlCffiFetchResponse:
    """
    Executes a single HTTP GET through curl_cffi with full TLS impersonation.

    Each fetch runs in its own session, closed when the fetch ends, so cookie
    jars and TLS session tickets are never shared across proxy exits and no
    finished session stays in memory.
    """
    active_profile = _resolve_profile(request_dto.impersonate)
    hint           = _resolve_hint(request_dto.referrer_hint)

    context_headers = build_contextual_headers(request_dto.locale, hint)

    proxies = (
        {"https": request_dto.proxy_url, "http": request_dto.proxy_url}
        if request_dto.proxy_url
        else None
    )

    async with _new_session(active_profile) as session:
        try:
            response = await session.get(
                request_dto.url,
                headers=context_headers,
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


# ── Profiles endpoint ─────────────────────────────────────────────────────────

@app.get("/api/v1/profiles")
async def get_profiles() -> dict[str, list[str]]:
    """
    Returns the probe-derived set of impersonate profiles this sidecar accepts.

    Called at Java startup by SidecarProfileValidator to verify that the Java
    BrowserProfile enum's curlCffiName values are a subset of the profiles the
    installed curl_cffi version actually supports. Because SUPPORTED_IMPERSONATE_PROFILES
    is derived at startup by probing get_fingerprint(), this endpoint now reflects
    ground truth rather than a hand-maintained constant that can drift.
    """
    return {"profiles": sorted(SUPPORTED_IMPERSONATE_PROFILES)}


# ── Fingerprint probe endpoint ────────────────────────────────────────────────

@app.get("/api/v1/fingerprint-probe")
async def get_fingerprint_probe(run: bool = False) -> dict:
    """
    Returns the most recent fingerprint probe results for all supported profiles,
    including the post-quantum key-share assertion.

    Optional query parameter:
      ?run=true  — triggers a fresh probe run synchronously and returns the
                   new results. Useful for post-deploy verification without
                   waiting for the next scheduled run or reading the journal.
                   The probe runs in the foreground; expect a response time of
                   ~(num_profiles × _PROBE_TIMEOUT_SECONDS) in the worst case.

    When called without ?run=true, returns the last cached results immediately.
    If no probe has completed yet (sidecar just started), returns an empty dict.

    Example response:
      {
        "chrome146": {
          "profile": "chrome146",
          "ja4": "t13d1516h2_...",
          "ja3_hash": "aa56c057...",
          "http_version": "h2",
          "pq_key_share_offered": true,
          "error": "",
          "timestamp": "2026-06-27T10:00:00+00:00"
        },
        ...
      }
    """
    if run:
        await _run_fingerprint_probe()

    return {
        profile: {
            "profile":              result.profile,
            "ja4":                  result.ja4,
            "ja3_hash":             result.ja3_hash,
            "http_version":         result.http_version,
            "pq_key_share_offered": result.pq_key_share_offered,
            "error":                result.error,
            "timestamp":            result.timestamp,
        }
        for profile, result in _last_probe_results.items()
    }


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    host = os.getenv("SIDECAR_HOST", "127.0.0.1")
    port = int(os.getenv("SIDECAR_PORT", "8081"))
    uvicorn.run(app, host=host, port=port, log_level="info")
