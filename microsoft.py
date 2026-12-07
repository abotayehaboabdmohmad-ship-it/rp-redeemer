"""RP redeemer — Microsoft Rewards client, REQUESTS ONLY.

Login is COOKIES ONLY (owner correction 2026-12-07: "مش ايميل
باسورد"). There is NO email+password login in this file and no
password is ever accepted, stored, or sent. The admin provides
cookies (see accounts.parse_cookies); the client validates them
with a quick authenticated request and classifies the result:

  success | no_cookies | bad_cookie | expired | rate_limited |
  locked | suspended | captcha_unbypassable | unavailable

Every request for an account goes through THAT account's proxy
(trust_env=False — no direct connection, no IP leak) and carries
THAT account's cookies only (one httpx client per account, built
from that account's jar; cookies are never mixed between
accounts).

Endpoints: ONLY real Microsoft Rewards web pages are used
(rewards.bing.com, account.microsoft.com). NO API endpoint is
invented here — where the web UI's exact wire format is not yet
confirmed live, the code parses what the live page actually
returns and, when it cannot determine the endpoint/form, returns
a TODO error (order_endpoint_unknown / catalog_unreadable /
balance_unreadable) and fails closed. It never fakes a success.

Flow:
  login_with_cookies -> fetch_account (balance/country/join year/
  account ID) -> fetch_catalog (live redeem page) ->
  submit_order -> poll_order_history (PIN / redeem link).
After every successful response the fresh cookies are merged
into the jar and saved back to the DB. A 401 / redirect to
login.live.com marks the cookies stale: the account needs FRESH
cookies from the admin (there is no password fallback).

Order wire format (from the leaked Redeemer v1.0, verified
live): the order is a Next.js Server Action — POST the item URL
with a Next-Action header and a [{"sku", "appliedCoupons", ...}]
body. A sapphire QR challenge is verified via the Bing Android
API (TOTP from the rewardsSecret + RSA-2048 metadata, see
sapphire.py) and the order is finalized with
isSapphireCaptchaCompleted. The PIN / redeem link come from the
getCode Server Action on the order history page.

Captcha / CETO (proven live 2026-12-07 from the rewards web
app's own JS bundle + live /iscaptcha probes): before placeOrder
the server requires a captcha token object (CETO). The web app
mints it as: POST /iscaptcha (result=true + siteKey +
verifyEndpoint) -> render the Cloudflare Turnstile widget with
that siteKey -> GET the verifyEndpoint with the Turnstile token
substituted -> the server validates the token and sets a captcha
cookie on the session. placeOrder reads that cookie; a session
without it is refused with code 2038 (E_NO_CETO). Our
requests-only flow never executed the Turnstile widget, so no
CETO was ever minted — that is why every placeOrder got 2038.
submit_order therefore runs ensure_ceto() FIRST and refuses to
place the order while the CETO is missing (no strike is burned).
A Turnstile token itself can only be minted by executing
Cloudflare's JS in a real browser environment; it cannot be
minted requests-only. When one is available (env
RP_TURNSTILE_TOKEN, or passed to submit_order), ensure_ceto()
verifies it and the order proceeds requests-only from there.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import struct
import time
import urllib.parse
import time
import urllib.parse

import httpx

import accounts as acc
import captcha as cap
import sapphire as sap

log = logging.getLogger("rp.microsoft")

REWARDS_HOME = "https://rewards.bing.com/"
REWARDS_REDEEM = "https://rewards.bing.com/redeem"
REWARDS_ORDERS = "https://rewards.bing.com/orders"
MS_PROFILE = "https://account.microsoft.com/profile"
LOGIN_HOST = "login.live.com"
SERVICES_PROBE_URL = "https://account.microsoft.com/services"
# Real balance endpoint, confirmed by the leaked Redeemer v1.0
# (2026-12-07): the Bing panelflyout JSON API returns userInfo
# with balance, profile.attributes.country/created/ruid and
# isRewardsUser. Verified live on the VPS 2026-12-07 (see below).
PANELFLYOUT_URL = ("https://www.bing.com/rewards/panelflyout/"
                   "getuserinfo")
# Next.js Server Action IDs (from the leaked Redeemer v1.0;
# version-specific — if Microsoft rotates them, placeOrder /
# getCode start returning HTML instead of Flight data and the
# parsers below fail closed).
PLACE_ORDER_ACTION = "40af3b131810f39d6d41c8b02c8ce94878b7c34ad4"
GETCODE_ACTION = "404e3f01536859fdf0e0617eff3992314374483fa2"
# setSubscription Server Action (live JS bundle, chunk
# 235ytsu5fzwz7.js, verified 2026-12-07 — same 42-char shape as
# placeOrder). Sets a goal / auto-redeem subscription; places NO
# order and spends NO points.
SET_SUBSCRIPTION_ACTION = "40aa8463ce1eaa739ef0ea328652e74b4086b4700d"
REWARDS_PLATFORM_VERIFY_URL = (
    "https://prod.rewardsplatform.microsoft.com/dapi/me/captcha/"
    "verify")
BING_ANDROID_CLIENT_ID = "0000000040170455"
REWARDS_APP_ID = "5a81e9d1-0f77-4b72-8e0c-99e69e4f518e"

# Captcha / CETO endpoints (proven live 2026-12-07: the rewards
# web app calls POST /iscaptcha on page load — see live chunk
# 3b83k04a2l2-u.js — and the response carries the Turnstile
# siteKey + verifyEndpoint template. Values below are the live
# values observed for all 3 accounts; the primary path always
# uses the server-provided verifyEndpoint, the constants are
# fallbacks / documentation).
ISCAPTCHA_URL = "https://rewards.bing.com/iscaptcha"
CAPTCHA_SITEKEY = "0x4AAAAAAAEN8bxixfR5WnuT"
CAPTCHA_VERIFY_ENDPOINT_TEMPLATE = (
    "https://www.bing.com/challenge/verify?token={token}&partner=1")
# Next.js Flight serialization of an undefined argument value
# (the server's own responses use the same marker, e.g.
# "sapphireCaptchaDetails":"$undefined"). Unset placeOrder
# fields MUST be sent as this string — explicit JSON nulls were
# tried live 2026-12-07 and Microsoft answered
# E_MISSING_REQUEST_DATA (code 3).
FLIGHT_UNDEFINED = "$undefined"

# Microsoft Rewards Next.js Server Action error codes (from the
# leaked Redeemer v1.0).
REWARDS_ERROR_MAP = {
    1: "E_VALIDATION_ERROR (Invalid request data)",
    3: "E_MISSING_REQUEST_DATA (Missing request parameters)",
    9: "E_USER_SUSPENDED (Account suspended by Microsoft Rewards)",
    10: "E_USER_OPTOUT (Account opted out of Rewards)",
    11: "E_UNSUPPORTED_COUNTRY (Country not supported for this reward)",
    13: "E_TIMEOUT (Request timed out)",
    14: "E_THROTTLED (Rate limited, too many requests)",
    15: "E_API_ACCESS_DENIED (API access denied)",
    18: "E_UNAUTHORIZED_REQUEST (Unauthorized or cookie expired)",
    2002: "E_INSUFFICIENT_BALANCE (Insufficient points balance)",
    2003: "E_INVALID_SKU (Invalid or removed reward SKU)",
    2004: "E_ORDER_FAILURE (Server error creating order)",
    2005: "E_SOLVE_FAILURE (Captcha solve failed or expired)",
    2006: "E_CHALLENGE_FAILURE (Challenge creation failure)",
    2007: "E_CHALLENGE_FIRST (QR challenge required first)",
    2008: "E_SOLVE_FIRST (SMS phone verification required)",
    2009: "E_RISK_REJECT (Order rejected by Microsoft risk filter)",
    2010: "E_RISK_FAILURE (Risk assessment error)",
    2011: "E_RISK_REVIEW (Order held for manual review)",
    2013: "E_AnnualRedemptionLimitExceeded (Annual 3rd party limit exceeded)",
    2030: "E_BOT_REJECT (Bot or automation activity detected)",
    2031: "E_GEO_LOCATION_REJECT (Invalid location or blocked proxy IP)",
    2032: "E_FRAUD_REJECT (Fraud detection trigger)",
    2034: "E_USER_QUARANTINED (Account quarantined)",
    2035: "E_CAPTCHA_INVALID_REJECT (Incorrect 6-character captcha)",
    2036: "E_GEO_LOCATION_CHALLENGE (Geolocation challenge required)",
    2037: "E_NO_CAPTCHA_TRIGGER (Cloudflare Turnstile verification required)",
    2038: "E_NO_CETO (no captcha token object: the session has no "
            "CETO captcha cookie — proven 2026-12-07 from the live "
            "JS bundle enum + live /iscaptcha probes. The web app "
            "mints the CETO by solving the Cloudflare Turnstile "
            "widget (siteKey 0x4AAAAAAAEN8bxixfR5WnuT) and calling "
            "GET www.bing.com/challenge/verify?token={token}&partner=1, "
            "which sets the captcha cookie. Our requests-only flow "
            "never ran the widget, so no CETO was ever minted and "
            "every placeOrder got 2038. The one rahulchaudhary "
            "2038->2003 pass is consistent with a still-valid CETO "
            "cookie imported in that jar, since expired.)",
    2039: "E_EXPIRED_CAPTCHA (Captcha token expired)",
    2040: "E_COPYING_CAPTCHA_COOKIE (Captcha cookie copied from "
            "another session — the CETO is bound to the session "
            "that minted it)",
    2041: "E_UNKNOWN_CAPTCHA_ISSUE (Unknown captcha issue)",
    2042: "E_EXISTING_RISK_REVIEW (Existing order pending review)",
    2045: "E_ORDER_IN_PROGRESS (Order currently in progress)",
    2046: "E_RISK_APPROVED (Risk approved)",
    2055: "E_AnnualFirstPartyRedemptionLimitExceeded (Annual Microsoft limit exceeded)",
    2056: "E_SKU_OUTOFINVENTORY (Reward item is out of stock)",
    # --- Added 2026-12-07 (DEEPFIX 2003): the full live enum from
    # the rewards web app's own JS bundle (chunk 36y--fkihl_3h.js,
    # fetched live via the VPS session). Codes the leaked map did
    # not have — notably 2029 E_DISABLED_SKU (a disabled SKU has
    # its own code, distinct from 2003 E_INVALID_SKU) and 2049
    # E_REDEMPTIONS_DISABLED, plus the 900x subscription family
    # used by setSubscription.
    4: "E_DATABASE_ERROR (Database error)",
    5: "E_USER_MAPPING_NOT_FOUND (User mapping not found)",
    6: "E_USER_NOT_FOUND (User not found)",
    12: "E_UNSUPPORTED_LANGUAGE (Unsupported language)",
    16: "E_NOT_FOUND (Not found)",
    17: "E_EXISTING_OBJECT (Object already exists)",
    19: "E_MISSING_HEADER (Missing header)",
    20: "E_USER_CREATION_FAILURE (User creation failure)",
    21: "E_GET_USER_FAILURE (Get user failure)",
    22: "E_EVENTHUB_MESSAGE_POST_FAILURE (EventHub post failure)",
    23: "E_LINKED_USER_NOT_FOUND (Linked user not found)",
    24: "E_USER_ALREADY_WAITLISTED (Already waitlisted)",
    25: "E_USER_NOT_WAITLISTED (Not waitlisted)",
    26: "E_USER_INVALID_WAITLIST_STATE (Invalid waitlist state)",
    27: "E_USER_ALREADY_ELIGIBLE (Already eligible)",
    28: "E_USER_NOT_ADULTMSA (User is not an adult MSA)",
    29: "E_USER_AUTOJOIN_WAITLIST_NOT_ALLOWED (Auto-join waitlist not allowed)",
    30: "E_USER_AUTO_APPROVAL_ERROR (Auto-approval error)",
    31: "E_USER_JARVIS_FORBIDDEN_ERROR (Jarvis forbidden)",
    32: "E_USER_NOT_FOUND_OR_CREATED (User not found or created)",
    33: "E_USER_AGENT_NOT_VALID (User-Agent not valid)",
    34: "E_INVALID_RISK_REQUEST (Invalid risk request)",
    35: "E_INVALID_REQUEST_COUNTRY (Invalid request country)",
    36: "E_INVALID_USER_ID_FORMAT (Invalid user ID format)",
    2012: "E_RETRYING_ON_FAILURE (Retrying on failure)",
    2019: "E_CANNOT_APPLY_TOKEN (Cannot apply token)",
    2020: "E_TOKEN_PROMO_NOT_FOUND (Token promo not found)",
    2021: "E_TOKEN_PROMO_NOT_ELIGIBLE (Token promo not eligible)",
    2022: "E_EXTERNAL_DEPENDENCY_ERROR (External dependency error)",
    2023: "E_REDEMPT_FAILURE (Redemption failure)",
    2024: "E_REFUND_BALANCE_FAILURE (Refund balance failure)",
    2025: "E_NOT_SUPPORT_CURRENCY (Currency not supported)",
    2026: "E_INVALID_EMAIL (Invalid email)",
    2027: "E_DECRYPTION_ERROR (Decryption error)",
    2028: "E_IRIS_FAILURE (IRIS failure)",
    2029: "E_DISABLED_SKU (SKU is disabled)",
    2033: "E_DENIED (Denied)",
    2043: "ONECLICK_REDEMPTION (One-click redemption)",
    2044: "E_ORDER_CANCELLED (Order cancelled)",
    2047: "E_PERSONAL_INFO_MISSING_DATA (Personal info missing data)",
    2048: "E_PERSONAL_INFO_SAVE_FAILED (Personal info save failed)",
    2049: "E_REDEMPTIONS_DISABLED (Redemptions disabled)",
    2050: "E_SMS_CHALLENGE_TOKEN_REUSE_REJECT (SMS challenge token reuse rejected)",
    2051: "E_PERSONAL_INFO_EXIST (Personal info already exists)",
    2052: "E_INVALID_VIDEO_URL (Invalid video URL)",
    2053: "E_INVALID_USER_GENERATED_CONTENT (Invalid user-generated content)",
    2054: "E_XBOX_STORE_PURCHASE_AUGMENT_ERROR (Xbox store purchase augment error)",
    2100: "E_RESTORE_STREAK_NOT_APPLICABLE (Restore streak not applicable)",
    2101: "E_RESTORE_STREAK_NOT_APPLICABLE_NO_STREAK_ATTR (Restore streak not applicable: no streak attribute)",
    2103: "E_RESTORE_STREAK_NOT_APPLICABLE_NEVER_RESET (Restore streak not applicable: never reset)",
    9001: "E_ALREADY_SUBSCRIBED_TO_SKU (Already subscribed to this SKU)",
    9002: "E_MAX_SUBSCRIPTIONS_EXCEEDED (Max subscriptions exceeded)",
    9003: "E_INVALID_UNSUBSCRIPTION (Invalid unsubscription)",
    9004: "E_AUTOREDEEM_FAILURE (Auto-redeem failure)",
    9005: "E_INVALID_RISK_CONTEXT (Invalid risk context)",
    9006: "E_RISK_CHECK_FAILURE (Risk check failure)",
    9007: "E_INVALID_PAYMENT_TYPE (Invalid payment type)",
    9008: "E_INVALID_SUBSCRIPTION (Invalid subscription)",
    12001: "E_THIRDPARTY_SUBSCRIPTION_FAILURE (Third-party subscription failure)",
    12002: "E_THIRDPARTY_SUBSCRIPTION_UNSUPPORTED (Third-party subscription unsupported)",
    12003: "E_THIRDPARTY_ALREADY_SUBSCRIBED (Third-party already subscribed)",
    12004: "E_THIRDPARTY_INVALID_UNSUBSCRIPTION (Third-party invalid unsubscription)",
    12005: "E_THIRDPARTY_CREATE_FAILURE (Third-party create failure)",
    12006: "E_THIRDPARTY_PLACEORDER_FAILURE (Third-party placeOrder failure)",
    12007: "E_THIRDPARTY_GET_FAILURE (Third-party get failure)",
    12008: "E_THIRDPARTY_WILDFIRE_CALLBACK_FAILURE (Third-party Wildfire callback failure)",
    12009: "E_CHECK_FEATURE_FAILURE (Check feature failure)",
    12010: "E_INVALID_VARIABLE_REDEMPTION_REQUEST (Invalid variable redemption request)",
    12011: "E_THIRDPARTY_INVALID_USER_ID (Third-party invalid user ID)",
    12012: "E_THIRDPARTY_USER_ACCOUNT_STATUS_INVALID (Third-party user account status invalid)",
    13001: "E_INVALID_COUPON (Invalid coupon)",
    13002: "E_INVALID_COUPON_STATUS (Invalid coupon status)",
    13003: "E_ACTIVATEDCOUPON_FAILURE (Activated-coupon failure)",
    14005: "E_FRAUD_SCORE_REJECT (Fraud score reject)",
}

# Risk markers on a plain-text order refusal (no Flight payload).
_ORDER_RISK_MARKERS = (
    "couldn't complete", "could not complete", "denied",
    "not eligible", "try again later", "risk",
)

SIGNED_IN_MARKERS = ("sign out", "signout", "my rewards", "points",
                     "dashboard")
LOCKED_MARKERS = ("account is locked", "account locked",
                  "we've locked your account")
SUSPENDED_MARKERS = ("suspended", "account has been suspended",
                     "your account is closed")
RATE_LIMIT_MARKERS = ("rate limit", "too many requests",
                      "slow down", "try again later")


def _classify_page(resp) -> str:
    """Classify a rewards/profile page response."""
    status = resp.status_code
    url = str(getattr(resp, "url", "") or "")
    if status == 429 or (status == 403 and "rate" in (resp.text or "").lower()):
        return "rate_limited"
    if status in (401, 403):
        return "expired"
    if LOGIN_HOST in url:
        return "expired"  # bounced to the login page: cookies dead
    try:
        low = (resp.text or "").lower()
    except Exception:
        low = ""
    if any(m in low for m in LOCKED_MARKERS):
        return "locked"
    if any(m in low for m in SUSPENDED_MARKERS):
        return "suspended"
    if any(m in low for m in RATE_LIMIT_MARKERS):
        return "rate_limited"
    if status == 200 and any(m in low for m in SIGNED_IN_MARKERS):
        return "success"
    if status == 200:
        # A 200 without signed-in markers: ambiguous — treat as
        # expired rather than guessing (fail closed).
        return "expired"
    return "unavailable"


def build_client(row: dict, transport=None,
                 sapphire: bool = False) -> httpx.AsyncClient:
    """One httpx client for ONE account: its proxy, its cookies,
    avoidance headers for its country. When the account has NO
    proxy (proxyless mode, owner-approved 2026-12-07), the client
    runs on the direct connection (trust_env=True so the sandbox
    egress is used there; direct on the VPS). Refuses to build a
    client without a proxy ONLY when a transport is not injected
    and proxyless is not explicitly the account's mode — that
    guard is now the gate's job (gate returns "proxyless" when
    the account has no proxy). Tests pass a MockTransport, which
    replaces the network layer, so the proxy is not set on the
    client there. When sapphire=True the WHOLE session uses one
    Bing Android (Sapphire) UA — the leaked tool's DirectSession
    does exactly this, because the redemption flow is an
    app-native flow; a desktop session that suddenly orders as
    an Android app is itself a risk signal."""
    jar = row.get("_jar") or []
    headers = cap.avoidance_headers(row.get("country") or "US")
    if sapphire:
        headers = dict(headers)
        headers["User-Agent"] = sap.get_random_sapphire_ua()
    # When a transport is injected (tests) it replaces the network
    # layer, so the proxy is not set on the client there.
    proxy = row.get("proxy") or None
    client = httpx.AsyncClient(
        proxy=None if transport is not None else proxy,
        trust_env=True if proxy is None else False,
        timeout=30.0, transport=transport,
        headers=headers, follow_redirects=True)
    for c in jar:
        client.cookies.set(c["name"], c["value"],
                           domain=c.get("domain") or "",
                           path=c.get("path") or "/")
    return client


def _jar_from_client(client) -> list[dict]:
    jar = []
    for cookie in client.cookies.jar:
        jar.append({"name": cookie.name, "value": cookie.value,
                    "domain": cookie.domain or None,
                    "path": cookie.path or "/"})
    return jar


def build_place_order_payload(
        sku: str, *, completed: bool = False,
        challenge_token: str | None = None,
        phone_method: str | None = None,
        solve_code: str | None = None,
        geo: dict | None = None,
        variable_amount=None, variable_points=None,
        cause_id=None) -> list[dict]:
    """The exact placeOrder argument object the live rewards web
    app sends (chunk 09cf8wt5b9r0m.js, redeem dialog): all ten
    fields, every time. The client builds it as
    {sku, appliedCoupons, variableAmount, variablePoints, causeId,
    geoCoordinates, challengeToken, phoneVerificationMethod,
    isSapphireCaptchaCompleted, solveCode} where every field the
    user has not supplied yet is `undefined` — and Next.js Flight
    serializes undefined as the string "$undefined" (the server's
    own responses use the same marker). Explicit JSON nulls were
    tried live 2026-12-07 and Microsoft answered
    E_MISSING_REQUEST_DATA (code 3): the server's parameter
    parsing rejects nulls where the client sends undefined. The
    old minimal {"sku","appliedCoupons"} shape parsed (it got
    2038, a business error, not a validation error) but it is NOT
    what the real client sends, so the full shape is used now.

    First attempt: everything unset except sku/appliedCoupons
    (geoCoordinates is only filled after the user grants browser
    geolocation in the E_GEO_LOCATION_CHALLENGE step; the phone
    fields only after the E_SOLVE_FIRST step). Finalize (after a
    Sapphire QR challenge is verified): isSapphireCaptchaCompleted
    is True and the rest stay as they were."""
    def _u(value):
        return FLIGHT_UNDEFINED if value is None else value

    return [{
        "sku": sku,
        "appliedCoupons": [],
        "variableAmount": _u(variable_amount),
        "variablePoints": _u(variable_points),
        "causeId": _u(cause_id),
        "geoCoordinates": _u(geo),
        "challengeToken": _u(challenge_token),
        "phoneVerificationMethod": _u(phone_method),
        "isSapphireCaptchaCompleted":
            True if completed else FLIGHT_UNDEFINED,
        "solveCode": _u(solve_code),
    }]


def build_set_subscription_payload(
        sku: str, subscription_type: str = "Goal", *,
        subscribe: bool = True, cause_id=None,
        challenge_token: str | None = None,
        phone_method: str | None = None,
        completed: bool = False,
        solve_code: str | None = None) -> list[dict]:
    """The exact setSubscription argument object the live rewards
    web app sends (chunk 235ytsu5fzwz7.js, SubscriptionDialog
    submit path, verified 2026-12-07):
      {subscribe, sku, subscriptionType, causeId, challengeToken,
       phoneVerificationMethod, isSapphireCaptchaCompleted,
       solveCode}
    where `sku` is the DENOMINATION sku (for Goal; for
    Autoredeem/Autodonate it is subscriptionItem.autoItem.sku),
    `causeId` is the first denomination's causeId (undefined for
    gift cards), and every unset field is the Flight "$undefined"
    marker — exactly like placeOrder. NOTE: an earlier probe note
    (PROBE_AUTOREDEEM.md) reconstructed these unset fields as
    JSON null / isSapphireCaptchaCompleted=false; the live bundle
    shows they are undefined on a first attempt, so $undefined is
    used here (explicit nulls got E_MISSING_REQUEST_DATA on
    placeOrder). First attempt: everything unset except
    subscribe/sku/subscriptionType. After a Sapphire QR challenge
    is verified: completed=True (isSapphireCaptchaCompleted=true)
    and the rest stay as they were."""
    def _u(value):
        return FLIGHT_UNDEFINED if value is None else value

    return [{
        "subscribe": subscribe,
        "sku": sku,
        "subscriptionType": subscription_type,
        "causeId": _u(cause_id),
        "challengeToken": _u(challenge_token),
        "phoneVerificationMethod": _u(phone_method),
        "isSapphireCaptchaCompleted":
            True if completed else FLIGHT_UNDEFINED,
        "solveCode": _u(solve_code),
    }]


def parse_iscaptcha_response(data) -> dict:
    """Parse the POST /iscaptcha JSON the rewards web app reads
    on page load (live chunk 3b83k04a2l2-u.js). Returns {required,
    site_key, verify_endpoint, detail}. `result: true` means the
    Turnstile challenge IS required for this session (the app
    renders the widget); `result: false` means no captcha is
    needed and the app proceeds without one."""
    if not isinstance(data, dict) or "result" not in data:
        return {"required": None, "site_key": None,
                "verify_endpoint": None,
                "detail": "iscaptcha response has no result field"}
    required = bool(data.get("result"))
    return {"required": required,
            "site_key": data.get("siteKey"),
            "verify_endpoint": data.get("verifyEndpoint"),
            "detail": ("captcha required (Turnstile challenge)"
                       if required else "captcha not required")}


class MicrosoftClient:
    """Per-account Rewards client. Owns the httpx client and the
    cookie jar; persists fresh cookies to the store after every
    successful call."""

    def __init__(self, store: acc.AccountStore, row: dict,
                 transport=None, sapphire: bool = False):
        self.store = store
        self.email = row["email"]
        self.row = dict(row)
        self._jar = store.get_cookies(self.email)
        self.row["_jar"] = self._jar
        self.transport = transport
        self.sapphire = sapphire
        self.client: httpx.AsyncClient | None = None
        # Live account identity, filled by fetch_account() — needed
        # for the TOTP challenge metadata (RUID + country).
        self._ruid: str | None = None
        self._live_country: str | None = None

    async def __aenter__(self):
        self.client = build_client(self.row, transport=self.transport,
                                   sapphire=self.sapphire)
        return self

    async def __aexit__(self, *exc):
        if self.client is not None:
            await self.client.aclose()
        return False

    # -- cookie handling ----------------------------------------------
    def _persist_cookies(self) -> None:
        """Merge the live jar into the stored jar and save it."""
        if self.client is None:
            return
        live = _jar_from_client(self.client)
        merged = acc.merge_jar(self._jar, live)
        if merged != self._jar:
            self._jar = merged
            self.store.save_cookies(self.email, merged)

    def _mark_stale(self, detail: str) -> None:
        log.warning("cookies stale for %s (%s) — admin must supply "
                    "FRESH cookies; no password fallback exists",
                    self.email, detail)
        self.store.update_fields(self.email, status="cookies_stale")

    async def _services_session_alive(self) -> bool:
        """Services-page liveness probe (Hotmail-checker rule): GET
        account.microsoft.com/services; alive when the final URL
        stays on account.microsoft.com (no redirect to a login
        host). Read-only; never marks cookies stale. False on any
        network error or login redirect."""
        try:
            resp = await self.client.get(SERVICES_PROBE_URL)
        except Exception:
            return False
        url = str(getattr(resp, "url", "") or "")
        return (LOGIN_HOST not in url
                and "login.microsoftonline.com" not in url)

    # -- login ---------------------------------------------------------
    async def login_with_cookies(self) -> dict:
        """The ONLY login. Validates the saved cookies with a quick
        authenticated request. No cookies -> fail closed
        (no_cookies); the admin must supply fresh cookies."""
        if not self._jar:
            return {"ok": False, "classification": "no_cookies",
                    "detail": "account has no saved cookies — the "
                              "admin must supply FRESH cookies (bot: "
                              "/addcookie, CLI: --cookies-file). "
                              "There is no password login."}
        # Validate via the panelflyout JSON API FIRST: it is the
        # authoritative "is this session a valid Rewards user" check
        # (isRewardsUser + balance). The rewards.bing.com HTML page
        # often shows a risk/captcha interstitial even when the
        # session is fine — the API is the truth. If the API says
        # the user is valid, the cookies are good.
        import time as _time
        try:
            ts = int(_time.time() * 1000)
            panel_resp = await self.client.get(
                f"{PANELFLYOUT_URL}?timestamp={ts}",
                headers={"Accept": "application/json",
                         "Referer": "https://www.bing.com/",
                         "X-Requested-With": "XMLHttpRequest"})
            if panel_resp.status_code == 200:
                panel = _parse_panelflyout(panel_resp.text or "")
                if panel.get("is_rewards_user") and \
                        panel.get("balance") is not None:
                    self._persist_cookies()
                    log.info("cookie login OK for %s via panelflyout "
                             "(%d pts)", self.email, panel["balance"])
                    return {"ok": True, "classification": "success",
                            "detail": "cookies valid (panelflyout)"}
                if panel.get("error"):
                    err = panel["error"].lower()
                    if "suspend" in err or "banned" in err:
                        return {"ok": False,
                                "classification": "suspended",
                                "detail": f"Rewards: {panel['error']}"}
                    # errorCode 5 = not a Rewards user. The panelflyout
                    # API is authoritative (see the comment above), so
                    # this is a definitive answer — do NOT fall through
                    # to the HTML page, which often shows a risk/captcha
                    # interstitial for non-Rewards sessions and would
                    # misclassify the account as captcha_unbypassable.
                    if "not_rewards_user" in err or err.startswith("5 "):
                        return {"ok": False,
                                "classification": "not_rewards_user",
                                "detail": "not a Rewards user "
                                          "(panelflyout)"}
        except Exception:
            pass
        # Fallback: the HTML rewards page.
        try:
            resp = await self.client.get(REWARDS_HOME)
        except Exception as exc:
            return {"ok": False, "classification": "unavailable",
                    "detail": f"rewards page unreachable: "
                              f"{type(exc).__name__}"}
        # A challenge on the login check is handled requests-only.
        challenged = cap.detect_challenge(resp)
        if challenged is not None:
            kind, detail = await cap.handle_challenge(
                self.client, resp)
            if kind != "bypassed":
                # The Rewards HTML page shows a risk/captcha
                # interstitial — but that page is not the truth.
                # Probe the account services page (the same simple
                # rule the Hotmail cookie checkers use): if the
                # session is alive there, the account is valid and
                # only the Rewards balance is unreadable.
                if await self._services_session_alive():
                    return {"ok": False,
                            "classification": "risk_page_session_alive",
                            "detail": "Rewards page shows a risk/captcha "
                                      "interstitial, but the Microsoft "
                                      "account session is alive (services "
                                      "page) — balance unreadable"}
                return {"ok": False,
                        "classification": "captcha_unbypassable",
                        "detail": detail}
            # Re-check after the bypass.
            try:
                resp = await self.client.get(REWARDS_HOME)
            except Exception as exc:
                return {"ok": False, "classification": "unavailable",
                        "detail": f"re-check failed: "
                                  f"{type(exc).__name__}"}
        cls = _classify_page(resp)
        if cls == "success":
            self._persist_cookies()
            log.info("cookie login OK for %s (%d cookies)",
                     self.email, len(self._jar))
            return {"ok": True, "classification": "success",
                    "detail": "cookies valid"}
        if cls in ("expired", "bad_cookie"):
            self._mark_stale(cls)
        return {"ok": False, "classification": cls,
                "detail": f"cookie validation returned {cls}"}

    async def _get(self, url: str):
        """GET through the account client; on auth failure mark the
        cookies stale and return None (the caller fails closed)."""
        try:
            resp = await self.client.get(url)
        except Exception as exc:
            log.warning("GET %s failed for %s (%s)", url, self.email,
                        type(exc).__name__)
            return None
        if resp.status_code in (401, 403) or LOGIN_HOST in str(resp.url):
            self._mark_stale(f"auth failure on {url}")
            return None
        self._persist_cookies()
        return resp

    async def fetch_account(self) -> dict:
        """Balance, country, join year, account ID. PRIMARY source is
        the Bing panelflyout getuserinfo JSON API (real endpoint,
        confirmed by the leaked Redeemer v1.0 and verified live):
        GET https://www.bing.com/rewards/panelflyout/getuserinfo
        with the account cookies. The HTML dashboard parse is only
        a fallback. A field that cannot be parsed returns None —
        never faked."""
        out = {"ok": False, "classification": "unavailable",
               "detail": "", "balance": None, "country": None,
               "join_year": None, "account_id": None,
               "risk_rejected": False, "orders_total": 0,
               "orders_risk_rejected": 0,
               "lifetime_points_redeemed": None}
        import time as _time
        ts = int(_time.time() * 1000)
        resp = await self._get(f"{PANELFLYOUT_URL}?timestamp={ts}")
        if resp is not None and resp.status_code == 200:
            panel = _parse_panelflyout(resp.text or "")
            if panel.get("error"):
                err = panel["error"].lower()
                if "suspend" in err or "banned" in err or "closed" in err:
                    out["classification"] = "suspended"
                    out["detail"] = f"Rewards suspended: {panel['error']}"
                    return out
            if panel.get("balance") is not None:
                out["balance"] = panel["balance"]
                out["country"] = panel["country"]
                out["join_year"] = panel["join_year"]
                out["account_id"] = panel["account_id"]
                out["risk_rejected"] = panel["risk_rejected"]
                out["orders_total"] = panel["orders_total"]
                out["orders_risk_rejected"] = panel[
                    "orders_risk_rejected"]
                out["lifetime_points_redeemed"] = panel[
                    "lifetime_points_redeemed"]
                out["ok"] = True
                out["classification"] = "success"
                self._ruid = panel["account_id"]
                self._live_country = panel["country"]
                return out
        # Fallback: the HTML dashboard (old path).
        resp = await self._get(REWARDS_HOME)
        if resp is None:
            out["detail"] = "rewards page unreachable / cookies stale"
            return out
        cls = _classify_page(resp)
        if cls != "success":
            out["classification"] = cls
            out["detail"] = f"rewards page classified as {cls}"
            return out
        text = resp.text or ""
        out["balance"] = _parse_balance(text)
        out["account_id"] = _parse_account_id(text)
        out["join_year"] = _parse_join_year(text)
        # Country: the profile page is authoritative.
        prof = await self._get(MS_PROFILE)
        if prof is not None:
            out["country"] = _parse_country(prof.text or "")
        if out["balance"] is None:
            out["classification"] = "balance_unreadable"
            out["detail"] = ("signed in, but the points balance could "
                             "not be parsed from the dashboard "
                             "(TODO-verify-live: exact selector)")
            return out
        out["ok"] = True
        out["classification"] = "success"
        # Post-login country re-check vs the exit IP is done by the
        # caller (redeem.py) via the Gate's recorded exit country.
        return out

    # -- catalog ---------------------------------------------------------
    async def fetch_catalog(self) -> dict:
        """LIVE gift card catalog for the account's country, from the
        real redeem page. Returns {ok, rewards: [{name, points,
        available, detail_url}]}. Nothing parseable ->
        catalog_unreadable (fail closed, never fake stock).

        The shop URL is country-specific (per the leaked Redeemer
        v1.0): /redeem/{country_lower}/shop — the ONLY source. The
        bare fallbacks (/redeem/shop, /redeem) are DELIBERATELY
        gone: they redirect by IP geo (the VPS is KR) to the KR
        shop, whose SKUs differ per country — ordering from it
        would target the wrong country's SKUs. A redirect away
        from /redeem/{cc}/ is catalog_wrong_country, never a
        fallback. Suspension is NOT decided by regexing the HTML
        — the leaked tool warns Next.js bundles embed error
        templates on every page, so a "suspended" substring proves
        nothing; the panelflyout (checked at login) is the
        authority. Only a redirect to login.live.com means
        expired."""
        cc = (self.row.get("country") or "US").lower()
        url = f"https://rewards.bing.com/redeem/{cc}/shop"
        resp = await self._get(url)
        if resp is None:
            return {"ok": False,
                    "classification": "catalog_unreadable",
                    "detail": "redeem page unreachable / cookies stale",
                    "rewards": []}
        if LOGIN_HOST in str(resp.url):
            return {"ok": False, "classification": "expired",
                    "detail": "redeem page bounced to the login "
                              "page (cookies stale)",
                    "rewards": []}
        # Country guard: the final URL must still be this account's
        # country shop — an IP-geo redirect (e.g. to /redeem/kr/)
        # would serve another country's SKUs.
        if f"/redeem/{cc}/" not in str(resp.url):
            return {"ok": False,
                    "classification": "catalog_wrong_country",
                    "detail": (f"redeem page redirected to {resp.url} "
                               f"(expected /redeem/{cc}/...) — refusing "
                               f"to parse another country's catalog"),
                    "rewards": []}
        rewards = _parse_catalog(resp.text or "")
        if rewards:
            log.info("catalog for %s: %d rewards parsed from %s",
                     self.email, len(rewards), url)
            return {"ok": True, "classification": "success",
                    "detail": f"{len(rewards)} rewards",
                    "rewards": rewards}
        return {"ok": False,
                "classification": "catalog_unreadable",
                "detail": (f"redeem page loaded from {url} but no "
                           "reward entries could be parsed"),
                "rewards": []}

    # -- denominations -------------------------------------------------
    async def fetch_card_denominations(self, reward: dict) -> list[dict]:
        """Point tiers for one gift card (leaked Redeemer v1.0
        §3.3). GETs the card's sku page and parses
        denominationTitle blocks. The ORDER SKU is the
        denomination id, not the card id. Falls back to the card
        itself when the page gives no tiers. Returns
        [{id, label, points, is_out_of_stock}]."""
        fallback = [{"id": reward.get("sku") or reward.get("id") or "",
                     "label": reward.get("fullTitle")
                              or reward.get("name") or "",
                     "points": int(reward.get("points") or 0),
                     "is_out_of_stock": not reward.get("available",
                                                       True),
                     # Per-account eligibility (DEEPFIX 2003): the
                     # SKU page marks each denomination
                     # "isEligible":false for accounts the server
                     # will refuse with 2003 E_INVALID_SKU. None
                     # when the page does not state it.
                     "is_eligible": reward.get("is_eligible")}]
        href = reward.get("href") or ""
        if not href:
            return fallback
        sku_url = ("https://rewards.bing.com" + href
                   if href.startswith("/") else href)
        resp = await self._get(sku_url)
        if resp is None:
            return fallback
        un = (resp.text or "").replace('\\"', '"')
        options: list[dict] = []
        seen = set()
        for m in re.finditer(
                r'(\{"id":\s*"000[^"]+"[^}]*"denominationTitle":\s*"[^"]+"[^}]*\})',
                un):
            block = m.group(1)
            m_id = re.search(r'"id":\s*"([^"]+)"', block)
            m_title = re.search(r'"denominationTitle":\s*"([^"]+)"',
                                block)
            m_full = re.search(r'"fullTitle":\s*"([^"]+)"', block)
            m_price = re.search(r'"price":\s*(\d+)', block)
            if not m_id:
                continue
            opt_id = m_id.group(1).strip()
            if opt_id in seen:
                continue
            seen.add(opt_id)
            label = ((m_title.group(1) if m_title else
                      (m_full.group(1) if m_full else
                       reward.get("name") or ""))).strip()
            points = (int(m_price.group(1)) if m_price
                      else int(reward.get("points") or 0))
            disabled = bool(re.search(r'"isDisabled":\s*true', block,
                                      re.I))
            m_elig = re.search(r'"isEligible":\s*(true|false)', block)
            is_eligible = (m_elig.group(1) == "true") \
                if m_elig else None
            options.append({"id": opt_id, "label": label,
                            "points": points,
                            "is_out_of_stock": disabled,
                            "is_eligible": is_eligible})
        if options:
            return options
        is_dis = False
        item_m = re.search(
            r'\{"id":\s*"000[^"]+"[^}]*"price":\s*\d+[^}]*\}', un)
        if item_m:
            is_dis = bool(re.search(r'"isDisabled":\s*true',
                                    item_m.group(0), re.I))
        elif "restocking" in un.lower() or "notavailable" in un.lower():
            is_dis = True
        fallback[0]["is_out_of_stock"] = is_dis
        return fallback

    # -- order -----------------------------------------------------------
    def _item_url(self, reward: dict) -> tuple[str, str]:
        """(sku, item_url) for a catalog reward. The sku comes from
        the Flight data; without one, the last path segment of the
        detail URL is used as a fallback."""
        sku = (reward.get("sku") or reward.get("id") or "").strip()
        href = (reward.get("detail_url") or "").strip()
        if href.startswith("http"):
            item_url = href
        elif href.startswith("/"):
            item_url = "https://rewards.bing.com" + href
        else:
            item_url = f"https://rewards.bing.com/redeem/sku/{sku}"
        if not sku and href:
            sku = href.rstrip("/").rsplit("/", 1)[-1]
        return sku, item_url

    async def _submit_auto_form_if_present(self, html: str) -> None:
        """Auto-submit an OIDC / WSFed form (SSO handshake) if the
        page carries one. Best effort; never raises."""
        if not html:
            return
        m_act = re.search(r'<form[^>]*action=["\']([^"\']+)["\']',
                          html, re.I)
        if not m_act:
            return
        act_url = m_act.group(1).replace("&amp;", "&").strip()
        if not act_url.startswith("http"):
            return
        inputs = {}
        for inp in re.finditer(r"<input[^>]+>", html, re.I):
            m_n = re.search(r'name=["\']([^"\']+)["\']', inp.group(0),
                            re.I)
            m_v = re.search(r'value=["\']([^"\']*)["\']',
                            inp.group(0), re.I)
            if m_n and m_v:
                inputs[m_n.group(1)] = m_v.group(1)
        if inputs:
            try:
                await self.client.post(act_url, data=inputs)
            except Exception:
                pass

    async def _sync_sso_session(self, sku: str) -> None:
        """Sync the login.live.com session to .bing.com via the
        OIDC SSO handshake (leaked tool's sync_live_to_bing_sso),
        then mint the Next.js session cookies. The order endpoint
        trusts a session that has been SSO-synced; a cookie jar
        that was never synced to bing.com is a risk signal. Best
        effort — never raises, never blocks the order on its own."""
        try:
            resp = await self.client.get(
                "https://www.bing.com/fd/auth/signin"
                "?action=interactive&provider=windows_live_id"
                "&return_url=https%3a%2f%2fwww.bing.com%2f")
            await self._submit_auto_form_if_present(resp.text or "")
        except Exception:
            pass
        await self._ensure_nextjs_session(sku)

    async def _ensure_nextjs_session(self, sku: str) -> None:
        """Mint the rewards.bing.com Next.js session cookies (rn_S,
        rn_SID) via /auth/login when they are missing. The
        placeOrder action needs them; without them it answers
        "1:null". Best effort — a missing session is surfaced by
        the order response itself."""
        try:
            names = {c.name for c in self.client.cookies.jar}
        except Exception:
            names = set()
        if "rn_SID" in names and "rn_S" in names:
            return
        try:
            resp = await self.client.get(
                "https://rewards.bing.com/auth/login"
                f"?redirectUrl=%2Fredeem%2Fsku%2F{sku}")
            await self._submit_auto_form_if_present(resp.text or "")
        except Exception:
            pass
        self._persist_cookies()

    async def check_captcha_status(self) -> dict:
        """POST /iscaptcha — the exact call the rewards web app
        makes on page load (live chunk 3b83k04a2l2-u.js). Read-only:
        it only asks whether a captcha is required for this
        session. Returns parse_iscaptcha_response() output
        ({required, site_key, verify_endpoint, detail}); on any
        transport/parse failure `required` is None and the caller
        must fail closed (never assume no captcha). Live values
        2026-12-07 for all 3 accounts: required=true, siteKey
        0x4AAAAAAAEN8bxixfR5WnuT, verifyEndpoint
        https://www.bing.com/challenge/verify?token={token}&partner=1."""
        try:
            resp = await self.client.post(ISCAPTCHA_URL, timeout=30)
        except Exception as exc:
            return {"required": None, "site_key": None,
                    "verify_endpoint": None,
                    "detail": f"iscaptcha unreachable: "
                              f"{type(exc).__name__}"}
        if resp.status_code != 200:
            return {"required": None, "site_key": None,
                    "verify_endpoint": None,
                    "detail": f"iscaptcha HTTP {resp.status_code}"}
        try:
            data = resp.json()
        except Exception:
            return {"required": None, "site_key": None,
                    "verify_endpoint": None,
                    "detail": "iscaptcha returned non-JSON"}
        return parse_iscaptcha_response(data)

    async def verify_captcha_token(
            self, token: str,
            verify_endpoint: str | None = None) -> dict:
        """Verify a Cloudflare Turnstile token with Bing's
        challenge endpoint — the exact call the web app makes from
        the widget's onSuccess callback (live chunk
        3b83k04a2l2-u.js: fetch(verifyEndpoint.replace("{token}",
        token), {credentials:"include"})). The server validates
        the token with Cloudflare and, on Success, sets the
        captcha (CETO) cookie on the session. Returns {success,
        new_cookies, detail}; `new_cookies` are the cookie NAMES
        the call added to the jar — on success one of them IS the
        CETO cookie (its name is server-chosen and is only
        observable here, after a successful verify). A dummy or
        expired token returns {"Success": false} and sets nothing
        (verified live 2026-12-07). Read-only w.r.t. orders: it
        cannot place an order or spend points."""
        if not token:
            return {"success": False, "new_cookies": [],
                    "detail": "empty Turnstile token"}
        endpoint = verify_endpoint or CAPTCHA_VERIFY_ENDPOINT_TEMPLATE
        url = endpoint.replace(
            "{token}", urllib.parse.quote(token, safe=""))
        try:
            before = {c.name for c in self.client.cookies.jar}
        except Exception:
            before = set()
        try:
            resp = await self.client.get(url, timeout=30)
        except Exception as exc:
            return {"success": False, "new_cookies": [],
                    "detail": f"captcha verify unreachable: "
                              f"{type(exc).__name__}"}
        try:
            after = {c.name for c in self.client.cookies.jar}
        except Exception:
            after = set()
        new = sorted(after - before)
        self._persist_cookies()
        try:
            data = resp.json()
        except Exception:
            return {"success": False, "new_cookies": new,
                    "detail": f"captcha verify HTTP "
                              f"{resp.status_code} (non-JSON)"}
        ok = bool(isinstance(data, dict)
                  and data.get("Success") is True)
        if ok:
            names = ", ".join(new) if new else "no new cookie observed"
            return {"success": True, "new_cookies": new,
                    "detail": "captcha verified — CETO cookie set "
                              f"({names})"}
        return {"success": False, "new_cookies": new,
                "detail": f"captcha verify rejected: "
                          f"{str(data)[:200]}"}

    async def ensure_ceto(self, turnstile_token: str | None = None
                          ) -> dict:
        """Prove the CETO (captcha token object) is present in this
        session BEFORE any placeOrder call. Read-only probe first:
        POST /iscaptcha. Returns {ceto_present, detail,
        needs_token, site_key, verify_endpoint, ceto_cookie}.
          * iscaptcha result=false -> present (no captcha needed).
          * result=true + a token given -> verify the token; on
            Success the CETO cookie is in the jar -> present, and
            the newly-set cookie name is reported as ceto_cookie.
          * result=true + no token -> NOT present; needs_token is
            True and the site_key + verify_endpoint needed to mint
            one are returned. No placeOrder may run in this state.
          * iscaptcha unreachable/unparseable -> NOT present
            (fail closed; the caller must not order blind).
        The Turnstile token itself can only be minted by executing
        Cloudflare's JS in a real browser environment; it cannot
        be minted requests-only. Once minted, everything after
        (verify -> placeOrder -> PIN) is requests-only."""
        status = await self.check_captcha_status()
        if status["required"] is None:
            return {"ceto_present": False,
                    "detail": status["detail"],
                    "needs_token": False,
                    "site_key": status.get("site_key"),
                    "verify_endpoint": status.get("verify_endpoint"),
                    "ceto_cookie": None}
        if not status["required"]:
            return {"ceto_present": True,
                    "detail": "captcha not required for this "
                              "session (iscaptcha result=false)",
                    "needs_token": False,
                    "site_key": status.get("site_key"),
                    "verify_endpoint": status.get("verify_endpoint"),
                    "ceto_cookie": None}
        if not turnstile_token:
            return {"ceto_present": False,
                    "detail": "captcha required but no Turnstile "
                              "token available — CETO not present; "
                              "placeOrder would return 2038 "
                              "(E_NO_CETO)",
                    "needs_token": True,
                    "site_key": status.get("site_key"),
                    "verify_endpoint": status.get("verify_endpoint"),
                    "ceto_cookie": None}
        ver = await self.verify_captcha_token(
            turnstile_token, status.get("verify_endpoint"))
        if not ver["success"]:
            return {"ceto_present": False,
                    "detail": ver["detail"],
                    "needs_token": True,
                    "site_key": status.get("site_key"),
                    "verify_endpoint": status.get("verify_endpoint"),
                    "ceto_cookie": None}
        return {"ceto_present": True,
                "detail": ver["detail"],
                "needs_token": False,
                "site_key": status.get("site_key"),
                "verify_endpoint": status.get("verify_endpoint"),
                "ceto_cookie": ver["new_cookies"][0]
                if ver["new_cookies"] else None}

    def _sapphire_ua(self) -> str:
        """One Bing Sapphire Android UA per client (the leaked tool
        uses a Sapphire UA for its whole session). Cached so the
        initiate + finalize attempts present the same device."""
        ua = getattr(self, "_cached_sapphire_ua", None)
        if not ua:
            ua = sap.get_random_sapphire_ua()
            self._cached_sapphire_ua = ua
        return ua

    async def _place_order(self, sku: str, item_url: str,
                           completed: bool = False,
                           challenge_token: str | None = None,
                           phone_method: str | None = None,
                           solve_code: str | None = None
                           ) -> httpx.Response | None:
        """One placeOrder Server Action POST. Returns the raw
        response (or None on transport failure). Sent with the
        Bing Sapphire Android UA, as the leaked tool does — the
        redemption flow is an app-native (Sapphire) flow. The
        payload is the full 10-field object the live web app
        sends (see build_place_order_payload): unset fields are
        the Flight "$undefined" marker, NOT JSON null — the nulls
        were tried live 2026-12-07 and got E_MISSING_REQUEST_DATA
        (code 3). `completed=True` is the finalize call after a
        Sapphire QR challenge was verified
        (isSapphireCaptchaCompleted=true)."""
        payload = build_place_order_payload(
            sku, completed=completed,
            challenge_token=challenge_token,
            phone_method=phone_method, solve_code=solve_code)
        headers = {
            "Next-Action": PLACE_ORDER_ACTION,
            "Content-Type": "text/plain;charset=UTF-8",
            "Accept": "text/x-component",
            "Referer": item_url,
            "Origin": "https://rewards.bing.com",
            "User-Agent": self._sapphire_ua(),
        }
        try:
            resp = await self.client.post(
                item_url, content=json.dumps(payload).encode(),
                headers=headers)
        except Exception as exc:
            log.warning("placeOrder POST failed for %s (%s)",
                        self.email, type(exc).__name__)
            return None
        self._persist_cookies()
        return resp

    async def _acquire_mobile_access_token(self) -> str:
        """Bing Android OAuth access token for the rewards platform
        API. GET login.live.com/oauth20_authorize.srf (prompt=none)
        with the account cookies; the token arrives in the redirect
        fragment (#access_token=...) of the Location header. Empty
        string when the session cannot mint one (fail closed)."""
        clean = acc.extract_clean_email(self.email) \
            if hasattr(acc, "extract_clean_email") else self.email
        base = (
            "https://login.live.com/oauth20_authorize.srf"
            f"?client_id={BING_ANDROID_CLIENT_ID}"
            "&scope=service::prod.rewardsplatform.microsoft.com"
            "::MBI_SSL&response_type=token"
            "&redirect_uri=https://login.live.com/oauth20_desktop.srf"
            "&prompt=none"
        )
        urls = [base]
        if clean and "@" in clean:
            urls.append(base + "&login_hint="
                        + urllib.parse.quote(clean))
        for url in urls:
            try:
                resp = await self.client.get(url)
            except Exception:
                continue
            for r in list(resp.history) + [resp]:
                loc = r.headers.get("location", "") or ""
                m = re.search(r"access_token=([^&\s\"'<>]+)", loc)
                if m:
                    return urllib.parse.unquote(m.group(1)).strip()
            m = re.search(r"access_token=([^&\s\"'<>]+)",
                          resp.text or "")
            if m:
                return urllib.parse.unquote(m.group(1)).strip()
        return ""

    async def _verify_challenge(self, qr_info: dict,
                                image_code: str = "") -> dict:
        """Verify a sapphire QR challenge via the Bing Android API:
        TOTP from the rewardsSecret + RSA-2048 metadata + the
        solved image code. On 401 the mobile token is refreshed
        once and the call retried. Returns {ok, detail}.

        `image_code` is the 6-character code read from the
        challenge image — without OCR there is no way to read it
        from requests alone, so it is "" unless the caller solved
        it; the verify is still attempted (Microsoft accepts an
        empty imageCode for TOTP-only challenges)."""
        ruid = (await self.fetch_account()).get("account_id") \
            or self.email
        now_ms = int(time.time() * 1000)
        try:
            totp = sap.generate_totp(
                qr_info["rewardsSecret"],
                period=int(qr_info.get("rewardsPeriod", 300)),
                digits=6, timestamp_ms=now_ms)
            meta = sap.build_encrypted_metadata(
                self.email, ruid, now_ms)
        except Exception as exc:
            return {"ok": False,
                    "detail": f"challenge crypto failed: {exc}"}
        payload = {
            "code": totp,
            "meta": meta,
            "scenario": ("RedemptionV1"
                         if qr_info.get("captchaVersion") == "v2"
                         else "Redemption"),
            "imageCode": image_code,
        }
        token = await self._acquire_mobile_access_token()
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Rewards-Country":
                (self.row.get("country") or "US").lower(),
            "X-Rewards-AppId": REWARDS_APP_ID,
            "X-Rewards-IsMobile": "true",
            "User-Agent": sap.get_random_sapphire_ua(),
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        body = json.dumps(payload).encode()
        for attempt in range(2):
            try:
                resp = await self.client.post(
                    REWARDS_PLATFORM_VERIFY_URL, content=body,
                    headers=headers)
            except Exception as exc:
                return {"ok": False,
                        "detail": f"challenge verify unreachable: "
                                  f"{type(exc).__name__}"}
            if resp.status_code == 401 and attempt == 0:
                fresh = await self._acquire_mobile_access_token()
                if fresh:
                    headers["Authorization"] = f"Bearer {fresh}"
                    continue
            raw = (resp.text or "").strip().replace("\n", " ")[:300]
            if resp.status_code in (200, 201):
                low = raw.lower()
                if '"error"' in low or '"invalid"' in low \
                        or '"failed"' in low:
                    return {"ok": False,
                            "detail": f"challenge rejected "
                                      f"(HTTP {resp.status_code}): {raw}"}
                return {"ok": True,
                        "detail": "challenge verified"}
            return {"ok": False,
                    "detail": f"challenge rejected "
                              f"(HTTP {resp.status_code}): {raw}"}
        return {"ok": False, "detail": "challenge verify failed"}

    async def submit_order(self, reward: dict,
                           turnstile_token: str | None = None
                           ) -> dict:
        """Submit an order for one catalog reward via the real
        placeOrder Next.js Server Action. Flow:
          ensure_ceto (PROOF the captcha token object is in the
            session — placeOrder without it is refused with 2038
            E_NO_CETO and burns a strike, so the order is NEVER
            sent while the CETO is missing) ->
          placeOrder -> INSTANT_SUCCESS (orderId) |
                        QR challenge -> verify (TOTP + RSA meta)
                        -> finalize (isSapphireCaptchaCompleted)
                        -> orderId |
                        BANNED / error code / risk |
                        NEED_QR_PASTE (browser/Turnstile required).
        Returns {ok, classification, detail, order_id,
        order_attempted}: `order_attempted` is False when no
        placeOrder POST was ever sent (gate refusal, unknown
        endpoint, transport failure before the POST) — the caller
        must NOT record a rejection cooldown for those, because
        Microsoft never saw an order. It is True once a placeOrder
        POST reached Microsoft (including a live 2038, which
        Microsoft counts). The order is NEVER placed when the
        endpoint/format cannot be determined (fail closed).
        Classifications: success | banned | risk_rejected |
        ceto_missing | insufficient_balance | challenge_failed |
        need_qr_paste | unavailable | order_endpoint_unknown.
        `turnstile_token` is a Cloudflare Turnstile token minted
        for the /iscaptcha siteKey (it can only be minted by
        executing Cloudflare's JS in a real browser); when given,
        ensure_ceto() verifies it first and the order proceeds
        requests-only from there."""
        sku, item_url = self._item_url(reward)
        if not sku:
            return {"ok": False,
                    "classification": "order_endpoint_unknown",
                    "detail": "catalog reward has no sku and no "
                              "detail URL — order NOT placed",
                    "order_id": None, "order_attempted": False}
        # Real-user session shape (leaked tool): (1) SSO-sync the
        # session to bing.com via the OIDC handshake, (2) visit
        # the item page first — a real user browses to the reward
        # before redeeming, and the leaked tool always fetches the
        # card page (its denominations step) before ordering, (3)
        # the whole session runs on the Sapphire UA (set at client
        # build). NOTE: none of these was the 2038 cause — the
        # cause is the missing CETO captcha cookie (see
        # ensure_ceto); they stay because they are what the real
        # client does.
        await self._sync_sso_session(sku)
        await self._get(item_url)
        # CETO GATE — the 2038 fix: prove the captcha token object
        # is in the session before any placeOrder. A missing CETO
        # means the POST would be refused with 2038 AND burn a
        # strike, so refuse here instead (no order attempted).
        gate = await self.ensure_ceto(turnstile_token)
        if not gate["ceto_present"]:
            return {"ok": False, "classification": "ceto_missing",
                    "detail": gate["detail"], "order_id": None,
                    "order_attempted": False,
                    "ceto_site_key": gate.get("site_key"),
                    "ceto_verify_endpoint":
                        gate.get("verify_endpoint")}
        resp = await self._place_order(sku, item_url)
        if resp is None:
            return {"ok": False, "classification": "unavailable",
                    "detail": "placeOrder POST failed (transport)",
                    "order_id": None, "order_attempted": False}
        if resp.status_code == 401 or resp.status_code == 403:
            return {"ok": False, "classification": "expired",
                    "detail": "placeOrder bounced to login "
                              "(cookies stale)",
                    "order_id": None, "order_attempted": True}
        # "1:null" means the Next.js session cookies were missing
        # — re-sync /auth/login once and retry.
        body = resp.text or ""
        if resp.status_code == 200 and "1:null" in body:
            await self._sync_sso_session(sku)
            resp = await self._place_order(sku, item_url)
            if resp is None:
                return {"ok": False, "classification": "unavailable",
                        "detail": "placeOrder retry failed (transport)",
                        "order_id": None, "order_attempted": True}
            body = resp.text or ""
        parsed = _parse_place_order_response(body)
        status = parsed["status"]
        if status not in ("success", "challenge"):
            # Log a truncated excerpt of the raw placeOrder body so
            # an unknown error code (e.g. 2038) can be diagnosed
            # from the evidence instead of guessed. No PINs or
            # tokens appear in a placeOrder error body; the excerpt
            # is capped at 400 chars.
            log.warning("placeOrder for %s: status=%s raw=%.400s",
                        self.email, status, body.replace("\n", " "))
        if status == "success":
            return {"ok": True, "classification": "success",
                    "detail": "order confirmed",
                    "order_id": parsed["order_id"],
                    "order_attempted": True}
        if status == "banned":
            return {"ok": False, "classification": "banned",
                    "detail": parsed["detail"], "order_id": None,
                    "order_attempted": True}
        if status == "error":
            code = parsed.get("error_code")
            cls = _error_code_classification(code)
            if cls == "pending_review":
                # Order is in flight / under review — the caller
                # polls the order history (no rejection cooldown).
                return {"ok": True,
                        "classification": "pending_review",
                        "detail": parsed["detail"], "order_id": None,
                        "order_attempted": True}
            return {"ok": False, "classification": cls,
                    "detail": parsed["detail"], "order_id": None,
                    "order_attempted": True}
        if status == "risk":
            return {"ok": False, "classification": "risk_rejected",
                    "detail": parsed["detail"], "order_id": None,
                    "order_attempted": True}
        if status == "challenge":
            qr_info = parsed["qr_info"]
            # The challenge image (if embedded) carries a visual
            # 6-char code; without OCR it cannot be read from
            # requests alone, so the verify is attempted with an
            # empty imageCode (accepted for TOTP-only challenges).
            ver = await self._verify_challenge(qr_info, image_code="")
            if not ver["ok"]:
                return {"ok": False,
                        "classification": "challenge_failed",
                        "detail": ver["detail"], "order_id": None,
                        "order_attempted": True}
            fin = await self._place_order(sku, item_url,
                                          completed=True)
            if fin is None:
                return {"ok": False,
                        "classification": "unavailable",
                        "detail": "finalize POST failed (transport)",
                        "order_id": None, "order_attempted": True}
            fin_parsed = _parse_place_order_response(fin.text or "")
            if fin_parsed["status"] == "success":
                return {"ok": True, "classification": "success",
                        "detail": "order confirmed after challenge",
                        "order_id": fin_parsed["order_id"],
                        "order_attempted": True}
            if fin_parsed["status"] == "error":
                code = fin_parsed.get("error_code")
                cls = _error_code_classification(code)
                if cls == "pending_review":
                    return {"ok": True,
                            "classification": "pending_review",
                            "detail": fin_parsed["detail"],
                            "order_id": None,
                            "order_attempted": True}
                return {"ok": False, "classification": cls,
                        "detail": fin_parsed["detail"],
                        "order_id": None, "order_attempted": True}
            return {"ok": False,
                    "classification": "challenge_failed",
                    "detail": fin_parsed["detail"],
                    "order_id": None, "order_attempted": True}
        # NEED_QR_PASTE: a browser / Turnstile is required to
        # generate the QR — fail closed, never open a browser.
        return {"ok": False, "classification": "need_qr_paste",
                "detail": parsed["detail"], "order_id": None,
                "order_attempted": True}

    # -- subscription (goal / auto-redeem) -------------------------------
    async def _set_subscription(self, sku: str, item_url: str,
                                subscription_type: str = "Goal",
                                completed: bool = False,
                                challenge_token: str | None = None,
                                phone_method: str | None = None,
                                solve_code: str | None = None
                                ) -> httpx.Response | None:
        """One setSubscription Server Action POST. Returns the raw
        response (or None on transport failure). Same headers and
        session shape as _place_order, with the setSubscription
        Next-Action id and the 8-field subscription payload (see
        build_set_subscription_payload)."""
        payload = build_set_subscription_payload(
            sku, subscription_type, completed=completed,
            challenge_token=challenge_token,
            phone_method=phone_method, solve_code=solve_code)
        headers = {
            "Next-Action": SET_SUBSCRIPTION_ACTION,
            "Content-Type": "text/plain;charset=UTF-8",
            "Accept": "text/x-component",
            "Referer": item_url,
            "Origin": "https://rewards.bing.com",
            "User-Agent": self._sapphire_ua(),
        }
        try:
            resp = await self.client.post(
                item_url, content=json.dumps(payload).encode(),
                headers=headers)
        except Exception as exc:
            log.warning("setSubscription POST failed for %s (%s)",
                        self.email, type(exc).__name__)
            return None
        self._persist_cookies()
        return resp

    async def set_subscription(self, reward: dict,
                               subscription_type: str = "Goal",
                               turnstile_token: str | None = None
                               ) -> dict:
        """Set a Rewards goal / auto-redeem subscription for one
        catalog reward via the real setSubscription Next.js Server
        Action (live chunk 235ytsu5fzwz7.js). subscription_type:
        "Goal" (manual track — only sets the goal, no order, no
        points move), "AsapRedeem" (redeem as soon as the goal is
        reached), "Autoredeem" (redeem on the 1st of each month
        once covered), "Autodonate". Flow: SSO sync + item-page
        visit -> setSubscription -> success (code 0 /
        E_RISK_APPROVED) | QR challenge -> verify (TOTP + RSA
        meta) -> re-call with isSapphireCaptchaCompleted | SMS
        verification required (2008 — only the owner can do it) |
        subscription risk codes 9005/9006 | other error.
        NO CETO GATE HERE — deliberately unlike submit_order:
        a live probe on 2026-12-07 proved the raw
        setSubscription Server Action returns code 0 and sets
        the Goal with CETO confirmed absent (see
        PROBE_SETSUB_CETO.md). The 2038 (E_NO_CETO) gate applies
        to placeOrder only, not to setSubscription, so this
        method never calls ensure_ceto(). `turnstile_token` is
        accepted for API compatibility (callers pass it) but is
        not needed and is ignored. NOTE: only the Goal-setting
        itself is proven ungated — the server-side auto-redeem
        FIRE (AsapRedeem/Autoredeem redeeming when the goal is
        reached) is still unproven and may be gated differently.
        Returns {ok, classification, detail, subscription_set,
        order_attempted}: `order_attempted` is ALWAYS False —
        setting a subscription never places an order. The caller
        must NOT record a rejection cooldown for a failed
        subscription attempt (no order was placed); a 2008/9005/
        9006 is a stop-and-report, not a retry."""
        sku, item_url = self._item_url(reward)
        if not sku:
            return {"ok": False,
                    "classification": "subscription_failed",
                    "detail": "catalog reward has no sku and no "
                              "detail URL — subscription NOT set",
                    "subscription_set": False,
                    "order_attempted": False}
        await self._sync_sso_session(sku)
        await self._get(item_url)
        # NO CETO GATE: live probe 2026-12-07 proved
        # setSubscription returns code 0 with CETO confirmed
        # absent (PROBE_SETSUB_CETO.md). The 2038 gate lives in
        # submit_order/placeOrder only — do not re-add one here.
        resp = await self._set_subscription(sku, item_url,
                                            subscription_type)
        if resp is None:
            return {"ok": False, "classification": "unavailable",
                    "detail": "setSubscription POST failed "
                              "(transport)",
                    "subscription_set": False,
                    "order_attempted": False}
        if resp.status_code == 401 or resp.status_code == 403:
            return {"ok": False, "classification": "expired",
                    "detail": "setSubscription bounced to login "
                              "(cookies stale)",
                    "subscription_set": False,
                    "order_attempted": False}
        body = resp.text or ""
        if resp.status_code == 200 and "1:null" in body:
            await self._sync_sso_session(sku)
            resp = await self._set_subscription(sku, item_url,
                                                subscription_type)
            if resp is None:
                return {"ok": False, "classification": "unavailable",
                        "detail": "setSubscription retry failed "
                                  "(transport)",
                        "subscription_set": False,
                        "order_attempted": False}
            body = resp.text or ""
        parsed = _parse_set_subscription_response(body)
        if parsed["status"] == "success":
            return {"ok": True, "classification": "success",
                    "detail": parsed["detail"],
                    "subscription_set": True, "order_attempted": False}
        if parsed["status"] == "challenge":
            ver = await self._verify_challenge(parsed["qr_info"],
                                               image_code="")
            if not ver["ok"]:
                return {"ok": False,
                        "classification": "challenge_failed",
                        "detail": ver["detail"],
                        "subscription_set": False,
                        "order_attempted": False}
            fin = await self._set_subscription(sku, item_url,
                                               subscription_type,
                                               completed=True)
            if fin is None:
                return {"ok": False, "classification": "unavailable",
                        "detail": "setSubscription finalize POST "
                                  "failed (transport)",
                        "subscription_set": False,
                        "order_attempted": False}
            fin_parsed = _parse_set_subscription_response(
                fin.text or "")
            if fin_parsed["status"] == "success":
                return {"ok": True, "classification": "success",
                        "detail": "subscription set after challenge",
                        "subscription_set": True,
                        "order_attempted": False}
            if fin_parsed["status"] == "error":
                cls = _subscription_error_classification(
                    fin_parsed.get("error_code"))
                return {"ok": False, "classification": cls,
                        "detail": fin_parsed["detail"],
                        "subscription_set": False,
                        "order_attempted": False}
            return {"ok": False,
                    "classification": "challenge_failed",
                    "detail": fin_parsed["detail"],
                    "subscription_set": False,
                    "order_attempted": False}
        if parsed["status"] == "error":
            cls = _subscription_error_classification(
                parsed.get("error_code"))
            return {"ok": False, "classification": cls,
                    "detail": parsed["detail"],
                    "subscription_set": False,
                    "order_attempted": False}
        return {"ok": False,
                "classification": "subscription_failed",
                "detail": parsed["detail"], "subscription_set": False,
                "order_attempted": False}

    # -- order credentials (PIN / link) ----------------------------------
    async def fetch_order_credentials(self, order_id: str) -> dict:
        """Call the getCode Server Action on the order history page
        for one order. Returns {pin, redeem_link} (either may be
        None). Lines starting "1:[" are JSON arrays of
        {label, value, type}; type url / http-prefixed value =
        link; other non-date values = PIN/code parts."""
        out = {"pin": None, "redeem_link": None}
        if not order_id:
            return out
        headers = {
            "Next-Action": GETCODE_ACTION,
            "Content-Type": "text/plain;charset=UTF-8",
            "Accept": "text/x-component",
            "Referer": "https://rewards.bing.com/redeem/orderhistory",
            "Origin": "https://rewards.bing.com",
            "User-Agent": self._sapphire_ua(),
        }
        for attempt in range(2):
            try:
                resp = await self.client.post(
                    "https://rewards.bing.com/redeem/orderhistory",
                    content=json.dumps([order_id]).encode(),
                    headers=headers)
            except Exception:
                return out
            self._persist_cookies()
            if resp.status_code == 200 and resp.text \
                    and "1:[" in resp.text:
                parsed = _parse_getcode_response(resp.text)
                if parsed["pin"] or parsed["redeem_link"]:
                    return parsed
                return out
            if attempt == 0:
                # Session may need a re-sync; retry once.
                try:
                    r = await self.client.get(
                        "https://rewards.bing.com/auth/login"
                        "?redirectUrl=%2Fredeem%2Forderhistory")
                    await self._submit_auto_form_if_present(
                        r.text or "")
                except Exception:
                    pass
        return out

    async def fetch_latest_order_status(self) -> dict:
        """Latest order from the history page: {order_id, status,
        has_instructions, pin, redeem_link}. Never fakes data —
        missing fields stay None."""
        out = {"order_id": None, "status": None,
               "has_instructions": False, "pin": None,
               "redeem_link": None}
        resp = await self._get(REWARDS_ORDERS)
        if resp is None:
            return out
        parsed = _parse_latest_order(resp.text or "")
        out.update(parsed)
        if out["order_id"] and (out["has_instructions"]
                                or (out["status"] or "").lower()
                                in ("shipped", "completed")):
            creds = await self.fetch_order_credentials(out["order_id"])
            out["pin"] = creds["pin"]
            out["redeem_link"] = creds["redeem_link"]
        if out["order_id"] and not out["pin"] \
                and not out["redeem_link"]:
            # Fallback: static HTML around the order.
            fb = _parse_order_history(resp.text or "")
            out["pin"] = out["pin"] or fb.get("pin")
            out["redeem_link"] = (out["redeem_link"]
                                  or fb.get("redeem_link"))
        elif not out["order_id"]:
            # No structured order found — the page may still carry
            # a PIN / link in plain text (legacy history pages).
            fb = _parse_order_history(resp.text or "")
            out["pin"] = out["pin"] or fb.get("pin")
            out["redeem_link"] = (out["redeem_link"]
                                  or fb.get("redeem_link"))
        return out

    # -- order history / PIN ---------------------------------------------
    async def poll_order_history(self, max_attempts: int = 6,
                                 wait_s: float = 10.0,
                                 order_id: str | None = None) -> dict:
        """Poll the order history for the PIN / redeem link of one
        order (or the latest order when order_id is None). Returns
        {ok, status, pin, redeem_link, detail, order_id} with
        status success | pending_24h | failed. The PIN / link are
        returned to the caller (admin DM only) and must never be
        logged in full."""
        import asyncio as _aio
        last_detail = ""
        for _ in range(max_attempts):
            if order_id:
                creds = await self.fetch_order_credentials(order_id)
                if creds.get("pin") or creds.get("redeem_link"):
                    return {"ok": True, "status": "success",
                            "pin": creds.get("pin"),
                            "redeem_link": creds.get("redeem_link"),
                            "detail": "PIN / redeem link extracted "
                                      "via getCode",
                            "order_id": order_id}
                # Fallback: the history page may already list the
                # PIN / link for this order.
                latest = await self.fetch_latest_order_status()
                if latest.get("pin") or latest.get("redeem_link"):
                    return {"ok": True, "status": "success",
                            "pin": latest.get("pin"),
                            "redeem_link": latest.get("redeem_link"),
                            "detail": "PIN / redeem link extracted "
                                      "from order history",
                            "order_id": order_id}
                last_detail = "order placed, PIN not issued yet"
            else:
                latest = await self.fetch_latest_order_status()
                if latest.get("pin") or latest.get("redeem_link"):
                    return {"ok": True, "status": "success",
                            "pin": latest.get("pin"),
                            "redeem_link": latest.get("redeem_link"),
                            "detail": "PIN / redeem link extracted",
                            "order_id": latest.get("order_id")}
                if latest.get("order_id"):
                    last_detail = "order present, PIN not issued yet"
                else:
                    last_detail = "order not in history yet"
            await _aio.sleep(wait_s)
        return {"ok": False, "status": "pending_24h", "pin": None,
                "redeem_link": None, "order_id": order_id,
                "detail": last_detail + " — may take up to 24h"}


# ---------------------------------------------------------------- parsers
# All parsers are best-effort over the real pages. A field that
# cannot be parsed returns None — never a fabricated value. The
# TODO-verify-live notes say exactly which selector to confirm once
# a real account is supplied.

def _parse_panelflyout(body: str) -> dict:
    """Parse the Bing panelflyout getuserinfo JSON. Returns
    {balance, country, join_year, account_id, is_rewards_user,
    error} — all None/empty when the payload is not the expected
    shape (never faked)."""
    out = {"balance": None, "country": None, "join_year": None,
           "account_id": None, "is_rewards_user": False, "error": "",
           # Restriction signals (DEEPFIX 2003, live 2026-12-07):
           # `risk_rejected` is a persistent profile attribute that
           # is "True" on accounts whose whole order history is
           # RiskRejected and absent on accounts with Shipped
           # orders; `orders_*` counts come from userInfo.orders;
           # `lifetime_points_redeemed` from
           # flyoutResult.userStatus (0 on every account checked —
           # none of the three has ever completed a redemption).
           "risk_rejected": False, "orders_total": 0,
           "orders_risk_rejected": 0,
           "lifetime_points_redeemed": None}
    try:
        data = json.loads(body)
    except Exception:
        return out
    if not isinstance(data, dict):
        return out
    ui = data.get("userInfo") or {}
    if not isinstance(ui, dict):
        return out
    err_code = str(ui.get("errorCode", 0))
    err_msg = str(ui.get("errorMessage") or "")
    if err_code not in ("0", "None", ""):
        out["error"] = f"{err_code} {err_msg}".strip()
        return out
    out["is_rewards_user"] = bool(ui.get("isRewardsUser", False))
    try:
        out["balance"] = int(ui.get("balance", 0))
    except (TypeError, ValueError):
        out["balance"] = None
    prof = ui.get("profile") or {}
    attrs = prof.get("attributes") or {} if isinstance(prof, dict) else {}
    if isinstance(attrs, dict):
        if attrs.get("country"):
            out["country"] = str(attrs["country"]).strip().upper()
        if attrs.get("created") and len(str(attrs["created"])) >= 4:
            out["join_year"] = str(attrs["created"])[:4]
        if attrs.get("ruid"):
            out["account_id"] = str(attrs["ruid"]).strip()
        if str(attrs.get("risk_rejected", "")).lower() == "true":
            out["risk_rejected"] = True
    if not out["country"] and ui.get("rewardsCountry"):
        out["country"] = str(ui["rewardsCountry"]).strip().upper()
    if not out["account_id"]:
        if isinstance(prof, dict) and prof.get("ruid"):
            out["account_id"] = str(prof["ruid"]).strip()
        elif ui.get("ruid"):
            out["account_id"] = str(ui["ruid"]).strip()
    orders = ui.get("orders")
    if isinstance(orders, list):
        out["orders_total"] = len(orders)
        out["orders_risk_rejected"] = sum(
            1 for o in orders
            if isinstance(o, dict) and o.get("s") == "RiskRejected")
    fly = data.get("flyoutResult") or {}
    us = fly.get("userStatus") or {} if isinstance(fly, dict) else {}
    if isinstance(us, dict) and \
            us.get("lifetimePointsRedeemed") is not None:
        try:
            out["lifetime_points_redeemed"] = int(
                us["lifetimePointsRedeemed"])
        except (TypeError, ValueError):
            pass
    return out


def _parse_balance(text: str) -> int | None:
    for pat in (r'"balance"\s*:\s*(\d+)',
                r'"pointsBalance"\s*:\s*(\d+)',
                r'points["\']?\s*[:=]\s*(\d{2,})',
                r'(\d[\d,]{1,})\s*(?:points|pts)\b'):
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            try:
                return int(m.group(1).replace(",", ""))
            except ValueError:
                continue
    return None


def _parse_account_id(text: str) -> str | None:
    for pat in (r'"cid"\s*:\s*"([^"]+)"',
                r'[?&]cid=([A-Za-z0-9_-]+)',
                r'"accountId"\s*:\s*"([^"]+)"'):
        m = re.search(pat, text)
        if m:
            return m.group(1)
    return None


def _parse_join_year(text: str) -> int | None:
    # "member since 2019" / "joined 2019" on the rewards page.
    m = re.search(r"(?:member since|joined|since)\D{0,20}(20\d\d|19\d\d)",
                  text, re.IGNORECASE)
    return int(m.group(1)) if m else None


def _parse_country(text: str) -> str | None:
    for pat in (r'"country"\s*:\s*"([A-Z]{2})"',
                r'Country\s*</[^>]+>\s*([^<]{2,40})'):
        m = re.search(pat, text)
        if m:
            val = m.group(1).strip().upper()
            if len(val) == 2:
                return val
    return None


_CATALOG_BLACKLIST = (
    "sweepstake", "sweepstakes", "sweep", "raffle", "giveaway",
    "lottery", "draw", "win", "donate", "donation", "charity",
    "spende", "gewinnspiel", "lotterie", "don", "tirage au sort",
    "donación", "sorteo", "quay thưởng", "bốc thăm", "xổ số",
    "từ thiện", "quyên góp",
)


def _parse_catalog(text: str) -> list[dict]:
    """Parse reward entries from the redeem page (leaked Redeemer
    v1.0 §3.2). The shop is a Next.js app: items live in Flight
    data as JSON blocks {"id":"000...","title":"...","price":N,
    "href":"..."}. The body is UNESCAPED first, then the strict
    regex runs (id must start with 000 and the block must carry
    title + price + href). Sweepstakes/donations are filtered out
    and isDisabled items are marked out of stock. A plain-JSON
    fallback runs when the strict parse finds nothing; visible
    text is never parsed (it produced junk names)."""
    rewards: list[dict] = []
    un = (text or "").replace('\\"', '"')
    # 1) Strict Next.js Flight blocks.
    for m in re.finditer(
            r'(\{"id":\s*"000[^"]+"[^}]*"title":\s*"[^"]+"[^}]*'
            r'"price":\s*\d+[^}]*"href":\s*"[^"]+"[^}]*\})', un):
        block = m.group(1)
        clean = re.sub(r':"\$[^"]*"', ':null', block)
        try:
            d = json.loads(clean)
        except json.JSONDecodeError:
            continue
        item_id = d.get("id")
        title = str(d.get("title") or "").strip()
        if not item_id or not title:
            continue
        try:
            points = int(d.get("price", 0))
        except (TypeError, ValueError):
            continue
        href = str(d.get("href") or "").strip()
        disabled = bool(re.search(r'"isDisabled":\s*true', block, re.I)) \
            or bool(d.get("isDisabled", False))
        # Per-account eligibility, from the live page (DEEPFIX
        # 2003): the server marks each item "isEligible":false for
        # accounts it will refuse with 2003 E_INVALID_SKU, even
        # though the item is in stock. Absent -> None (unknown,
        # caller must not block on it).
        m_elig = re.search(r'"isEligible":\s*(true|false)', block)
        is_eligible = (m_elig.group(1) == "true") \
            if m_elig else None
        if "/donate" in href or "/win" in href:
            continue
        if any(kw in title.lower() for kw in _CATALOG_BLACKLIST):
            continue
        detail = ("https://rewards.bing.com" + href
                  if href.startswith("/")
                  else (href or None))
        rewards.append({
            "name": title,
            "fullTitle": str(d.get("fullTitle") or title),
            "points": points,
            "available": not disabled,
            "is_out_of_stock": disabled,
            "is_eligible": is_eligible,
            "detail_url": detail,
            "href": href,
            "group": d.get("group", ""),
            "sku": item_id,
            "id": item_id,
        })
    if rewards:
        return _dedup_rewards(rewards)
    # 2) Plain embedded JSON objects that look like a reward.
    for m in re.finditer(
            r"\{[^{}]*\"(?:title|name|rewardName)\"[^{}]*\}", un):
        try:
            obj = json.loads(m.group(0))
        except json.JSONDecodeError:
            continue
        name = (obj.get("title") or obj.get("name")
                or obj.get("rewardName") or "")
        points = (obj.get("points") or obj.get("cost")
                  or obj.get("price"))
        if name and isinstance(points, (int, float)):
            rewards.append({
                "name": str(name),
                "points": int(points),
                "available": bool(obj.get("available", True)
                                  and not obj.get("outOfStock")),
                "detail_url": obj.get("url") or obj.get("detailUrl"),
            })
    return _dedup_rewards(rewards)


def _dedup_rewards(rewards: list[dict]) -> list[dict]:
    seen, out = set(), []
    for r in rewards:
        key = (r["name"].lower(), r["points"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


def _error_code_classification(code: int | None) -> str:
    """Map a Server Action error code to a submit_order
    classification (leak §6). Codes 2011/2042/2045/2046 mean the
    order is in flight / under review — the caller must POLL the
    order history, never record a rejection cooldown."""
    if code in (2011, 2042, 2045, 2046):
        return "pending_review"
    if code == 2002:
        return "insufficient_balance"
    if code in (9, 2030, 2032, 2034):
        return "banned"
    if code == 18:
        return "expired"
    if code == 2037:
        return "turnstile_required"
    if code == 2038:
        # E_NO_CETO — the session had no captcha token object.
        # The CETO gate in submit_order exists to prevent this
        # from ever being reached; if it is reached, Microsoft
        # counted the attempt (live strikes prove it), so the
        # caller treats it like a rejection.
        return "ceto_missing"
    if code == 2031:
        return "geo_rejected"
    if code == 2008:
        return "sms_verification_required"
    if code == 2003:
        return "invalid_sku"
    if code == 2029:
        # E_DISABLED_SKU — the SKU is disabled for ordering; same
        # handling as invalid_sku (no retry, no rejection
        # cooldown: no order was created).
        return "invalid_sku"
    if code == 2049:
        return "redemptions_disabled"
    if code == 2033:
        return "risk_rejected"
    if code == 2056:
        return "out_of_stock"
    if code in (2013, 2055):
        return "annual_limit"
    if code == 2007:
        return "challenge_first"
    return "risk_rejected"


def _parse_place_order_response(body: str) -> dict:
    """Parse a placeOrder Server Action (Flight) response.
    Returns {status, order_id, qr_info, error_code, detail} with
    status: success | challenge | banned | error | risk |
    need_qr_paste. Order of checks mirrors the leaked tool:
    orderId first, then the sapphire challenge, then the error
    code map, then banned markers, then plain-text risk markers.
    Anything else is NEED_QR_PASTE (a browser / Turnstile is
    needed to generate the QR) — fail closed."""
    out = {"status": "need_qr_paste", "order_id": None,
           "qr_info": None, "error_code": None,
           "detail": "placeOrder returned no orderId and no "
                     "challenge — a browser / Turnstile is likely "
                     "required to generate the QR (NEED_QR_PASTE)"}
    if not body:
        out["detail"] = "empty placeOrder response"
        return out
    m = re.search(r'"orderId":\s*"([^"$]+)"', body)
    if m and m.group(1):
        out.update({"status": "success",
                    "order_id": m.group(1).strip(),
                    "detail": "orderId in placeOrder response"})
        return out
    if "sapphireCaptchaDetails" in body and \
            '"sapphireCaptchaDetails":"$undefined"' not in body:
        m_red = re.search(r'"redirectUrl":\s*"([^"]+)"', body)
        qr_info = sap.parse_qr_url(
            m_red.group(1)) if m_red else None
        if qr_info:
            out.update({"status": "challenge", "qr_info": qr_info,
                        "detail": "sapphire QR challenge issued"})
            return out
        out["detail"] = ("sapphire challenge present but the "
                         "redirect URL could not be parsed "
                         "(NEED_QR_PASTE)")
        return out
    m_code = re.search(r'"code":\s*(\d+)', body)
    if m_code:
        try:
            code = int(m_code.group(1))
        except ValueError:
            code = None
        if code is not None and code != 0:
            desc = REWARDS_ERROR_MAP.get(
                code, f"Undefined error ({code})")
            out.update({"status": "error", "error_code": code,
                        "detail": f"Microsoft error [Code {code}: "
                                  f"{desc}]"})
            return out
        if code == 0:
            out.update({"status": "success", "order_id": None,
                        "detail": '"code":0 in placeOrder response'})
            return out
    low = body.lower()
    if "e_bot_reject" in low or "e_user_quarantined" in low:
        out.update({"status": "banned",
                    "detail": "account flagged or suspended by "
                              "Microsoft during redemption"})
        return out
    if any(marker in low for marker in _ORDER_RISK_MARKERS):
        out.update({"status": "risk",
                    "detail": "order risk-rejected by Microsoft"})
        return out
    # NOTE: no "suspended"/"banned" substring check here — the leak
    # warns Next.js bundles embed those error templates on every
    # page, so a substring proves nothing. Only the Server Action
    # "code" field (9 / E_BOT_REJECT / E_USER_QUARANTINED, checked
    # above) is authoritative for a ban.
    return out


def _subscription_error_classification(code: int | None) -> str:
    """Map a setSubscription Server Action error code to a
    set_subscription classification. The subscription error
    family is distinct from placeOrder's: 9005/9006 are the
    subscription risk codes, 2008 means SMS verification (the
    owner must do it), and 2007 means a QR challenge was issued
    (handled internally when its details are present)."""
    if code == 2007:
        return "challenge_first"
    if code == 2008:
        return "sms_verification_required"
    if code in (2003, 2029):
        return "invalid_sku"
    if code == 2049:
        return "redemptions_disabled"
    if code in (9, 2030, 2032, 2034):
        return "banned"
    if code == 18:
        return "expired"
    if code == 2037:
        return "turnstile_required"
    if code == 2038:
        return "ceto_missing"
    if code == 2031:
        return "geo_rejected"
    if code in (2013, 2055):
        return "annual_limit"
    if code == 2056:
        return "out_of_stock"
    if code == 2042:
        return "risk_review"
    if code in (9005, 9006):
        return "subscription_risk"
    return "subscription_failed"


def _parse_set_subscription_response(body: str) -> dict:
    """Parse a setSubscription Server Action (Flight) response.
    Returns {status, qr_info, error_code, detail} with status:
    success | challenge | error | unknown. The client maps
    code Success (0) or E_RISK_APPROVED (2046) to done, and
    E_CHALLENGE_FIRST (2007) to the QR challenge state (the
    sapphireCaptchaDetails carry the TOTP secret); E_SOLVE_FIRST
    (2008) means SMS phone verification is required."""
    out = {"status": "unknown", "qr_info": None, "error_code": None,
           "detail": "setSubscription returned an unrecognized "
                     "response"}
    if not body:
        out["detail"] = "empty setSubscription response"
        return out
    if "sapphireCaptchaDetails" in body and \
            '"sapphireCaptchaDetails":"$undefined"' not in body:
        m_red = re.search(r'"redirectUrl":\s*"([^"]+)"', body)
        qr_info = sap.parse_qr_url(
            m_red.group(1)) if m_red else None
        if qr_info:
            out.update({"status": "challenge", "qr_info": qr_info,
                        "detail": "sapphire QR challenge issued"})
            return out
        out["detail"] = ("sapphire challenge present but the "
                         "redirect URL could not be parsed")
        return out
    m_code = re.search(r'"code":\s*(\d+)', body)
    if m_code:
        try:
            code = int(m_code.group(1))
        except ValueError:
            code = None
        if code is not None:
            if code == 0 or code == 2046:
                out.update({"status": "success",
                            "detail": "subscription set (code 0 / "
                                      "E_RISK_APPROVED)"})
                return out
            desc = REWARDS_ERROR_MAP.get(
                code, f"Undefined error ({code})")
            out.update({"status": "error", "error_code": code,
                        "detail": f"Microsoft error [Code {code}: "
                                  f"{desc}]"})
            return out
    if "Success" in body:
        out.update({"status": "success",
                    "detail": "Success in setSubscription response"})
        return out
    return out


def _parse_getcode_response(body: str) -> dict:
    """Parse a getCode Server Action response. Lines starting
    "1:[" are JSON arrays of {label, value, type}; type url /
    http-prefixed value = link; other non-date values = PIN/code
    parts. Returns {pin, redeem_link} (either may be None)."""
    out = {"pin": None, "redeem_link": None}
    for line in (body or "").splitlines():
        line = line.strip()
        if not line.startswith("1:["):
            continue
        try:
            arr = json.loads(line[2:])
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(arr, list):
            continue
        parts = []
        for item in arr:
            if not isinstance(item, dict):
                continue
            val = str(item.get("value") or "").strip()
            typ = str(item.get("type") or "").strip().lower()
            lbl = str(item.get("label") or "").strip()
            if not val:
                continue
            if val.startswith("http") or typ == "url":
                out["redeem_link"] = val
            elif typ != "date" and not re.match(
                    r"^\d{4}-\d{2}-\d{2}T", val):
                if lbl and lbl.lower() not in (
                        "code", "pin", "mã", "mã pin"):
                    parts.append(f"{lbl}: {val}")
                else:
                    parts.append(val)
        if parts:
            out["pin"] = " | ".join(parts)
        break
    return out


def _parse_latest_order(text: str) -> dict:
    """Parse the order history page for the latest order:
    {order_id, status, has_instructions}. Never fakes data."""
    out = {"order_id": None, "status": None,
           "has_instructions": False}
    un = (text or "").replace('\\"', '"')
    matches = re.findall(
        r'"orderId":\s*"([a-f0-9\-]{8,})"[^}]*"status":\s*"([^"]+)"',
        un)
    if not matches:
        ids = re.findall(r"Order\s+no\.\s+([a-f0-9\-]{8,})", un,
                         re.I)
        if ids:
            matches = [(tid, "Pending") for tid in ids]
    if not matches:
        return out
    order_id, status = matches[0]
    out["order_id"] = order_id
    out["status"] = status
    pos = un.find(order_id)
    if pos != -1:
        snippet = un[max(0, pos - 400): min(len(un), pos + 400)]
        out["has_instructions"] = \
            '"hasRedeemInstructions":true' in snippet
    return out


def _parse_order_history(text: str) -> dict:
    """Parse the order history page for the latest order + its PIN /
    redeem link. Returns {order_present, pin, redeem_link}."""
    out = {"order_present": False, "pin": None, "redeem_link": None}
    low = text.lower()
    if "order" not in low:
        return out
    out["order_present"] = True
    m = re.search(r"https?://[^\s\"'<>]*redeem[^\s\"'<>]*",
                  text, re.IGNORECASE)
    if m:
        out["redeem_link"] = m.group(0)
    m = re.search(r"\bPIN\b[^0-9A-Za-z]{0,20}([A-Z0-9-]{6,32})", text)
    if m:
        out["pin"] = m.group(1)
    return out
