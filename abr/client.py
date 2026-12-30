"""Read-only Atlas Admin API v2 client.

Safety guarantees:
  * The only non-GET request ever sent is the OAuth client-credentials token exchange.
  * Any attempt to issue another method raises ReadOnlyViolation before touching the network.
  * The bearer token and client secret never appear in results, errors or logs.
"""
import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from .config import Config

DEFAULT_VERSION = "2024-08-05"
# Tried in order when the server answers 406 for the requested version.
FALLBACK_VERSIONS = ("2024-08-05", "2025-03-12", "2023-02-01", "2023-01-01")
USER_AGENT = "assume-breach-readiness/0.1"


class ReadOnlyViolation(Exception):
    pass


class AuthError(Exception):
    pass


@dataclass
class Response:
    status: int
    body: Any
    version: Optional[str] = None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def error_code(self) -> Optional[str]:
        if self.ok or not isinstance(self.body, dict):
            return None
        return self.body.get("errorCode") or self.body.get("error")


# transport(method, url, headers, data) -> (status, headers, raw_body)
Transport = Callable[[str, str, Dict[str, str], Optional[bytes]], Tuple[int, Dict[str, str], bytes]]


def urllib_transport(method: str, url: str, headers: Dict[str, str], data: Optional[bytes]):
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read()


class AtlasClient:
    TOKEN_PATH = "/api/oauth/token"
    API_PREFIX = "/api/atlas/v2"

    def __init__(self, config: Config, transport: Transport = urllib_transport,
                 max_retries: int = 5, sleep: Callable[[float], None] = time.sleep):
        self._config = config
        self._transport = transport
        self._max_retries = max_retries
        self._sleep = sleep
        self._token: Optional[str] = None
        self._token_expiry = 0.0
        self.request_count = 0

    # -- auth ---------------------------------------------------------------
    def _authenticate(self) -> None:
        creds = f"{self._config.client_id}:{self._config.client_secret}".encode()
        headers = {
            "Authorization": "Basic " + base64.b64encode(creds).decode(),
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        data = urllib.parse.urlencode({"grant_type": "client_credentials"}).encode()
        status, _, raw = self._transport("POST", self._config.base_url + self.TOKEN_PATH, headers, data)
        self.request_count += 1
        body = _decode(raw)
        if status != 200 or not isinstance(body, dict) or "access_token" not in body:
            detail = body.get("error_description") or body.get("error") if isinstance(body, dict) else None
            raise AuthError(f"OAuth token request failed: HTTP {status} {detail or ''}".strip())
        self._token = body["access_token"]
        self._token_expiry = time.time() + int(body.get("expires_in", 3600)) - 120

    def _bearer(self) -> str:
        if not self._token or time.time() >= self._token_expiry:
            self._authenticate()
        return self._token  # type: ignore[return-value]

    # -- requests -----------------------------------------------------------
    def request(self, method: str, path: str, params: Optional[Dict[str, Any]] = None,
                version: Optional[str] = None) -> Response:
        if method.upper() != "GET":
            raise ReadOnlyViolation(f"refusing {method} {path}: scanner is read-only")
        return self.get(path, params=params, version=version)

    def get(self, path: str, params: Optional[Dict[str, Any]] = None,
            version: Optional[str] = None) -> Response:
        versions = [version] if version else list(FALLBACK_VERSIONS)
        resp = Response(0, None)
        for v in versions:
            resp = self._get_once(path, params, v)
            if resp.status != 406:
                return resp
        return resp

    def _get_once(self, path: str, params: Optional[Dict[str, Any]], version: str) -> Response:
        url = self._config.base_url + self.API_PREFIX + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        attempt = 0
        refreshed = False
        while True:
            headers = {
                "Authorization": "Bearer " + self._bearer(),
                "Accept": f"application/vnd.atlas.{version}+json",
                "User-Agent": USER_AGENT,
            }
            status, resp_headers, raw = self._transport("GET", url, headers, None)
            self.request_count += 1
            if status == 401 and not refreshed and _is_expired_token(raw):
                self._token = None
                refreshed = True
                continue
            if (status == 429 or status >= 500) and attempt < self._max_retries:
                retry_after = _retry_after(resp_headers)
                self._sleep(retry_after if retry_after is not None else min(2 ** attempt, 30))
                attempt += 1
                continue
            return Response(status, _decode(raw), version)

    def get_all(self, path: str, params: Optional[Dict[str, Any]] = None,
                version: Optional[str] = None, page_size: int = 500,
                max_items: Optional[int] = None) -> Response:
        """Follow Atlas pageNum/itemsPerPage paging; returns a Response whose body is
        {"results": [...], "totalCount": n} (or the raw body for non-paged resources)."""
        params = dict(params or {})
        params.setdefault("itemsPerPage", page_size)
        page = 1
        items: List[Any] = []
        first: Optional[Response] = None
        while True:
            params["pageNum"] = page
            resp = self.get(path, params=params, version=version)
            if first is None:
                first = resp
            if not resp.ok or not isinstance(resp.body, dict) or "results" not in resp.body:
                return resp if page == 1 else Response(resp.status, {"results": items, "partial": True,
                                                                       "error": resp.body}, resp.version)
            batch = resp.body.get("results") or []
            items.extend(batch)
            total = resp.body.get("totalCount")
            done = (not batch or len(batch) < params["itemsPerPage"]
                    or (total is not None and len(items) >= total)
                    or (max_items is not None and len(items) >= max_items))
            if done:
                body = {"results": items[:max_items] if max_items else items,
                        "totalCount": total if total is not None else len(items)}
                return Response(first.status, body, first.version)
            page += 1


def _decode(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return {"raw": raw[:500].decode("utf-8", "replace")}


def _is_expired_token(raw: bytes) -> bool:
    body = _decode(raw)
    text = json.dumps(body).lower() if body else ""
    return "expired" in text or "invalid_token" in text


def _retry_after(headers: Dict[str, str]) -> Optional[float]:
    for key, value in headers.items():
        if key.lower() == "retry-after":
            try:
                return float(value)
            except ValueError:
                return None
    return None
