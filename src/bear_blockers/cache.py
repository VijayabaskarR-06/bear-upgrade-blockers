from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import httpx

TRANSIENT_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
CACHEABLE_STATUS_CODES = frozenset({200, 404})


@dataclass(frozen=True)
class FetchResult:
    status_code: int
    data: Any
    from_cache: bool = False


class SqliteCache:
    """Persistent HTTP response cache storing only 200 and verified 404 responses."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS http_cache (
                cache_key TEXT PRIMARY KEY,
                status_code INTEGER NOT NULL,
                body TEXT NOT NULL,
                fetched_at TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def get(self, key: str) -> FetchResult | None:
        row = self._conn.execute(
            "SELECT status_code, body FROM http_cache WHERE cache_key = ?",
            (key,),
        ).fetchone()
        if row is None:
            return None
        status_code, body = row
        if status_code not in CACHEABLE_STATUS_CODES:
            return None
        data = json.loads(body) if body else None
        return FetchResult(status_code=status_code, data=data, from_cache=True)

    def set(self, key: str, status_code: int, data: Any) -> bool:
        if status_code not in CACHEABLE_STATUS_CODES:
            return False
        body = json.dumps(data, sort_keys=True) if data is not None else ""
        fetched_at = datetime.now(timezone.utc).isoformat()
        self._conn.execute(
            """
            INSERT OR REPLACE INTO http_cache (cache_key, status_code, body, fetched_at)
            VALUES (?, ?, ?, ?)
            """,
            (key, status_code, body, fetched_at),
        )
        self._conn.commit()
        return True

    def count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM http_cache").fetchone()
        return int(row[0]) if row else 0

    def close(self) -> None:
        self._conn.close()


def _make_cache_key(method: str, url: str, payload: Any = None) -> str:
    if payload is None:
        return f"{method.upper()}:{url}"
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    return f"{method.upper()}:{url}:{digest}"


def _parse_retry_after(header_value: str | None) -> float | None:
    if not header_value:
        return None
    header_value = header_value.strip()
    try:
        return max(0.0, float(header_value))
    except ValueError:
        pass
    try:
        retry_dt = parsedate_to_datetime(header_value)
        if retry_dt.tzinfo is None:
            retry_dt = retry_dt.replace(tzinfo=timezone.utc)
        delta = (retry_dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, delta)
    except (TypeError, ValueError):
        return None


class CachedHttpClient:
    """HTTP client with SQLite caching and Retry-After exponential backoff."""

    def __init__(
        self,
        cache: SqliteCache | None = None,
        client: httpx.Client | None = None,
        max_retries: int = 4,
        base_delay: float = 0.5,
        max_delay: float = 30.0,
        timeout: float = 25.0,
    ) -> None:
        self.cache = cache
        self._owns_client = client is None
        self._client = client or httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "bear-upgrade-blockers/0.1.0 (OpenSSF BEAR pilot)"},
        )
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.max_delay = max_delay

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def get_json(self, url: str, use_cache: bool = True) -> FetchResult:
        return self._request_json("GET", url, payload=None, use_cache=use_cache)

    def post_json(self, url: str, payload: Any, use_cache: bool = True) -> FetchResult:
        return self._request_json("POST", url, payload=payload, use_cache=use_cache)

    def _request_json(
        self,
        method: str,
        url: str,
        payload: Any = None,
        use_cache: bool = True,
    ) -> FetchResult:
        cache_key = _make_cache_key(method, url, payload)
        if use_cache and self.cache is not None:
            cached = self.cache.get(cache_key)
            if cached is not None:
                return cached

        last_exc: Exception | None = None
        last_status: int | None = None

        for attempt in range(self.max_retries + 1):
            try:
                if method == "GET":
                    response = self._client.get(url)
                else:
                    response = self._client.post(url, json=payload)
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    time.sleep(min(self.max_delay, self.base_delay * (2**attempt)))
                    continue
                raise

            status = response.status_code
            last_status = status

            if status in TRANSIENT_STATUS_CODES:
                if attempt < self.max_retries:
                    retry_after = _parse_retry_after(response.headers.get("Retry-After"))
                    delay = (
                        min(self.max_delay, retry_after)
                        if retry_after is not None
                        else min(self.max_delay, self.base_delay * (2**attempt))
                    )
                    time.sleep(delay)
                    continue
                return FetchResult(status_code=status, data=None, from_cache=False)

            if status == 200:
                data = response.json()
                if use_cache and self.cache is not None:
                    self.cache.set(cache_key, 200, data)
                return FetchResult(status_code=200, data=data, from_cache=False)

            if status == 404:
                if use_cache and self.cache is not None:
                    self.cache.set(cache_key, 404, None)
                return FetchResult(status_code=404, data=None, from_cache=False)

            return FetchResult(status_code=status, data=None, from_cache=False)

        if last_exc is not None:
            raise last_exc
        return FetchResult(status_code=last_status or 0, data=None, from_cache=False)
