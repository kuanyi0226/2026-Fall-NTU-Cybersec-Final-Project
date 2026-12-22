"""Safety layer. Every request RLSentry sends goes through SafeClient.

Guarantees:
* Authorization gate: only hosts the operator explicitly allowed (localhost
  is allowed by default) can be contacted at all, over HTTP or Postgres.
* Read-only mode (audit profile): anything other than GET/HEAD/OPTIONS is
  refused before it leaves the machine. The single exception is the password
  sign-in endpoint, which only issues a token for the operator's own test
  account and does not touch application data.
* Rate limiting.
* Secrets never reach logs or reports: keys and tokens are masked.
"""

from __future__ import annotations

import base64
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx
import psycopg
from psycopg.conninfo import conninfo_to_dict

READ_METHODS = {"GET", "HEAD", "OPTIONS"}
TOKEN_PATH = "/auth/v1/token"  # noqa: S105 - a URL path, not a secret
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
NEW_KEY_RE = re.compile(r"sb_(?:publishable|secret)_[A-Za-z0-9_-]{8,}")


class SafetyError(RuntimeError):
    """Raised when a request would break the safety rules."""


def jwt_claims(token: str) -> dict[str, Any]:
    """Decode a JWT payload without verifying it (we only need the claims)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError):
        return {}


def mask(value: str) -> str:
    """Mask one secret, keeping just enough to tell keys apart."""
    if not value:
        return value
    if value.startswith("eyJ"):
        role = jwt_claims(value).get("role", "?")
        return f"eyJ…{value[-4:]} (JWT role={role}, masked)"
    if value.startswith("sb_"):
        kind = value.split("_")[1] if value.count("_") >= 2 else "key"
        return f"sb_{kind}_…{value[-4:]} (masked)"
    if len(value) <= 8:
        return "****"
    return f"{value[:2]}…{value[-2:]} (masked)"


def mask_text(text: str) -> str:
    """Mask every JWT or Supabase API key that appears inside free text."""
    text = JWT_RE.sub(lambda m: mask(m.group(0)), text)
    return NEW_KEY_RE.sub(lambda m: mask(m.group(0)), text)


@dataclass
class RequestRecord:
    method: str
    path: str
    status: int
    role: str


@dataclass
class SafetyPolicy:
    read_only: bool = True
    allowed_hosts: set[str] = field(default_factory=set)
    rate_per_sec: float = 10.0
    timeout_s: float = 15.0


class SafeClient:
    def __init__(self, policy: SafetyPolicy):
        self.policy = policy
        self._client = httpx.Client(timeout=policy.timeout_s, follow_redirects=False)
        self._lock = threading.Lock()
        self._next_slot = 0.0
        self.log: list[RequestRecord] = []

    # ------------------------------------------------------------------ gates
    def check_host(self, url: str) -> None:
        host = (urlsplit(url).hostname or "").lower()
        if host in LOCAL_HOSTS or host in self.policy.allowed_hosts:
            return
        raise SafetyError(
            f"Refusing to contact {host!r}: not authorized. Scan only systems you own, "
            f"and pass --allow-host {host} to confirm you are authorized to test it."
        )

    def check_db_url(self, db_url: str) -> None:
        """The same gate for the Postgres connection used by dev / ci."""
        try:
            info = conninfo_to_dict(db_url)
        except psycopg.Error:
            raise SafetyError("RLSENTRY_DB_URL is not a valid Postgres connection string") from None
        if info.get("service") or os.environ.get("PGSERVICE"):
            raise SafetyError("Refusing a Postgres 'service' connection: name the host in RLSENTRY_DB_URL instead")
        hosts: list[str] = []
        for key, env in (("host", "PGHOST"), ("hostaddr", "PGHOSTADDR")):
            hosts += str(info.get(key) or os.environ.get(env) or "").split(",")
        for host in (h.strip().lower() for h in hosts):
            if not host or host.startswith(("/", "@")):
                continue  # default or explicit unix socket: this machine
            if host not in LOCAL_HOSTS and host not in self.policy.allowed_hosts:
                raise SafetyError(
                    f"Refusing to connect to database host {host!r}: not authorized. dev / ci write test rows, "
                    f"so point them at a local or staging database, and pass --allow-host {host} to confirm.")

    def check_method(self, method: str, url: str) -> None:
        if not self.policy.read_only or method.upper() in READ_METHODS:
            return
        if method.upper() == "POST" and urlsplit(url).path == TOKEN_PATH:
            return
        raise SafetyError(f"read-only profile: {method} {urlsplit(url).path} blocked before sending")

    def _throttle(self) -> None:
        if self.policy.rate_per_sec <= 0:
            return
        gap = 1.0 / self.policy.rate_per_sec
        with self._lock:
            now = time.monotonic()
            wait = self._next_slot - now
            self._next_slot = max(now, self._next_slot) + gap
        if wait > 0:
            time.sleep(wait)

    # --------------------------------------------------------------- request
    def request(self, method: str, url: str, *, role: str = "-", **kw: Any) -> httpx.Response:
        self.check_host(url)
        self.check_method(method, url)
        self._throttle()
        resp = self._client.request(method, url, **kw)
        self.log.append(RequestRecord(method.upper(), urlsplit(url).path, resp.status_code, role))
        return resp

    def get(self, url: str, **kw: Any) -> httpx.Response:
        return self.request("GET", url, **kw)

    def close(self) -> None:
        self._client.close()

    # ----------------------------------------------------------------- stats
    def stats(self) -> dict[str, Any]:
        writes = [r for r in self.log if r.method not in READ_METHODS and r.path != TOKEN_PATH]
        data_writes = [r for r in writes if r.path.startswith("/rest/")]
        return {
            "requests": len(self.log),
            "write_requests": len(writes),
            "data_write_requests": len(data_writes),
            "by_method": {m: sum(1 for r in self.log if r.method == m) for m in sorted({r.method for r in self.log})},
        }
