"""Test identities: anon, user A (attacker) and user B (victim)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .safety import SafeClient, jwt_claims


@dataclass
class Identity:
    name: str                 # "anon" | "user_a" | "user_b"
    token: str | None = field(default=None, repr=False)
    user_id: str | None = None
    email: str | None = None
    password: str | None = field(default=None, repr=False)


class AuthError(RuntimeError):
    pass


def sign_in(client: SafeClient, api_url: str, key: str, name: str, email: str, password: str) -> Identity:
    r = client.request(
        "POST", f"{api_url}/auth/v1/token?grant_type=password",
        headers={"apikey": key, "Content-Type": "application/json"},
        json={"email": email, "password": password}, role=name,
    )
    if r.status_code != 200:
        raise AuthError(f"sign-in for {name} ({email}) failed with HTTP {r.status_code}")
    token = r.json()["access_token"]
    return Identity(name=name, token=token, user_id=jwt_claims(token).get("sub"), email=email, password=password)


def set_user_metadata(client: SafeClient, api_url: str, key: str, ident: Identity, data: dict[str, Any]) -> None:
    """Change the caller's own user_metadata, exactly as any signed-in user can."""
    r = client.request(
        "PUT", f"{api_url}/auth/v1/user",
        headers={"apikey": key, "Authorization": f"Bearer {ident.token}", "Content-Type": "application/json"},
        json={"data": data}, role=ident.name,
    )
    if r.status_code != 200:
        raise AuthError(f"metadata update for {ident.name} failed with HTTP {r.status_code}")


def refresh(client: SafeClient, api_url: str, key: str, ident: Identity) -> Identity:
    """Sign in again so the new JWT carries the latest metadata."""
    assert ident.email and ident.password
    return sign_in(client, api_url, key, ident.name, ident.email, ident.password)
