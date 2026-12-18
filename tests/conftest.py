import base64
import json

import pytest


def make_jwt(claims: dict) -> str:
    """Build an unsigned, JWT-shaped string at runtime (no token literals in the repo)."""
    def b64(d: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64(claims)}.{'s' * 43}"


@pytest.fixture
def jwt():
    return make_jwt
