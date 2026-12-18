"""Helpers for testing identity provider integrations.

Usage guide:

1. Create a fake provider with the test ``aioclient_mock`` fixture.
2. Return an ``IdentityProvider`` spec from the integration platform.
3. Add and load a ``MockConfigEntry`` for the integration.
4. Call ``async_link`` to link an existing Home Assistant user.
5. Call ``async_sign_in`` to drive the real browser sign-in flow.

The helpers exercise the actual Home Assistant auth HTTP endpoints and the
audited OIDC engine; integrations only need to provide their spec.
"""

from functools import cache
import json
import time
from typing import Any
from unittest.mock import patch

from aiohttp.test_utils import TestClient
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
from jwt.algorithms import RSAAlgorithm
from pytest_homeassistant.common import CLIENT_ID, CLIENT_REDIRECT_URI
from pytest_homeassistant.test_util.aiohttp import (
    AiohttpClientMocker,
    AiohttpClientMockResponse,
)
from yarl import URL

from homeassistant.components.auth.identity_providers import LOGIN_CALLBACK_PATH

KEY_ID = "test-key"
SUBJECT = "user-1234"


@cache
def signing_key() -> rsa.RSAPrivateKey:
    """Return the key the fake provider signs ID tokens with."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwk(**overrides: Any) -> dict[str, Any]:
    """Return the public signing key as a JWK, leaving out members set to None."""
    key = json.loads(RSAAlgorithm.to_jwk(signing_key().public_key()))
    key |= {"kid": KEY_ID, "alg": "RS256", "use": "sig"} | overrides
    return {name: value for name, value in key.items() if value is not None}


def discovery_document(base_url: str, **overrides: Any) -> dict[str, Any]:
    """Return the discovery document of a provider at this URL."""
    return {
        "issuer": base_url,
        "authorization_endpoint": f"{base_url}/authorize",
        "token_endpoint": f"{base_url}/token",
        "jwks_uri": f"{base_url}/jwks",
        "id_token_signing_alg_values_supported": ["RS256"],
    } | overrides


def make_id_token(
    issuer: str,
    client_id: str,
    *,
    key: rsa.RSAPrivateKey | None = None,
    algorithm: str = "RS256",
    **claims: Any,
) -> str:
    """Return a signed ID token, leaving out claims set to None."""
    now = int(time.time())
    token_claims: dict[str, Any] = {
        "iss": issuer,
        "sub": SUBJECT,
        "aud": client_id,
        "exp": now + 3600,
        "iat": now,
        "preferred_username": "alice",
        "name": "Alice",
    } | claims
    return jwt.encode(
        {name: value for name, value in token_claims.items() if value is not None},
        key or signing_key(),
        algorithm=algorithm,
        headers={"kid": KEY_ID},
    )


class FakeOpenIDProvider:
    """Fake OpenID Provider that serves discovery, JWKS and token responses."""

    def __init__(
        self,
        aioclient_mock: AiohttpClientMocker,
        issuer: str,
        *,
        client_id: str = CLIENT_ID,
    ) -> None:
        """Initialize the provider and register HTTP mocks."""
        self.issuer = issuer
        self.client_id = client_id
        self._next_claims: dict[str, Any] = {}
        aioclient_mock.get(
            f"{issuer}/.well-known/openid-configuration",
            json=discovery_document(issuer),
        )
        aioclient_mock.get(f"{issuer}/jwks", json={"keys": [jwk()]})
        aioclient_mock.post(f"{issuer}/token", side_effect=self._async_token)

    def set_next_token(self, *, nonce: str, **claims: Any) -> None:
        """Set the ID token claims returned by the next token request."""
        self._next_claims = {"nonce": nonce, **claims}

    async def _async_token(
        self, method: str, url: URL, data: Any
    ) -> AiohttpClientMockResponse:
        """Return the queued token response."""
        claims, self._next_claims = self._next_claims, {}
        return AiohttpClientMockResponse(
            method=method,
            url=url,
            json={
                "access_token": "idp-access-token",
                "id_token": make_id_token(self.issuer, self.client_id, **claims),
                "refresh_token": "idp-refresh-token",
                "token_type": "Bearer",
            },
        )


async def _start_flow(
    client: TestClient, idp_id: str, *, access_token: str | None
) -> tuple[str, str]:
    """Start a login or link flow and return state and nonce."""
    payload = {
        "client_id": CLIENT_ID,
        "handler": ["oidc", idp_id],
        "redirect_uri": CLIENT_REDIRECT_URI,
    }
    headers = None
    if access_token is not None:
        payload["type"] = "link_user"
        headers = {"authorization": "Bearer " + access_token}
    with patch(
        "homeassistant.components.auth.identity_providers.get_url",
        return_value="https://ha.example.com",
    ):
        resp = await client.post("/auth/login_flow", json=payload, headers=headers)
    assert resp.status == 200
    step = await resp.json()
    assert step["type"] == "external"
    query = URL(step["url"]).query
    return query["state"], query["nonce"]


async def _finish_flow(client: TestClient, state: str) -> dict[str, Any]:
    """Complete the browser callback and finish the flow."""
    resp = await client.get(
        f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}",
        allow_redirects=False,
    )
    assert resp.status == 302
    flow_id = URL(resp.headers["location"]).query["flow_id"]
    resp = await client.post(
        f"/auth/login_flow/{flow_id}", json={"client_id": CLIENT_ID}
    )
    assert resp.status == 200
    return await resp.json()


async def async_sign_in(
    client: TestClient,
    idp_id: str,
    fake: FakeOpenIDProvider,
    **claims: Any,
) -> dict[str, Any]:
    """Drive a real identity provider sign-in flow and return the final flow JSON."""
    state, nonce = await _start_flow(client, idp_id, access_token=None)
    fake.set_next_token(nonce=nonce, **claims)
    return await _finish_flow(client, state)


async def async_link(
    client: TestClient,
    idp_id: str,
    fake: FakeOpenIDProvider,
    access_token: str,
    **claims: Any,
) -> dict[str, Any]:
    """Drive a real identity provider link flow and return the link response JSON."""
    state, nonce = await _start_flow(client, idp_id, access_token=access_token)
    fake.set_next_token(nonce=nonce, **claims)
    step = await _finish_flow(client, state)
    resp = await client.post(
        "/auth/link_user",
        json={"client_id": CLIENT_ID, "code": step["result"]},
        headers={"authorization": "Bearer " + access_token},
    )
    assert resp.status == 200
    return await resp.json()
