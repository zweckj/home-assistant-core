"""Helpers for testing identity provider integrations.

Usage guide:

1. Create a fake provider with the test ``aioclient_mock`` fixture.
2. Return an ``IdentityProvider`` spec from the integration platform.
3. Add and load a ``MockConfigEntry`` for the integration.
4. Call ``async_link`` to link an existing Home Assistant user.
5. Call ``async_sign_in`` to drive the real browser sign-in flow.

The helpers exercise the actual Home Assistant auth HTTP endpoints and the
audited OIDC/OAuth2 engine; integrations only need to provide their spec.
"""

from collections.abc import Mapping
from dataclasses import dataclass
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

from homeassistant.auth.providers.oidc import IdentityProvider, ProtocolSpec
from homeassistant.auth.providers.oidc.client import (
    OAuth2IdentityClient,
    async_bearer_get,
)
from homeassistant.components.auth.identity_providers import LOGIN_CALLBACK_PATH
from homeassistant.core import HomeAssistant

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
        "userinfo_endpoint": f"{base_url}/userinfo",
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
        discovery_url: str | None = None,
        **endpoints: str,
    ) -> None:
        """Initialize the provider and register HTTP mocks.

        Endpoints, such as token_endpoint, override where the discovery document
        points, for providers whose URLs are not below their issuer.
        """
        self.issuer = issuer
        self.client_id = client_id
        self._next_claims: dict[str, Any] = {}
        document = discovery_document(issuer, **endpoints)
        aioclient_mock.get(
            discovery_url or f"{issuer}/.well-known/openid-configuration",
            json=document,
        )
        aioclient_mock.get(document["jwks_uri"], json={"keys": [jwk()]})
        aioclient_mock.post(document["token_endpoint"], side_effect=self._async_token)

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


PROFILE_ISSUER = "https://api.profile.example.com"
PROFILE_AUTHORIZE_URL = "https://profile.example.com/authorize"
PROFILE_TOKEN_URL = "https://profile.example.com/token"
PROFILE_URL = "https://api.profile.example.com/user"


class ProfileClient(OAuth2IdentityClient):
    """OAuth2 client that reads the account from a profile endpoint."""

    async def async_fetch_identity(self, access_token: str) -> tuple[str, str | None]:
        """Return the subject and account name from the profile."""
        body = await async_bearer_get(
            self.hass,
            PROFILE_URL,
            access_token,
            endpoint="profile",
            fetching="the profile",
            headers={"X-Api-Version": "1"},
        )
        return str(body["id"]), body.get("login")


@dataclass(frozen=True, slots=True, kw_only=True)
class ProfileProtocol(ProtocolSpec):
    """Protocol of an identity provider without OpenID Connect."""

    protocol_name = "test_profile"
    scopes: tuple[str, ...] = ()

    def create_client(
        self, hass: HomeAssistant, spec: IdentityProvider
    ) -> ProfileClient:
        """Return the profile client."""
        return ProfileClient(
            hass,
            issuer=PROFILE_ISSUER,
            authorize_url=PROFILE_AUTHORIZE_URL,
            token_url=PROFILE_TOKEN_URL,
            client_id=spec.client_id,
            client_secret=spec.client_secret,
            scopes=self.scopes,
            token_auth_method="client_secret_post",
            allow_insecure_transport=spec.allow_insecure_transport,
        )


class FakeOAuth2ProfileProvider:
    """Fake OAuth2 provider that serves token and profile endpoint responses."""

    def __init__(
        self,
        aioclient_mock: AiohttpClientMocker,
        *,
        authorize_url: str,
        token_url: str,
        profile_url: str,
        profile: Mapping[str, Any] | None = None,
    ) -> None:
        """Initialize the provider and register HTTP mocks."""
        self.authorize_url = authorize_url
        self.token_url = token_url
        self.profile_url = profile_url
        self.profile = dict(profile or {"id": SUBJECT, "login": "alice"})
        aioclient_mock.post(
            self.token_url,
            json={"access_token": "profile-access-token", "token_type": "Bearer"},
        )
        aioclient_mock.get(self.profile_url, side_effect=self._async_profile)

    def set_profile(self, **profile: Any) -> None:
        """Set the profile endpoint response."""
        self.profile = profile

    async def _async_profile(
        self, method: str, url: URL, data: Any
    ) -> AiohttpClientMockResponse:
        """Return the current profile response."""
        return AiohttpClientMockResponse(method=method, url=url, json=self.profile)


async def _start_flow(
    client: TestClient,
    idp_id: str,
    fake: FakeOpenIDProvider | FakeOAuth2ProfileProvider,
    claims: dict[str, Any],
    *,
    access_token: str | None,
) -> str:
    """Start a login or link flow, queue the provider's answer and return the state."""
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
    if isinstance(fake, FakeOpenIDProvider):
        fake.set_next_token(nonce=query["nonce"], **claims)
    elif claims:
        fake.set_profile(**claims)
    return query["state"]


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
    fake: FakeOpenIDProvider | FakeOAuth2ProfileProvider,
    **claims: Any,
) -> dict[str, Any]:
    """Drive a real identity provider sign-in flow and return the final flow JSON."""
    state = await _start_flow(client, idp_id, fake, claims, access_token=None)
    return await _finish_flow(client, state)


async def async_link(
    client: TestClient,
    idp_id: str,
    fake: FakeOpenIDProvider | FakeOAuth2ProfileProvider,
    access_token: str,
    **claims: Any,
) -> dict[str, Any]:
    """Drive a real identity provider link flow and return the link response JSON."""
    state = await _start_flow(client, idp_id, fake, claims, access_token=access_token)
    step = await _finish_flow(client, state)
    resp = await client.post(
        "/auth/link_user",
        json={"client_id": CLIENT_ID, "code": step["result"]},
        headers={"authorization": "Bearer " + access_token},
    )
    assert resp.status == 200
    return await resp.json()
