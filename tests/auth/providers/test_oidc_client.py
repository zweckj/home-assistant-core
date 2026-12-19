"""Test the identity provider clients on top of aiooidc."""

from typing import Any
from unittest.mock import AsyncMock, patch

from aiooidc.rp import OidcConfigurationError, OidcError, TokenResponse
import pytest
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker

from homeassistant.auth.providers.oidc.client import (
    Identity,
    OAuth2IdentityClient,
    OidcClient,
    OidcSignInError,
    async_bearer_get,
    async_discover,
)
from homeassistant.core import HomeAssistant

from tests.components.auth.common import discovery_document

ISSUER = "https://idp.example.com"
DISCOVERY_URL = f"{ISSUER}/.well-known/openid-configuration"
CLIENT_ID = "home-assistant"
OAUTH2_ISSUER = "https://api.example.com"
AUTHORIZE_URL = f"{ISSUER}/authorize"
TOKEN_URL = f"{ISSUER}/token"
PROFILE_URL = "https://api.example.com/user"


class _OAuth2Client(OAuth2IdentityClient):
    """OAuth2 client with a fixed identity."""

    async def async_fetch_identity(self, access_token: str) -> tuple[str, str | None]:
        """Return a fixed identity."""
        return "subject", None


def _oauth2_client(hass: HomeAssistant, **kwargs: Any) -> _OAuth2Client:
    """Return an OAuth2 client with test endpoints."""
    return _OAuth2Client(
        hass,
        **{
            "issuer": OAUTH2_ISSUER,
            "authorize_url": AUTHORIZE_URL,
            "token_url": TOKEN_URL,
            "client_id": CLIENT_ID,
            "client_secret": "secret",
        }
        | kwargs,
    )


async def test_oidc_identity(hass: HomeAssistant) -> None:
    """Test the identity is the subject of the verified ID token."""
    client = OidcClient(
        hass, issuer=ISSUER, client_id=CLIENT_ID, account_name_claim="email"
    )
    claims = {"iss": ISSUER, "sub": "subject", "email": "alice@example.com"}

    with patch.object(
        client, "async_verify_id_token", AsyncMock(return_value=claims)
    ) as verify:
        identity = await client.async_identity(
            TokenResponse(access_token="at", id_token="id"), nonce="nonce"
        )

    verify.assert_awaited_once_with("id", nonce="nonce", access_token="at")
    assert identity == Identity(
        subject="subject", account_name="alice@example.com", claims=claims
    )


async def test_oidc_identity_refused(hass: HomeAssistant) -> None:
    """Test a rejected ID token names its abort reason."""
    client = OidcClient(hass, issuer=ISSUER, client_id=CLIENT_ID)

    with (
        patch.object(
            client, "async_verify_id_token", AsyncMock(side_effect=OidcError("bad"))
        ),
        pytest.raises(OidcSignInError) as err,
    ):
        await client.async_identity(
            TokenResponse(access_token="at", id_token="id"), nonce="nonce"
        )

    assert err.value.reason == "invalid_id_token"


async def test_oidc_client_accepts_its_issuer_aliases(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test an alias of the issuer may send the browser back, another may not."""
    aioclient_mock.get(DISCOVERY_URL, json=discovery_document(ISSUER))
    client = OidcClient(
        hass, issuer=ISSUER, client_id=CLIENT_ID, issuer_aliases=("idp.example.com",)
    )

    await client.async_verify_authorization_issuer("idp.example.com")
    with pytest.raises(OidcError):
        await client.async_verify_authorization_issuer("other.example.com")


@pytest.mark.parametrize(
    ("discovery", "revocation_status"),
    [
        pytest.param({"status": 503}, 200, id="discovery-unavailable"),
        pytest.param(
            {
                "json": discovery_document(
                    ISSUER, revocation_endpoint=f"{ISSUER}/revoke"
                )
            },
            400,
            id="refused",
        ),
    ],
)
async def test_revocation_ignores_failures(
    hass: HomeAssistant,
    aioclient_mock: AiohttpClientMocker,
    discovery: dict[str, Any],
    revocation_status: int,
) -> None:
    """Test a failed revocation is not an error, the token is dropped anyway."""
    aioclient_mock.get(DISCOVERY_URL, **discovery)
    aioclient_mock.post(f"{ISSUER}/revoke", status=revocation_status)
    client = OidcClient(hass, issuer=ISSUER, client_id=CLIENT_ID)

    await client.async_revoke_token("refresh")


async def test_merge_userinfo_without_an_endpoint(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test the ID token claims stay as they are without a userinfo endpoint."""
    document = discovery_document(ISSUER)
    del document["userinfo_endpoint"]
    aioclient_mock.get(DISCOVERY_URL, json=document)
    client = OidcClient(hass, issuer=ISSUER, client_id=CLIENT_ID)
    claims = {"iss": ISSUER, "sub": "subject"}

    assert await client.async_merge_userinfo(claims, "at") is claims


async def test_insecure_transport_allows_http(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test an administrator can allow plain HTTP, and only then."""
    issuer = "http://idp.example.com"
    aioclient_mock.get(
        f"{issuer}/.well-known/openid-configuration",
        json=discovery_document(issuer),
    )

    with pytest.raises(OidcConfigurationError):
        OidcClient(hass, issuer=issuer, client_id=CLIENT_ID)
    with pytest.raises(OidcConfigurationError):
        await async_discover(hass, f"{issuer}/.well-known/openid-configuration")

    client = OidcClient(
        hass, issuer=issuer, client_id=CLIENT_ID, allow_insecure_transport=True
    )
    await client.async_check()
    metadata = await async_discover(
        hass,
        f"{issuer}/.well-known/openid-configuration",
        allow_insecure_transport=True,
    )
    assert metadata.issuer == issuer


async def test_oauth2_identity(hass: HomeAssistant) -> None:
    """Test the identity is the account the access token belongs to."""
    client = _oauth2_client(hass)

    await client.async_check()
    await client.async_revoke_token("at")
    identity = await client.async_identity(
        TokenResponse(access_token="at"), nonce="nonce"
    )

    assert identity == Identity(subject="subject")


async def test_oauth2_identity_refused(hass: HomeAssistant) -> None:
    """Test a failed account lookup names its abort reason."""
    client = _oauth2_client(hass)

    with (
        patch.object(
            client, "async_fetch_identity", AsyncMock(side_effect=OidcError("down"))
        ),
        pytest.raises(OidcSignInError) as err,
    ):
        await client.async_identity(TokenResponse(access_token="at"), nonce="nonce")

    assert err.value.reason == "authorize_failed"


async def test_oauth2_sign_in(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test the OAuth2 client sends the user away and exchanges the code."""
    aioclient_mock.post(TOKEN_URL, json={"access_token": "at", "token_type": "Bearer"})
    client = _oauth2_client(hass, token_auth_method="client_secret_post")

    url = await client.async_authorize_url(
        redirect_uri="https://ha.example.com/cb",
        state="state",
        nonce="nonce",
        code_verifier="v" * 43,
    )
    tokens = await client.async_exchange_code(
        code="code", redirect_uri="https://ha.example.com/cb", code_verifier="v" * 43
    )

    assert url.startswith(f"{AUTHORIZE_URL}?")
    assert "nonce" not in url
    assert tokens.access_token == "at"
    assert aioclient_mock.mock_calls[-1][2]["client_secret"] == "secret"


@pytest.mark.parametrize(
    "issuer",
    [
        "http://api.example.com",
        "https://user@api.example.com",
        "https://api.example.com/#fragment",
        "https://",
        "https://[::1",
    ],
)
async def test_oauth2_rejects_an_unusable_issuer(
    hass: HomeAssistant, issuer: str
) -> None:
    """Test the issuer of a plain OAuth2 provider is held to the URL rule."""
    with pytest.raises(OidcConfigurationError):
        _oauth2_client(hass, issuer=issuer)


async def test_oauth2_allows_insecure_transport(hass: HomeAssistant) -> None:
    """Test an administrator can allow plain HTTP endpoints."""
    client = _oauth2_client(
        hass,
        issuer="http://api.example.com",
        authorize_url="http://idp.example.com/authorize",
        token_url="http://idp.example.com/token",
        allow_insecure_transport=True,
    )

    assert client.issuer == "http://api.example.com"


async def test_oauth2_authorization_issuer(hass: HomeAssistant) -> None:
    """Test a plain OAuth2 response may omit iss but can't name another issuer."""
    client = _oauth2_client(hass)

    await client.async_verify_authorization_issuer(None)
    await client.async_verify_authorization_issuer(client.issuer)
    with pytest.raises(OidcError, match="another issuer"):
        await client.async_verify_authorization_issuer("https://other.example.com")


async def test_bearer_get_sends_the_token_and_headers(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test bearer requests carry the access token and the caller's headers."""
    aioclient_mock.get(PROFILE_URL, json={"id": 1})

    body = await async_bearer_get(
        hass, PROFILE_URL, "token", endpoint="profile", headers={"X-Api-Version": "1"}
    )

    assert body == {"id": 1}
    assert aioclient_mock.mock_calls[-1][3]["Authorization"] == "Bearer token"
    assert aioclient_mock.mock_calls[-1][3]["X-Api-Version"] == "1"
