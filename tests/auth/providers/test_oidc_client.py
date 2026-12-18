"""Test the OIDC protocol clients."""

from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

import pytest
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker
from yarl import URL

from homeassistant.auth.providers.oidc.client import (
    Identity,
    OAuth2IdentityClient,
    OidcClient,
    OidcDiscoveryError,
    OidcError,
    OidcInvalidGrantError,
    OidcSignInError,
    OidcTokenError,
    OidcTransientError,
    TokenResponse,
    async_bearer_get,
    async_discover,
)
from homeassistant.auth.providers.oidc.const import MAX_RESPONSE_BYTES
from homeassistant.core import HomeAssistant

from tests.components.auth.common import discovery_document

ISSUER = "https://idp.example.com"
DISCOVERY_URL = f"{ISSUER}/.well-known/openid-configuration"
CLIENT_ID = "home-assistant"
OAUTH2_ISSUER = "https://api.example.com"
AUTHORIZE_URL = f"{ISSUER}/authorize"
TOKEN_URL = f"{ISSUER}/token"
PROFILE_URL = "https://api.example.com/user"
CODE_VERIFIER = "v" * 43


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


@pytest.mark.parametrize(
    ("tokens", "verify", "reason"),
    [
        pytest.param(
            TokenResponse(access_token="at"),
            AsyncMock(),
            "missing_id_token",
            id="no-id-token",
        ),
        pytest.param(
            TokenResponse(access_token="at", id_token="id"),
            AsyncMock(side_effect=OidcError("bad")),
            "invalid_id_token",
            id="rejected",
        ),
        pytest.param(
            TokenResponse(access_token="at", id_token="id"),
            AsyncMock(return_value={"iss": ISSUER}),
            "missing_subject",
            id="no-subject",
        ),
    ],
)
async def test_oidc_identity_refused(
    hass: HomeAssistant, tokens: TokenResponse, verify: AsyncMock, reason: str
) -> None:
    """Test each way an ID token can fail names its abort reason."""
    client = OidcClient(hass, issuer=ISSUER, client_id=CLIENT_ID)

    with (
        patch.object(client, "async_verify_id_token", verify),
        pytest.raises(OidcSignInError) as err,
    ):
        await client.async_identity(tokens, nonce="nonce")

    assert err.value.reason == reason


async def test_oauth2_identity(hass: HomeAssistant) -> None:
    """Test the identity is the account the access token belongs to."""
    client = _oauth2_client(hass)

    await client.async_check()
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


async def test_async_discover_does_not_compare_issuer(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test standalone discovery validates metadata without issuer binding."""
    aioclient_mock.get(
        DISCOVERY_URL,
        json=discovery_document(ISSUER, issuer="https://other.example.com"),
    )

    metadata = await async_discover(hass, DISCOVERY_URL)

    assert metadata.issuer == "https://other.example.com"


async def test_oidc_metadata_refuses_redirects(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test OIDC discovery redirects are refused."""
    aioclient_mock.get(
        DISCOVERY_URL, status=302, headers={"Location": "https://evil.example.com"}
    )
    client = OidcClient(hass, issuer=ISSUER, client_id=CLIENT_ID)

    with pytest.raises(OidcDiscoveryError, match="redirects"):
        await client.async_metadata()


async def test_revocation_posts_the_refresh_token(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test a refresh token is revoked at the advertised endpoint."""
    aioclient_mock.get(
        DISCOVERY_URL,
        json=discovery_document(ISSUER, revocation_endpoint=f"{ISSUER}/revoke"),
    )
    aioclient_mock.post(f"{ISSUER}/revoke")
    client = OidcClient(hass, issuer=ISSUER, client_id=CLIENT_ID)

    await client.async_revoke_token("refresh")

    assert aioclient_mock.mock_calls[-1][1] == URL(f"{ISSUER}/revoke")
    assert aioclient_mock.mock_calls[-1][2] == {
        "token": "refresh",
        "token_type_hint": "refresh_token",
        "client_id": CLIENT_ID,
    }


async def test_revocation_without_an_endpoint_does_nothing(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test nothing is sent to a provider that offers no revocation."""
    aioclient_mock.get(DISCOVERY_URL, json=discovery_document(ISSUER))
    client = OidcClient(hass, issuer=ISSUER, client_id=CLIENT_ID)

    await client.async_revoke_token("refresh")

    assert not any(call[0] == "POST" for call in aioclient_mock.mock_calls)


def test_oidc_client_requires_an_https_issuer(hass: HomeAssistant) -> None:
    """Test the client refuses an issuer reached over plain HTTP."""
    with pytest.raises(OidcDiscoveryError, match="must be an https URL"):
        OidcClient(hass, issuer="http://idp.example.com", client_id=CLIENT_ID)


async def test_oauth2_authorize_url(hass: HomeAssistant) -> None:
    """Test the OAuth2 client builds a PKCE authorization URL."""
    client = _oauth2_client(
        hass,
        authorize_url=f"{AUTHORIZE_URL}?prompt=login",
        scopes=("read:user", "user:email"),
    )

    url = await client.async_authorize_url(
        redirect_uri="https://ha.example.com/auth/callback",
        state="state",
        nonce="nonce",
        code_verifier=CODE_VERIFIER,
    )
    query = parse_qs(urlparse(url).query)

    assert query["prompt"] == ["login"]
    assert query["response_type"] == ["code"]
    assert query["client_id"] == [CLIENT_ID]
    assert query["scope"] == ["read:user user:email"]
    assert query["code_challenge_method"] == ["S256"]


@pytest.mark.parametrize(
    ("client_secret", "token_auth_method", "expected_body", "has_auth"),
    [
        pytest.param("secret", "client_secret_basic", {}, True, id="basic"),
        pytest.param(
            "secret",
            "client_secret_post",
            {"client_id": CLIENT_ID, "client_secret": "secret"},
            False,
            id="post",
        ),
        pytest.param(
            None, "client_secret_basic", {"client_id": CLIENT_ID}, False, id="public"
        ),
    ],
)
async def test_oauth2_exchange_auth_methods(
    hass: HomeAssistant,
    aioclient_mock: AiohttpClientMocker,
    client_secret: str | None,
    token_auth_method: str,
    expected_body: dict[str, str],
    has_auth: bool,
) -> None:
    """Test supported token endpoint client authentication methods."""
    aioclient_mock.post(TOKEN_URL, json={"access_token": "at", "token_type": "Bearer"})
    client = _oauth2_client(
        hass, client_secret=client_secret, token_auth_method=token_auth_method
    )

    tokens = await client.async_exchange_code(
        code="code",
        redirect_uri="https://ha.example.com/cb",
        code_verifier=CODE_VERIFIER,
    )

    assert tokens.access_token == "at"
    assert expected_body.items() <= aioclient_mock.mock_calls[-1][2].items()
    assert ("Authorization" in aioclient_mock.mock_calls[-1][3]) is has_auth
    assert aioclient_mock.mock_calls[-1][3]["Accept"] == "application/json"


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        pytest.param(
            200, {"error": "bad_verification_code"}, OidcTokenError, id="ok-error"
        ),
        pytest.param(
            400, {"error": "invalid_grant"}, OidcInvalidGrantError, id="invalid-grant"
        ),
        pytest.param(
            400, {"error": "invalid_client"}, OidcTokenError, id="invalid-client"
        ),
        pytest.param(401, {}, OidcInvalidGrantError, id="rejected-without-code"),
        pytest.param(
            200, {"access_token": "at", "token_type": "mac"}, OidcTokenError, id="mac"
        ),
        pytest.param(503, {}, OidcTransientError, id="transient"),
    ],
)
async def test_oauth2_exchange_errors(
    hass: HomeAssistant,
    aioclient_mock: AiohttpClientMocker,
    status: int,
    body: dict[str, str],
    error: type[OidcError],
) -> None:
    """Test token endpoint failures are mapped to OIDC errors."""
    aioclient_mock.post(TOKEN_URL, status=status, json=body)
    client = _oauth2_client(hass)

    with pytest.raises(error) as err:
        await client.async_exchange_code(
            code="code",
            redirect_uri="https://ha.example.com/cb",
            code_verifier=CODE_VERIFIER,
        )

    # Only a rejected grant may end sessions, so the subclass must not leak.
    assert type(err.value) is error


async def test_oauth2_exchange_refuses_redirects(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test token endpoint redirects are refused."""
    aioclient_mock.post(
        TOKEN_URL, status=307, headers={"Location": "https://evil.example.com"}
    )
    client = _oauth2_client(hass)

    with pytest.raises(OidcTokenError, match="redirects elsewhere"):
        await client.async_exchange_code(
            code="code",
            redirect_uri="https://ha.example.com/cb",
            code_verifier=CODE_VERIFIER,
        )


@pytest.mark.parametrize("url_field", ["issuer", "authorize_url", "token_url"])
def test_oauth2_rejects_insecure_urls(hass: HomeAssistant, url_field: str) -> None:
    """Test OAuth2 endpoint URLs have to be HTTPS."""
    with pytest.raises(OidcDiscoveryError, match="https"):
        _oauth2_client(hass, **{url_field: "http://api.example.com/plain"})


def test_oauth2_allows_insecure_transport(hass: HomeAssistant) -> None:
    """Test an administrator can allow plain HTTP endpoints."""
    client = _oauth2_client(
        hass,
        issuer="http://api.example.com",
        authorize_url="http://idp.example.com/authorize",
        token_url="http://idp.example.com/token",
        allow_insecure_transport=True,
    )

    assert client.issuer == "http://api.example.com"


async def test_bearer_get_sends_the_token_and_headers(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test bearer requests carry the access token and the caller's headers."""
    aioclient_mock.get(PROFILE_URL, json={"id": 1})

    body = await async_bearer_get(
        hass,
        PROFILE_URL,
        "token",
        endpoint="profile",
        fetching="the profile",
        headers={"X-Api-Version": "1"},
    )

    assert body == {"id": 1}
    assert aioclient_mock.mock_calls[-1][3]["Authorization"] == "Bearer token"
    assert aioclient_mock.mock_calls[-1][3]["X-Api-Version"] == "1"


async def test_bearer_get_refuses_redirects(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test bearer requests do not follow redirects."""
    aioclient_mock.get(
        PROFILE_URL, status=302, headers={"Location": "https://evil.example.com"}
    )

    with pytest.raises(OidcError, match="redirects"):
        await async_bearer_get(
            hass, PROFILE_URL, "token", endpoint="profile", fetching="the profile"
        )


@pytest.mark.parametrize(
    ("text", "match"),
    [
        pytest.param(" " * (MAX_RESPONSE_BYTES + 1), "more than", id="oversized"),
        pytest.param("not json", "invalid JSON", id="not-json"),
    ],
)
async def test_bearer_get_refuses_unusable_bodies(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker, text: str, match: str
) -> None:
    """Test a profile that is not a small JSON document is refused."""
    aioclient_mock.get(PROFILE_URL, text=text)

    with pytest.raises(OidcError, match=match):
        await async_bearer_get(
            hass, PROFILE_URL, "token", endpoint="profile", fetching="the profile"
        )


async def test_oauth2_authorization_issuer(hass: HomeAssistant) -> None:
    """Test a plain OAuth2 response may omit iss but can't name another issuer."""
    client = _oauth2_client(hass)

    await client.async_verify_authorization_issuer(None)
    await client.async_verify_authorization_issuer(client.issuer)
    with pytest.raises(OidcError, match="another issuer"):
        await client.async_verify_authorization_issuer("https://other.example.com")


def test_oidc_client_uses_a_given_discovery_url(hass: HomeAssistant) -> None:
    """Test a client may fetch discovery from elsewhere than its issuer."""
    client = OidcClient(
        hass,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        discovery_url="https://discovery.example.com/openid-configuration",
    )

    assert client.discovery_url == "https://discovery.example.com/openid-configuration"

    with pytest.raises(OidcDiscoveryError, match="must be an https URL"):
        OidcClient(
            hass,
            issuer=ISSUER,
            client_id=CLIENT_ID,
            discovery_url="http://discovery.example.com/openid-configuration",
        )


async def test_oidc_metadata_refuses_an_oversized_document(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test a discovery document far larger than any real one is refused."""
    aioclient_mock.get(DISCOVERY_URL, text=" " * (MAX_RESPONSE_BYTES + 1))
    client = OidcClient(hass, issuer=ISSUER, client_id=CLIENT_ID)

    with pytest.raises(OidcDiscoveryError, match="larger than"):
        await client.async_metadata()


@pytest.mark.parametrize(
    ("supported", "iss"),
    [
        pytest.param(False, None, id="not-sent"),
        pytest.param(True, ISSUER, id="sent"),
        pytest.param(False, ISSUER, id="sent-unannounced"),
    ],
)
async def test_authorization_issuer_accepted(
    hass: HomeAssistant,
    aioclient_mock: AiohttpClientMocker,
    supported: bool,
    iss: str | None,
) -> None:
    """Test a response naming this issuer, or none when it isn't announced, passes."""
    aioclient_mock.get(
        DISCOVERY_URL,
        json=discovery_document(
            ISSUER, authorization_response_iss_parameter_supported=supported
        ),
    )
    client = OidcClient(hass, issuer=ISSUER, client_id=CLIENT_ID)

    await client.async_verify_authorization_issuer(iss)


@pytest.mark.parametrize(
    ("supported", "iss"),
    [
        pytest.param(True, None, id="missing"),
        pytest.param(False, "https://other-idp.example.com", id="other-issuer"),
    ],
)
async def test_authorization_issuer_refused(
    hass: HomeAssistant,
    aioclient_mock: AiohttpClientMocker,
    supported: bool,
    iss: str | None,
) -> None:
    """Test a code that another identity provider sent back is refused (RFC 9207)."""
    aioclient_mock.get(
        DISCOVERY_URL,
        json=discovery_document(
            ISSUER, authorization_response_iss_parameter_supported=supported
        ),
    )
    client = OidcClient(hass, issuer=ISSUER, client_id=CLIENT_ID)

    with pytest.raises(OidcError):
        await client.async_verify_authorization_issuer(iss)
