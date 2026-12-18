"""Test the OIDC protocol clients."""

from typing import Any

import pytest
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker

from homeassistant.auth.providers.oidc.client import (
    OidcClient,
    OidcDiscoveryError,
    OidcError,
    async_discover,
)
from homeassistant.auth.providers.oidc.const import MAX_RESPONSE_BYTES
from homeassistant.core import HomeAssistant

ISSUER = "https://idp.example.com"
DISCOVERY_URL = f"{ISSUER}/.well-known/openid-configuration"
CLIENT_ID = "home-assistant"


def discovery_document(**overrides: Any) -> dict[str, Any]:
    """Return a discovery document."""
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/authorize",
        "token_endpoint": f"{ISSUER}/token",
        "jwks_uri": f"{ISSUER}/jwks",
        "id_token_signing_alg_values_supported": ["RS256"],
    } | overrides


async def test_async_discover_does_not_compare_issuer(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test standalone discovery validates metadata without issuer binding."""
    aioclient_mock.get(
        DISCOVERY_URL, json=discovery_document(issuer="https://other.example.com")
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


def test_oidc_client_requires_an_https_issuer(hass: HomeAssistant) -> None:
    """Test the client refuses an issuer reached over plain HTTP."""
    with pytest.raises(OidcDiscoveryError, match="must be an https URL"):
        OidcClient(hass, issuer="http://idp.example.com", client_id=CLIENT_ID)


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
            authorization_response_iss_parameter_supported=supported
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
            authorization_response_iss_parameter_supported=supported
        ),
    )
    client = OidcClient(hass, issuer=ISSUER, client_id=CLIENT_ID)

    with pytest.raises(OidcError):
        await client.async_verify_authorization_issuer(iss)
