"""Tests for the Google Sign-In protocol."""

import pytest

from homeassistant.components.auth import IdentityClient, IdentityProvider, OidcError
from homeassistant.components.google_sign_in.client import ISSUER, GoogleOpenIDConnect
from homeassistant.core import HomeAssistant


def _client(hass: HomeAssistant) -> IdentityClient:
    """Return the client the Google protocol creates."""
    protocol = GoogleOpenIDConnect(issuer=ISSUER)
    return protocol.create_client(
        hass, IdentityProvider(client_id="client-id", protocol=protocol)
    )


@pytest.mark.parametrize("issuer", [ISSUER, "accounts.google.com"])
async def test_accepts_both_spellings(hass: HomeAssistant, issuer: str) -> None:
    """Test Google's issuer is accepted with and without its scheme."""
    await _client(hass).async_verify_authorization_issuer(issuer)


async def test_rejects_other_issuers(hass: HomeAssistant) -> None:
    """Test any other issuer is refused."""
    with pytest.raises(OidcError):
        await _client(hass).async_verify_authorization_issuer(
            "https://evil.example.com"
        )
