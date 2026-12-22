"""Shared test fixtures for Home Assistant."""

from datetime import timedelta

import pytest

from homeassistant.auth import models
from homeassistant.auth.providers import oidc
from homeassistant.core import HomeAssistant


@pytest.fixture
def custom_integrations_enabled() -> bool:
    """Control custom integration loading."""
    return False


@pytest.fixture
async def oidc_auth(hass: HomeAssistant) -> oidc.OidcAuthProvider:
    """Load the identity provider engine."""
    prv = oidc.OidcAuthProvider(hass, hass.auth._store, {"type": "oidc"})
    await prv.async_initialize()
    hass.auth._providers[(prv.type, prv.id)] = prv
    return prv


@pytest.fixture
def linked_auth_models() -> tuple[models.User, models.RefreshToken, models.Credentials]:
    """Create linked authentication models with synthetic secrets."""
    user = models.User(name="Test User", perm_lookup=None)

    credentials = models.Credentials(
        auth_provider_type="test",
        auth_provider_id=None,
        data={"secret": "synthetic-credential-secret"},
    )

    refresh_token = models.RefreshToken(
        user=user,
        client_id=None,
        access_token_expiration=timedelta(minutes=30),
        token="synthetic-refresh-token",
        jwt_key="synthetic-jwt-key",
        credential=credentials,
    )

    user.credentials.append(credentials)
    user.refresh_tokens[refresh_token.id] = refresh_token

    return user, refresh_token, credentials
