"""Test Microsoft Account Sign-In identity provider specs."""

from http import HTTPStatus

import pytest
from pytest_homeassistant.common import CLIENT_ID as HA_CLIENT_ID, MockConfigEntry
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker
from pytest_homeassistant.typing import ClientSessionGenerator
from syrupy.assertion import SnapshotAssertion

from homeassistant.auth.providers.oidc.spec import validate_identity_provider
from homeassistant.components.microsoft_account_sign_in.client import (
    CONSUMERS_TENANT_ID,
    DISCOVERY_URL,
    ISSUER,
)
from homeassistant.components.microsoft_account_sign_in.const import DOMAIN
from homeassistant.components.microsoft_account_sign_in.identity_provider import (
    get_identity_provider,
)
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET
from homeassistant.core import HomeAssistant

from tests.components.auth import async_setup_auth
from tests.components.auth.common import FakeOpenIDProvider, async_link, async_sign_in

CLIENT_ID = "client-id"
CLIENT_SECRET = "client-secret"
TENANT_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
DATA = {CONF_CLIENT_ID: CLIENT_ID, CONF_CLIENT_SECRET: CLIENT_SECRET}


def test_get_identity_provider(snapshot: SnapshotAssertion) -> None:
    """Test the spec of personal Microsoft accounts, which only link."""
    spec = get_identity_provider(DATA, {})

    assert spec == snapshot
    validate_identity_provider(spec)


def test_consumers_tenant_id() -> None:
    """Test the tenant of personal Microsoft accounts stays stable."""
    assert CONSUMERS_TENANT_ID == "9188040d-6c67-4c5b-b112-36a304b66dad"


def _fake(aioclient_mock: AiohttpClientMocker) -> FakeOpenIDProvider:
    """Return a fake identity provider for personal Microsoft accounts."""
    base = "https://login.microsoftonline.com/consumers"
    return FakeOpenIDProvider(
        aioclient_mock,
        ISSUER,
        client_id=CLIENT_ID,
        discovery_url=DISCOVERY_URL,
        authorization_endpoint=f"{base}/oauth2/v2.0/authorize",
        token_endpoint=f"{base}/oauth2/v2.0/token",
        jwks_uri=f"{base}/discovery/v2.0/keys",
    )


async def _async_setup_entry(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> tuple[object, MockConfigEntry]:
    """Set up auth and a Microsoft Account Sign-In config entry."""
    client = await async_setup_auth(hass, aiohttp_client, [{"type": "oidc"}])
    entry = MockConfigEntry(domain=DOMAIN, data=DATA)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return client, entry


@pytest.mark.usefixtures("socket_enabled")
async def test_link_and_sign_in_e2e(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test linking a personal account and signing in with it."""
    fake = _fake(aioclient_mock)
    client, entry = await _async_setup_entry(hass, aiohttp_client)
    unlinked = await async_sign_in(
        client,
        entry.entry_id,
        fake,
        iss=ISSUER,
        tid=CONSUMERS_TENANT_ID,
        sub="unlinked",
    )
    user = await hass.auth.async_create_user("Alice")
    refresh_token = await hass.auth.async_create_refresh_token(user, HA_CLIENT_ID)
    access_token = hass.auth.async_create_access_token(refresh_token)

    await async_link(
        client,
        entry.entry_id,
        fake,
        access_token,
        iss=ISSUER,
        tid=CONSUMERS_TENANT_ID,
        preferred_username="alice@outlook.com",
    )
    linked = await async_sign_in(
        client,
        entry.entry_id,
        fake,
        iss=ISSUER,
        tid=CONSUMERS_TENANT_ID,
        preferred_username="alice@outlook.com",
    )
    resp = await client.post(
        "/auth/token",
        data={
            "client_id": HA_CLIENT_ID,
            "grant_type": "authorization_code",
            "code": linked["result"],
        },
    )

    assert unlinked["type"] == "abort"
    assert unlinked["reason"] == "user_not_allowed"
    assert [
        credentials.data
        for credentials in user.credentials
        if credentials.auth_provider_id == entry.entry_id
    ] == [
        {
            "issuer": ISSUER,
            "subject": "user-1234",
            "account_name": "alice@outlook.com",
        }
    ]
    assert resp.status == HTTPStatus.OK


@pytest.mark.usefixtures("socket_enabled")
async def test_work_or_school_account_is_refused_e2e(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test a token of an organization's tenant does not sign in."""
    fake = _fake(aioclient_mock)
    client, entry = await _async_setup_entry(hass, aiohttp_client)

    result = await async_sign_in(
        client,
        entry.entry_id,
        fake,
        iss=f"https://login.microsoftonline.com/{TENANT_ID}/v2.0",
        tid=TENANT_ID,
    )

    assert result["type"] == "abort"
    assert result["reason"] == "invalid_id_token"
