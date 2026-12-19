"""Test Microsoft Entra ID Sign-In identity provider specs."""

from http import HTTPStatus

import pytest
from pytest_homeassistant.common import CLIENT_ID as HA_CLIENT_ID, MockConfigEntry
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker
from pytest_homeassistant.typing import ClientSessionGenerator
from syrupy.assertion import SnapshotAssertion

from homeassistant.auth.providers.oidc.spec import validate_identity_provider
from homeassistant.components.auth import (
    CONF_ACCOUNTS,
    CONF_ADMIN_GROUP,
    CONF_REVALIDATE_INTERVAL,
)
from homeassistant.components.microsoft_entra_id_sign_in.const import (
    CONF_TENANT_ID,
    DOMAIN,
)
from homeassistant.components.microsoft_entra_id_sign_in.identity_provider import (
    get_identity_provider,
)
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET
from homeassistant.core import HomeAssistant

from tests.components.auth import async_setup_auth
from tests.components.auth.common import FakeOpenIDProvider, async_link, async_sign_in

CLIENT_ID = "client-id"
CLIENT_SECRET = "client-secret"
TENANT_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
OTHER_TENANT_ID = "11111111-2222-4333-8444-555555555555"
ADMIN_GROUP = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"
ISSUER = f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"
DATA = {
    CONF_TENANT_ID: TENANT_ID,
    CONF_CLIENT_ID: CLIENT_ID,
    CONF_CLIENT_SECRET: CLIENT_SECRET,
}


@pytest.mark.parametrize(
    "options",
    [
        pytest.param({}, id="link"),
        pytest.param(
            {
                CONF_ACCOUNTS: "provision",
                CONF_ADMIN_GROUP: ADMIN_GROUP,
                CONF_REVALIDATE_INTERVAL: 60,
            },
            id="provision-admin-group",
        ),
    ],
)
def test_get_identity_provider(
    snapshot: SnapshotAssertion, options: dict[str, object]
) -> None:
    """Test the spec of a tenant, which asks for a refresh token to provision."""
    spec = get_identity_provider(DATA, options)

    assert spec == snapshot
    validate_identity_provider(spec)


def _fake(aioclient_mock: AiohttpClientMocker) -> FakeOpenIDProvider:
    """Return a fake identity provider for the tenant."""
    base = f"https://login.microsoftonline.com/{TENANT_ID}"
    return FakeOpenIDProvider(
        aioclient_mock,
        ISSUER,
        client_id=CLIENT_ID,
        authorization_endpoint=f"{base}/oauth2/v2.0/authorize",
        token_endpoint=f"{base}/oauth2/v2.0/token",
        jwks_uri=f"{base}/discovery/v2.0/keys",
    )


async def _async_setup_entry(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    options: dict[str, object] | None = None,
) -> tuple[object, MockConfigEntry]:
    """Set up auth and an Entra ID Sign-In config entry."""
    client = await async_setup_auth(hass, aiohttp_client, [{"type": "oidc"}])
    entry = MockConfigEntry(
        domain=DOMAIN, data=DATA, options=options or {}, unique_id=TENANT_ID
    )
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
    """Test linking an account of the tenant and signing in with it."""
    fake = _fake(aioclient_mock)
    client, entry = await _async_setup_entry(hass, aiohttp_client)
    unlinked = await async_sign_in(
        client, entry.entry_id, fake, iss=ISSUER, tid=TENANT_ID, sub="unlinked"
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
        tid=TENANT_ID,
        preferred_username="alice@example.com",
    )
    linked = await async_sign_in(
        client,
        entry.entry_id,
        fake,
        iss=ISSUER,
        tid=TENANT_ID,
        preferred_username="alice@example.com",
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
            "account_name": "alice@example.com",
        }
    ]
    assert resp.status == HTTPStatus.OK


@pytest.mark.usefixtures("socket_enabled")
async def test_another_tenant_is_refused_e2e(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test a token of another tenant does not sign in."""
    fake = _fake(aioclient_mock)
    client, entry = await _async_setup_entry(hass, aiohttp_client)

    result = await async_sign_in(
        client,
        entry.entry_id,
        fake,
        iss=f"https://login.microsoftonline.com/{OTHER_TENANT_ID}/v2.0",
        tid=OTHER_TENANT_ID,
    )

    assert result["type"] == "abort"
    assert result["reason"] == "invalid_id_token"


@pytest.mark.usefixtures("socket_enabled")
async def test_provision_creates_non_owner_user_e2e(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test provisioning creates a user that is not the owner."""
    fake = _fake(aioclient_mock)
    client, entry = await _async_setup_entry(
        hass,
        aiohttp_client,
        options={CONF_ACCOUNTS: "provision", CONF_REVALIDATE_INTERVAL: 60},
    )

    step = await async_sign_in(
        client,
        entry.entry_id,
        fake,
        iss=ISSUER,
        tid=TENANT_ID,
        preferred_username="alice@example.com",
    )
    resp = await client.post(
        "/auth/token",
        data={
            "client_id": HA_CLIENT_ID,
            "grant_type": "authorization_code",
            "code": step["result"],
        },
    )

    assert resp.status == HTTPStatus.OK
    tokens = await resp.json()
    refresh_token = hass.auth.async_validate_access_token(tokens["access_token"])
    assert refresh_token is not None
    assert refresh_token.user.name == "Alice"
    assert refresh_token.user.is_owner is False
