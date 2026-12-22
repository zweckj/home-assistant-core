"""Tests for the Google Sign-In config flow."""

from unittest.mock import AsyncMock

import pytest
from pytest_homeassistant.common import MockConfigEntry, get_schema_suggested_value

from homeassistant.auth.providers.oidc.spec import AccountPolicy, IdentityProviderError
from homeassistant.components.google_sign_in.client import GoogleOpenIDConnect
from homeassistant.components.google_sign_in.const import DOMAIN
from homeassistant.components.google_sign_in.identity_provider import (
    get_identity_provider,
)
from homeassistant.config_entries import SOURCE_USER, ConfigFlowResult
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

USER_INPUT = {CONF_CLIENT_ID: "client-id", CONF_CLIENT_SECRET: "client-secret"}
UPDATED_INPUT = {
    CONF_CLIENT_ID: "updated-client-id",
    CONF_CLIENT_SECRET: "updated-client-secret",
}


async def _start_user_flow(hass: HomeAssistant) -> ConfigFlowResult:
    """Start a user config flow."""
    return await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )


@pytest.mark.usefixtures("oidc_auth", "sign_in_external_url", "mock_setup_entry")
async def test_user_flow_success(
    hass: HomeAssistant, mock_validate_identity_provider: AsyncMock
) -> None:
    """Test a successful user flow."""
    result = await _start_user_flow(hass)

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    assert result["description_placeholders"] == {
        "console_url": "https://console.cloud.google.com/apis/credentials",
        "redirect_uris": "- `https://example.com/auth/login_callback`\n"
        "- `http://10.10.10.10:8123/auth/login_callback`",
    }

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Google"
    assert result["data"] == USER_INPUT
    mock_validate_identity_provider.assert_awaited_once_with(
        hass, get_identity_provider(USER_INPUT, {})
    )


@pytest.mark.usefixtures("oidc_auth", "sign_in_external_url", "mock_setup_entry")
async def test_user_flow_error_recovers(
    hass: HomeAssistant, mock_validate_identity_provider: AsyncMock
) -> None:
    """Test a validation error and recovery."""
    result = await _start_user_flow(hass)

    mock_validate_identity_provider.side_effect = [
        IdentityProviderError("cannot_connect"),
        None,
    ]
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "cannot_connect"}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Google"
    assert result["data"] == USER_INPUT


@pytest.mark.usefixtures("oidc_auth", "sign_in_external_url")
async def test_user_flow_single_instance_allowed(hass: HomeAssistant) -> None:
    """Test user flow aborts when an entry already exists."""
    MockConfigEntry(domain=DOMAIN, data=USER_INPUT).add_to_hass(hass)

    result = await _start_user_flow(hass)

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "single_instance_allowed"


@pytest.mark.usefixtures("oidc_auth", "sign_in_external_url", "mock_setup_entry")
async def test_reconfigure_success(
    hass: HomeAssistant, mock_validate_identity_provider: AsyncMock
) -> None:
    """Test reconfigure success."""
    entry = MockConfigEntry(domain=DOMAIN, title="Google", data=USER_INPUT)
    entry.add_to_hass(hass)

    result = await entry.start_reconfigure_flow(hass)

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reconfigure"
    schema = result["data_schema"].schema
    assert get_schema_suggested_value(schema, CONF_CLIENT_ID) == "client-id"
    assert get_schema_suggested_value(schema, CONF_CLIENT_SECRET) is None

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], UPDATED_INPUT
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert entry.data == UPDATED_INPUT
    mock_validate_identity_provider.assert_awaited_once_with(
        hass, get_identity_provider(UPDATED_INPUT, {})
    )


def test_identity_provider_uses_link_only() -> None:
    """Test Google Sign-In uses link-only OpenID Connect settings."""
    spec = get_identity_provider(USER_INPUT, {})

    assert spec.accounts is AccountPolicy.LINK
    assert isinstance(spec.protocol, GoogleOpenIDConnect)
    assert spec.protocol.issuer == "https://accounts.google.com"
    assert spec.protocol.scopes == ("openid", "email")
    assert spec.protocol.account_name_claim == "email"
