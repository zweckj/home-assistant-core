"""Tests for the GitHub Sign-In config flow."""

from unittest.mock import AsyncMock

import pytest
from pytest_homeassistant.common import MockConfigEntry, get_schema_suggested_value

from homeassistant.components.auth import IdentityProviderError
from homeassistant.components.github_sign_in.const import DOMAIN
from homeassistant.components.github_sign_in.identity_provider import (
    get_identity_provider,
)
from homeassistant.config_entries import SOURCE_USER
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

from .conftest import NEW_USER_INPUT, TITLE, USER_INPUT


@pytest.mark.usefixtures("oidc_auth", "sign_in_external_url")
async def test_user_flow_success(
    hass: HomeAssistant,
    mock_setup_entry: AsyncMock,
    mock_validate_identity_provider: AsyncMock,
) -> None:
    """Test the user flow success path."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    assert result["description_placeholders"] == {
        "developer_settings_url": "https://github.com/settings/developers",
        "redirect_uris": "- `https://example.com/auth/login_callback`\n- `http://10.10.10.10:8123/auth/login_callback`",
    }

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], user_input=USER_INPUT
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == TITLE
    assert result["data"] == USER_INPUT
    mock_validate_identity_provider.assert_awaited_once_with(
        hass, get_identity_provider(USER_INPUT, {})
    )
    assert len(mock_setup_entry.mock_calls) == 1


@pytest.mark.usefixtures("oidc_auth", "sign_in_external_url", "mock_setup_entry")
async def test_user_flow_error_recovers(
    hass: HomeAssistant, mock_validate_identity_provider: AsyncMock
) -> None:
    """Test a validation error and recovery."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )

    mock_validate_identity_provider.side_effect = [
        IdentityProviderError("cannot_connect"),
        None,
    ]
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], user_input=USER_INPUT
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "cannot_connect"}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], user_input=USER_INPUT
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert mock_validate_identity_provider.await_count == 2


@pytest.mark.usefixtures("oidc_auth", "sign_in_external_url")
async def test_user_flow_single_instance_allowed(
    hass: HomeAssistant,
    github_sign_in_entry: MockConfigEntry,
) -> None:
    """Test the user flow allows only one config entry."""
    github_sign_in_entry.add_to_hass(hass)

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "single_instance_allowed"


@pytest.mark.usefixtures("oidc_auth", "sign_in_external_url", "mock_setup_entry")
async def test_reconfigure_success(
    hass: HomeAssistant,
    github_sign_in_entry: MockConfigEntry,
    mock_validate_identity_provider: AsyncMock,
) -> None:
    """Test reconfiguration success."""
    github_sign_in_entry.add_to_hass(hass)

    result = await github_sign_in_entry.start_reconfigure_flow(hass)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reconfigure"
    assert (
        get_schema_suggested_value(result["data_schema"].schema, CONF_CLIENT_ID)
        == USER_INPUT[CONF_CLIENT_ID]
    )
    assert (
        get_schema_suggested_value(result["data_schema"].schema, CONF_CLIENT_SECRET)
        is None
    )

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], user_input=NEW_USER_INPUT
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert github_sign_in_entry.data == NEW_USER_INPUT
    mock_validate_identity_provider.assert_awaited_once_with(
        hass, get_identity_provider(NEW_USER_INPUT, {})
    )
