"""Tests for the Microsoft Account Sign-In config flow."""

from collections.abc import Generator
from unittest.mock import AsyncMock, patch

import pytest
from pytest_homeassistant.common import MockConfigEntry, get_schema_suggested_value

from homeassistant.auth.providers.oidc.spec import IdentityProviderError
from homeassistant.components.microsoft_account_sign_in.config_flow import PORTAL_URL
from homeassistant.components.microsoft_account_sign_in.const import DOMAIN
from homeassistant.components.microsoft_account_sign_in.identity_provider import (
    get_identity_provider,
)
from homeassistant.config_entries import SOURCE_USER, ConfigFlowResult
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

USER_INPUT = {CONF_CLIENT_ID: "client-id", CONF_CLIENT_SECRET: "client-secret"}
UPDATED_INPUT = {CONF_CLIENT_SECRET: "updated-client-secret"}
UPDATED_DATA = USER_INPUT | UPDATED_INPUT


@pytest.fixture
def mock_validate() -> Generator[AsyncMock]:
    """Mock identity provider validation."""
    with patch(
        "homeassistant.components.auth.identity_provider_flow.async_validate_identity_provider",
        new_callable=AsyncMock,
    ) as mock:
        yield mock


async def _start_user_flow(hass: HomeAssistant) -> ConfigFlowResult:
    """Start a user config flow."""
    return await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )


@pytest.mark.usefixtures("oidc_auth", "redirect_url", "mock_setup_entry")
async def test_user_flow_success(hass: HomeAssistant, mock_validate: AsyncMock) -> None:
    """Test a successful user flow."""
    result = await _start_user_flow(hass)

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    assert result["description_placeholders"] == {
        "portal_url": PORTAL_URL,
        "redirect_uris": "- `https://example.com/auth/login_callback`\n"
        "- `http://10.10.10.10:8123/auth/login_callback`",
    }

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Microsoft account"
    assert result["data"] == USER_INPUT
    mock_validate.assert_awaited_once_with(hass, get_identity_provider(USER_INPUT, {}))


@pytest.mark.parametrize(
    ("reason", "error"),
    [
        pytest.param("cannot_connect", "cannot_connect", id="cannot-connect"),
        pytest.param("invalid_discovery", "invalid_discovery", id="invalid-discovery"),
        pytest.param("invalid_client_id", "invalid_config", id="invalid-config"),
    ],
)
@pytest.mark.usefixtures("oidc_auth", "redirect_url", "mock_setup_entry")
async def test_user_flow_identity_provider_errors_recover(
    hass: HomeAssistant,
    mock_validate: AsyncMock,
    reason: str,
    error: str,
) -> None:
    """Test identity provider validation errors and recovery."""
    result = await _start_user_flow(hass)

    mock_validate.side_effect = [
        IdentityProviderError(reason),
        get_identity_provider(USER_INPUT, {}),
    ]
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": error}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Microsoft account"
    assert result["data"] == USER_INPUT


@pytest.mark.usefixtures("oidc_auth", "redirect_url", "mock_setup_entry")
async def test_user_flow_unknown_error_recovers(
    hass: HomeAssistant, mock_validate: AsyncMock
) -> None:
    """Test unexpected validation errors and recovery."""
    result = await _start_user_flow(hass)

    mock_validate.side_effect = [
        Exception("Boom"),
        get_identity_provider(USER_INPUT, {}),
    ]
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "unknown"}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Microsoft account"
    assert result["data"] == USER_INPUT


@pytest.mark.usefixtures("oidc_auth", "redirect_url")
async def test_user_flow_single_instance_allowed(hass: HomeAssistant) -> None:
    """Test user flow aborts when an entry already exists."""
    MockConfigEntry(domain=DOMAIN, data=USER_INPUT).add_to_hass(hass)

    result = await _start_user_flow(hass)

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "single_instance_allowed"


@pytest.mark.usefixtures("redirect_url")
async def test_user_flow_identity_providers_disabled(hass: HomeAssistant) -> None:
    """Test user flow aborts when identity providers are disabled."""
    result = await _start_user_flow(hass)

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "identity_providers_disabled"


@pytest.mark.usefixtures("oidc_auth")
async def test_user_flow_no_url_available(hass: HomeAssistant) -> None:
    """Test user flow aborts when no redirect URL is available."""
    with patch(
        "homeassistant.components.auth.identity_provider_flow.async_get_redirect_uris",
        return_value=[],
    ):
        result = await _start_user_flow(hass)

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "no_url_available"


@pytest.mark.usefixtures("oidc_auth", "redirect_url", "mock_setup_entry")
async def test_reconfigure_success(
    hass: HomeAssistant, mock_validate: AsyncMock
) -> None:
    """Test reconfigure success."""
    entry = MockConfigEntry(domain=DOMAIN, title="Microsoft account", data=USER_INPUT)
    entry.add_to_hass(hass)

    result = await entry.start_reconfigure_flow(hass)

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reconfigure"
    # Account IDs are pairwise per application, so only the secret can change.
    assert list(result["data_schema"].schema) == [CONF_CLIENT_SECRET]
    assert (
        get_schema_suggested_value(result["data_schema"].schema, CONF_CLIENT_SECRET)
        is None
    )
    assert result["description_placeholders"] == {
        CONF_CLIENT_ID: "client-id",
        "redirect_uris": "- `https://example.com/auth/login_callback`\n"
        "- `http://10.10.10.10:8123/auth/login_callback`",
    }

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], UPDATED_INPUT
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert entry.data == UPDATED_DATA
    mock_validate.assert_awaited_once_with(
        hass, get_identity_provider(UPDATED_DATA, {})
    )


@pytest.mark.parametrize(
    ("side_effect", "error"),
    [
        pytest.param(
            IdentityProviderError("cannot_connect"),
            "cannot_connect",
            id="cannot-connect",
        ),
        pytest.param(
            IdentityProviderError("invalid_discovery"),
            "invalid_discovery",
            id="invalid-discovery",
        ),
        pytest.param(
            IdentityProviderError("invalid_client_id"),
            "invalid_config",
            id="invalid-config",
        ),
        pytest.param(Exception("Boom"), "unknown", id="unknown"),
    ],
)
@pytest.mark.usefixtures("oidc_auth", "redirect_url", "mock_setup_entry")
async def test_reconfigure_error_recovers(
    hass: HomeAssistant,
    mock_validate: AsyncMock,
    side_effect: Exception,
    error: str,
) -> None:
    """Test reconfigure errors and recovery."""
    entry = MockConfigEntry(domain=DOMAIN, title="Microsoft account", data=USER_INPUT)
    entry.add_to_hass(hass)

    result = await entry.start_reconfigure_flow(hass)

    mock_validate.side_effect = [side_effect, get_identity_provider(UPDATED_DATA, {})]
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], UPDATED_INPUT
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": error}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], UPDATED_INPUT
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert entry.data == UPDATED_DATA
