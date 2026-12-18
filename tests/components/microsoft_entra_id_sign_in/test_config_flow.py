"""Test the Microsoft Entra ID Sign-In config flow."""

from unittest.mock import AsyncMock, patch

import pytest
from pytest_homeassistant.common import MockConfigEntry

from homeassistant.components.auth import (
    CONF_ACCOUNTS,
    CONF_ADMIN_GROUP,
    CONF_REVALIDATE_INTERVAL,
    IdentityProviderError,
)
from homeassistant.components.microsoft_entra_id_sign_in.config_flow import (
    CONSUMERS_TENANT_ID,
)
from homeassistant.components.microsoft_entra_id_sign_in.const import (
    CONF_TENANT_ID,
    DOMAIN,
)
from homeassistant.config_entries import SOURCE_USER, ConfigFlowResult
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

CLIENT_ID = "client-id"
CLIENT_SECRET = "client-secret"
NEW_CLIENT_SECRET = "new-client-secret"
TENANT_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
TENANT_ID_UPPER = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"
ADMIN_GROUP = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"
USER_INPUT = {
    CONF_TENANT_ID: TENANT_ID,
    CONF_CLIENT_ID: CLIENT_ID,
    CONF_CLIENT_SECRET: CLIENT_SECRET,
}


async def _async_configure_user(
    hass: HomeAssistant, user_input: dict[str, str]
) -> ConfigFlowResult:
    """Start and configure the user flow."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM
    return await hass.config_entries.flow.async_configure(result["flow_id"], user_input)


@pytest.mark.usefixtures("sign_in_external_url", "mock_setup_entry", "oidc_auth")
async def test_user_flow(
    hass: HomeAssistant, mock_validate_identity_provider: AsyncMock
) -> None:
    """Test the user flow creates an entry for the tenant, normalizing its ID."""
    result = await _async_configure_user(
        hass, USER_INPUT | {CONF_TENANT_ID: f" {TENANT_ID_UPPER} "}
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == f"Microsoft Entra ID ({TENANT_ID})"
    assert result["data"] == USER_INPUT
    assert result["result"].unique_id == TENANT_ID
    mock_validate_identity_provider.assert_awaited_once()


@pytest.mark.parametrize(
    ("tenant_id", "error"),
    [
        pytest.param("common", "invalid_tenant_id", id="keyword"),
        pytest.param("example.com", "invalid_tenant_id", id="domain"),
        pytest.param(CONSUMERS_TENANT_ID, "personal_accounts", id="personal-accounts"),
    ],
)
@pytest.mark.usefixtures("sign_in_external_url", "mock_setup_entry", "oidc_auth")
async def test_user_flow_refuses_other_tenants(
    hass: HomeAssistant,
    mock_validate_identity_provider: AsyncMock,
    tenant_id: str,
    error: str,
) -> None:
    """Test only the ID of one organization's tenant is accepted.

    Anyone can create a personal Microsoft account, so that tenant must never
    get the option to create users.
    """
    result = await _async_configure_user(hass, USER_INPUT | {CONF_TENANT_ID: tenant_id})
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {CONF_TENANT_ID: error}
    mock_validate_identity_provider.assert_not_awaited()

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"] == USER_INPUT


@pytest.mark.parametrize(
    ("side_effect", "error"),
    [
        pytest.param(
            IdentityProviderError("cannot_connect"),
            "cannot_connect",
            id="cannot-connect",
        ),
        pytest.param(
            IdentityProviderError("invalid_scopes"),
            "invalid_config",
            id="invalid-config",
        ),
        pytest.param(RuntimeError("boom"), "unknown", id="unknown"),
    ],
)
@pytest.mark.usefixtures("sign_in_external_url", "mock_setup_entry", "oidc_auth")
async def test_user_flow_validation_errors_recover(
    hass: HomeAssistant,
    mock_validate_identity_provider: AsyncMock,
    side_effect: Exception,
    error: str,
) -> None:
    """Test validation errors recover."""
    mock_validate_identity_provider.side_effect = [side_effect, None]

    result = await _async_configure_user(hass, USER_INPUT)
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": error}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"] == USER_INPUT
    assert mock_validate_identity_provider.await_count == 2


@pytest.mark.usefixtures("sign_in_external_url", "oidc_auth")
async def test_user_flow_already_configured(hass: HomeAssistant) -> None:
    """Test already configured abort."""
    entry = MockConfigEntry(domain=DOMAIN, unique_id=TENANT_ID, data=USER_INPUT)
    entry.add_to_hass(hass)

    result = await _async_configure_user(hass, USER_INPUT)

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


@pytest.mark.usefixtures("sign_in_external_url")
async def test_user_flow_identity_providers_disabled(hass: HomeAssistant) -> None:
    """Test identity providers disabled abort."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "identity_providers_disabled"


@pytest.mark.usefixtures("oidc_auth")
async def test_user_flow_no_url_available(hass: HomeAssistant) -> None:
    """Test no URL available abort."""
    with patch(
        "homeassistant.components.auth.identity_provider_flow.async_get_redirect_uris",
        return_value=[],
    ):
        result = await hass.config_entries.flow.async_init(
            DOMAIN, context={"source": SOURCE_USER}
        )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "no_url_available"


@pytest.mark.usefixtures("mock_setup_entry", "oidc_auth")
async def test_reconfigure_success(
    hass: HomeAssistant,
    mock_validate_identity_provider: AsyncMock,
) -> None:
    """Test reconfigure success."""
    entry = MockConfigEntry(domain=DOMAIN, data=USER_INPUT, unique_id=TENANT_ID)
    entry.add_to_hass(hass)

    result = await entry.start_reconfigure_flow(hass)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reconfigure"

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {CONF_CLIENT_SECRET: NEW_CLIENT_SECRET},
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert entry.data == USER_INPUT | {CONF_CLIENT_SECRET: NEW_CLIENT_SECRET}
    mock_validate_identity_provider.assert_awaited_once()


@pytest.mark.parametrize(
    ("side_effect", "error"),
    [
        pytest.param(
            IdentityProviderError("invalid_discovery"),
            "invalid_discovery",
            id="invalid-discovery",
        ),
        pytest.param(RuntimeError("boom"), "unknown", id="unknown"),
    ],
)
@pytest.mark.usefixtures("mock_setup_entry", "oidc_auth")
async def test_reconfigure_error_recovers(
    hass: HomeAssistant,
    mock_validate_identity_provider: AsyncMock,
    side_effect: Exception,
    error: str,
) -> None:
    """Test reconfigure validation error recovers."""
    mock_validate_identity_provider.side_effect = [side_effect, None]
    entry = MockConfigEntry(domain=DOMAIN, data=USER_INPUT, unique_id=TENANT_ID)
    entry.add_to_hass(hass)

    result = await entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {CONF_CLIENT_SECRET: NEW_CLIENT_SECRET},
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": error}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {CONF_CLIENT_SECRET: NEW_CLIENT_SECRET},
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert mock_validate_identity_provider.await_count == 2


@pytest.mark.usefixtures("mock_setup_entry", "oidc_auth")
async def test_options_success(
    hass: HomeAssistant,
    mock_validate_identity_provider: AsyncMock,
) -> None:
    """Test options success."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        data=USER_INPUT,
        unique_id=TENANT_ID,
    )
    entry.add_to_hass(hass)

    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "init"

    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {
            CONF_ACCOUNTS: "provision",
            CONF_ADMIN_GROUP: ADMIN_GROUP,
            CONF_REVALIDATE_INTERVAL: 60,
        },
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"] == {
        CONF_ACCOUNTS: "provision",
        CONF_ADMIN_GROUP: ADMIN_GROUP,
        CONF_REVALIDATE_INTERVAL: 60,
    }
    mock_validate_identity_provider.assert_awaited_once()


@pytest.mark.parametrize(
    ("side_effect", "error"),
    [
        pytest.param(
            IdentityProviderError("invalid_scopes"),
            "invalid_config",
            id="invalid-config",
        ),
        pytest.param(RuntimeError("boom"), "unknown", id="unknown"),
    ],
)
@pytest.mark.usefixtures("mock_setup_entry", "oidc_auth")
async def test_options_errors_recover(
    hass: HomeAssistant,
    mock_validate_identity_provider: AsyncMock,
    side_effect: Exception,
    error: str,
) -> None:
    """Test options errors recover."""
    mock_validate_identity_provider.side_effect = [side_effect, None]
    entry = MockConfigEntry(
        domain=DOMAIN,
        data=USER_INPUT,
        unique_id=TENANT_ID,
    )
    entry.add_to_hass(hass)

    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {
            CONF_ACCOUNTS: "provision",
            CONF_ADMIN_GROUP: "",
            CONF_REVALIDATE_INTERVAL: 60,
        },
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": error}

    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {
            CONF_ACCOUNTS: "provision",
            CONF_ADMIN_GROUP: "",
            CONF_REVALIDATE_INTERVAL: 60,
        },
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"] == {
        CONF_ACCOUNTS: "provision",
        CONF_ADMIN_GROUP: "",
        CONF_REVALIDATE_INTERVAL: 60,
    }
    assert mock_validate_identity_provider.await_count == 2
