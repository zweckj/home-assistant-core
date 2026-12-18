"""Config flow for Microsoft Entra ID Sign-In."""

from collections.abc import Mapping
from typing import Any, override
import uuid

import probatio

from homeassistant.components.auth import (
    ACCOUNT_OPTIONS,
    CLIENT_ID_SELECTOR,
    CLIENT_SECRET_SELECTOR,
    IdentityProviderConfigFlow,
    IdentityProviderFlowError,
    IdentityProviderSetup,
)
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET
from homeassistant.helpers.selector import TextSelector

from .const import CONF_TENANT_ID, DOMAIN
from .identity_provider import get_identity_provider

PORTAL_URL = "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade"
# Personal Microsoft accounts; anyone can create one.
CONSUMERS_TENANT_ID = "9188040d-6c67-4c5b-b112-36a304b66dad"

DATA_SCHEMA = probatio.Schema(
    {
        probatio.Required(CONF_TENANT_ID): TextSelector(),
        probatio.Required(CONF_CLIENT_ID): CLIENT_ID_SELECTOR,
        probatio.Required(CONF_CLIENT_SECRET): CLIENT_SECRET_SELECTOR,
    }
)
# Entra ID account IDs are pairwise per application, so only the secret can
# change without re-linking every account.
RECONFIGURE_SCHEMA = probatio.Schema(
    {probatio.Required(CONF_CLIENT_SECRET): CLIENT_SECRET_SELECTOR}
)


class MicrosoftEntraIdSignInConfigFlow(IdentityProviderConfigFlow, domain=DOMAIN):
    """Handle a config flow for Microsoft Entra ID Sign-In."""

    DATA_SCHEMA = DATA_SCHEMA
    RECONFIGURE_SCHEMA = RECONFIGURE_SCHEMA
    OPTIONS_SCHEMA = probatio.Schema(ACCOUNT_OPTIONS)
    USER_PLACEHOLDERS = {"portal_url": PORTAL_URL}
    RECONFIGURE_PLACEHOLDERS = (CONF_CLIENT_ID, CONF_TENANT_ID)
    identity_provider = staticmethod(get_identity_provider)

    @override
    async def async_resolve_setup(
        self, user_input: Mapping[str, Any]
    ) -> IdentityProviderSetup:
        """Return the entry for the tenant ID."""
        try:
            tenant_id = str(uuid.UUID(user_input[CONF_TENANT_ID].strip()))
        except ValueError:
            raise IdentityProviderFlowError(
                "invalid_tenant_id", field=CONF_TENANT_ID
            ) from None
        if tenant_id == CONSUMERS_TENANT_ID:
            raise IdentityProviderFlowError("personal_accounts", field=CONF_TENANT_ID)
        return IdentityProviderSetup(
            title=f"Microsoft Entra ID ({tenant_id})",
            unique_id=tenant_id,
            data={
                CONF_TENANT_ID: tenant_id,
                CONF_CLIENT_ID: user_input[CONF_CLIENT_ID],
                CONF_CLIENT_SECRET: user_input[CONF_CLIENT_SECRET],
            },
        )
