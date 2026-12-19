"""Config flow for Microsoft Account Sign-In."""

import probatio

from homeassistant.components.auth import (
    CLIENT_SECRET_SELECTOR,
    IdentityProviderConfigFlow,
)
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET

from .const import DOMAIN
from .identity_provider import get_identity_provider

PORTAL_URL = "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade"


class MicrosoftAccountSignInConfigFlow(IdentityProviderConfigFlow, domain=DOMAIN):
    """Handle a Microsoft Account Sign-In config flow."""

    TITLE = "Microsoft account"
    # Microsoft account IDs are pairwise per application, so only the secret
    # can change without re-linking every account.
    RECONFIGURE_SCHEMA = probatio.Schema(
        {probatio.Required(CONF_CLIENT_SECRET): CLIENT_SECRET_SELECTOR}
    )
    USER_PLACEHOLDERS = {"portal_url": PORTAL_URL}
    RECONFIGURE_PLACEHOLDERS = (CONF_CLIENT_ID,)
    identity_provider = staticmethod(get_identity_provider)
