"""Config flow for Google Sign-In."""

from homeassistant.components.auth import IdentityProviderConfigFlow

from .const import DOMAIN
from .identity_provider import get_identity_provider

CONSOLE_URL = "https://console.cloud.google.com/apis/credentials"


class GoogleSignInConfigFlow(IdentityProviderConfigFlow, domain=DOMAIN):
    """Handle a Google Sign-In config flow."""

    TITLE = "Google"
    USER_PLACEHOLDERS = {"console_url": CONSOLE_URL}
    identity_provider = staticmethod(get_identity_provider)
