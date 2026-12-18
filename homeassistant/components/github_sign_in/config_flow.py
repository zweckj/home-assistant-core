"""Config flow for GitHub Sign-In."""

from homeassistant.components.auth import IdentityProviderConfigFlow

from .const import DOMAIN
from .identity_provider import get_identity_provider

DEVELOPER_SETTINGS_URL = "https://github.com/settings/developers"


class GitHubSignInConfigFlow(IdentityProviderConfigFlow, domain=DOMAIN):
    """Handle a GitHub Sign-In config flow."""

    TITLE = "GitHub"
    USER_PLACEHOLDERS = {"developer_settings_url": DEVELOPER_SETTINGS_URL}
    identity_provider = staticmethod(get_identity_provider)
