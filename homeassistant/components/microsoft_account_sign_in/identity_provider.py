"""Identity provider platform for Microsoft Account Sign-In."""

from collections.abc import Mapping
from typing import Any

from homeassistant.components.auth import AccountPolicy, IdentityProvider
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET

from .client import ISSUER, MicrosoftAccountOpenIDConnect


def get_identity_provider(
    data: Mapping[str, Any], options: Mapping[str, Any]
) -> IdentityProvider:
    """Return the Microsoft Account Sign-In identity provider spec."""
    # Anyone can create a Microsoft account, so these only link.
    return IdentityProvider(
        client_id=data[CONF_CLIENT_ID],
        client_secret=data[CONF_CLIENT_SECRET],
        protocol=MicrosoftAccountOpenIDConnect(
            issuer=ISSUER,
            scopes=("openid", "profile"),
            account_name_claim="preferred_username",
        ),
        accounts=AccountPolicy.LINK,
    )
