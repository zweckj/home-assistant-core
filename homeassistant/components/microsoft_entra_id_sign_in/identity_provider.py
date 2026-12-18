"""Identity provider platform for Microsoft Entra ID Sign-In."""

from collections.abc import Mapping
from typing import Any

from homeassistant.components.auth import (
    AccountPolicy,
    IdentityProvider,
    OpenIDConnect,
    account_options,
)
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET

from .const import BASE_URL, CONF_TENANT_ID


def get_identity_provider(
    data: Mapping[str, Any], options: Mapping[str, Any]
) -> IdentityProvider:
    """Return the identity provider spec for one Entra ID tenant."""
    accounts = account_options(options)
    scopes: tuple[str, ...] = ("openid", "profile")
    if accounts.accounts is AccountPolicy.PROVISION:
        # Without a refresh token, revalidating would sign everybody out.
        scopes += ("offline_access",)

    return IdentityProvider(
        client_id=data[CONF_CLIENT_ID],
        client_secret=data[CONF_CLIENT_SECRET],
        protocol=OpenIDConnect(
            # The issuer names the tenant, so it admits no other tenant.
            issuer=f"{BASE_URL}/{data[CONF_TENANT_ID]}/v2.0",
            scopes=scopes,
            account_name_claim="preferred_username",
            username_claim="preferred_username",
            display_name_claim="name",
            admin_group=accounts.admin_group,
        ),
        accounts=accounts.accounts,
        revalidate_interval=accounts.revalidate_interval,
    )
