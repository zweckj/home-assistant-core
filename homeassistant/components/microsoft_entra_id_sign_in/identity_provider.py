"""Identity provider platform for Microsoft Entra ID Sign-In."""

from collections.abc import Mapping
from datetime import timedelta
from typing import Any

from homeassistant.components.auth import (
    AccountPolicy,
    Equals,
    IdentityProvider,
    OpenIDConnect,
)
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET

from .const import (
    BASE_URL,
    CONF_ACCOUNTS,
    CONF_ADMIN_GROUP,
    CONF_REVALIDATE_INTERVAL,
    CONF_TENANT_ID,
    DEFAULT_REVALIDATE_INTERVAL,
)


def get_identity_provider(
    data: Mapping[str, Any], options: Mapping[str, Any]
) -> IdentityProvider:
    """Return the identity provider spec for one Entra ID tenant."""
    tenant_id = data[CONF_TENANT_ID]
    accounts = AccountPolicy(options.get(CONF_ACCOUNTS, AccountPolicy.LINK))
    scopes: tuple[str, ...] = ("openid", "profile")
    admin_group: str | None = None
    revalidate_interval: timedelta | None = None
    if accounts is AccountPolicy.PROVISION:
        # Without a refresh token, revalidating would sign everybody out.
        scopes += ("offline_access",)
        admin_group = options.get(CONF_ADMIN_GROUP) or None
        revalidate_interval = timedelta(
            minutes=options.get(CONF_REVALIDATE_INTERVAL, DEFAULT_REVALIDATE_INTERVAL)
        )

    return IdentityProvider(
        client_id=data[CONF_CLIENT_ID],
        client_secret=data[CONF_CLIENT_SECRET],
        protocol=OpenIDConnect(
            issuer=f"{BASE_URL}/{tenant_id}/v2.0",
            required_claims={"tid": Equals(value=tenant_id)},
            scopes=scopes,
            account_name_claim="preferred_username",
            username_claim="preferred_username",
            display_name_claim="name",
            admin_group=admin_group,
        ),
        accounts=accounts,
        revalidate_interval=revalidate_interval,
    )
