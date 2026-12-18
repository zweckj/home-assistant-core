"""Microsoft account protocol for Microsoft Account Sign-In."""

from dataclasses import dataclass
from typing import override

from homeassistant.components.auth import IdentityProvider, OidcClient, OpenIDConnect
from homeassistant.core import HomeAssistant

# Personal Microsoft accounts all belong to this tenant.
CONSUMERS_TENANT_ID = "9188040d-6c67-4c5b-b112-36a304b66dad"
ISSUER = f"https://login.microsoftonline.com/{CONSUMERS_TENANT_ID}/v2.0"
# Published under the endpoint name instead of the issuer.
DISCOVERY_URL = (
    "https://login.microsoftonline.com/consumers/v2.0/.well-known/openid-configuration"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class MicrosoftAccountOpenIDConnect(OpenIDConnect):
    """OpenID Connect for personal Microsoft accounts."""

    protocol_name = "microsoft_account_sign_in"

    @override
    def create_client(self, hass: HomeAssistant, spec: IdentityProvider) -> OidcClient:
        """Return the client reading discovery from the consumers endpoint."""
        return OidcClient(
            hass,
            issuer=self.issuer,
            client_id=spec.client_id,
            client_secret=spec.client_secret,
            discovery_url=DISCOVERY_URL,
            scopes=self.scopes,
            account_name_claim=self.account_name_claim,
        )
