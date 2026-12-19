"""Constants for the OpenID Connect auth provider."""

from typing import Final

PROVIDER_TYPE: Final = "oidc"

STORAGE_VERSION: Final = 1
STORAGE_KEY: Final = "auth_provider.oidc"

# Keys of the credential data that identify a user at the identity provider.
# A subject is only unique within an issuer, so both are needed.
CONF_ISSUER: Final = "issuer"
CONF_SUBJECT: Final = "subject"

DEFAULT_SCOPES: Final = ("openid", "profile", "email")
