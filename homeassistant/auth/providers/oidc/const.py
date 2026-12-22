"""Constants for the OpenID Connect auth provider."""

from datetime import timedelta
from typing import Final

PROVIDER_TYPE: Final = "oidc"

STORAGE_VERSION: Final = 1
STORAGE_KEY: Final = "auth_provider.oidc"

# Keys of the credential data that identify a user at the identity provider.
# A subject is only unique within an issuer, so both are needed.
CONF_ISSUER: Final = "issuer"
CONF_SUBJECT: Final = "subject"

DEFAULT_SCOPES: Final = ("openid", "profile", "email")
DEFAULT_USERNAME_CLAIM: Final = "preferred_username"
DEFAULT_DISPLAY_NAME_CLAIM: Final = "name"

GROUPS_CLAIM: Final = "groups"

# How long a Home Assistant session may live before the identity provider has to
# confirm that the user is still allowed to sign in.
DEFAULT_REVALIDATE_INTERVAL: Final = 86400
MIN_REVALIDATE_INTERVAL: Final = 300
MAX_REVALIDATE_INTERVAL: Final = 30 * 86400

# Try the silent refresh once this fraction of the interval has elapsed, leaving
# room to retry before the session is hard expired.
REVALIDATE_REFRESH_RATIO: Final = 0.5
REVALIDATE_CHECK_INTERVAL: Final = timedelta(minutes=1)

# Outlives the ten minute authorization code, so a code exchanged at the last
# moment still finds its session.
UNCLAIMED_SESSION_TIMEOUT: Final = timedelta(minutes=11)
