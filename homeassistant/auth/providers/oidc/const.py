"""Constants for the OpenID Connect auth provider."""

from collections.abc import Mapping
from datetime import timedelta
from types import MappingProxyType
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

DISCOVERY_PATH: Final = "/.well-known/openid-configuration"

HTTP_TIMEOUT: Final = 30
# Discovery documents and key sets are a few KiB; anything far larger is refused.
MAX_RESPONSE_BYTES: Final = 256 * 1024

DISCOVERY_CACHE_TTL: Final = 3600
JWKS_CACHE_TTL: Final = 3600
# An unknown key id triggers a JWKS refetch, so rate limit it to keep an
# attacker from using bogus tokens to hammer the identity provider.
JWKS_REFETCH_COOLDOWN: Final = 60

# Tolerance for clock drift between Home Assistant and the identity provider.
CLOCK_SKEW_LEEWAY: Final = 30

# Only asymmetric signatures are acceptable for ID tokens. HMAC would let anyone
# holding the client secret mint tokens, and "none" is unsigned entirely. Each
# algorithm maps to the key type (JWK "kty") it verifies with.
ALLOWED_ID_TOKEN_ALGORITHMS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "RS256": "RSA",
        "RS384": "RSA",
        "RS512": "RSA",
        "PS256": "RSA",
        "PS384": "RSA",
        "PS512": "RSA",
        "ES256": "EC",
        "ES384": "EC",
        "ES512": "EC",
        "EdDSA": "OKP",
    }
)
# Mandatory to implement per OpenID Connect Core, assumed when discovery is silent.
DEFAULT_ID_TOKEN_ALGORITHM: Final = "RS256"

# The only PKCE challenge method worth having; "plain" offers no protection.
PKCE_CHALLENGE_METHOD: Final = "S256"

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
