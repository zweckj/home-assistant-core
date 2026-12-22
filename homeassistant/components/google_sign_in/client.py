"""Google protocol for Google Sign-In."""

from dataclasses import dataclass

from homeassistant.components.auth import OpenIDConnect

ISSUER = "https://accounts.google.com"
# Google documents ID tokens carrying the issuer without its scheme as well.
ISSUER_WITHOUT_SCHEME = "accounts.google.com"


@dataclass(frozen=True, slots=True, kw_only=True)
class GoogleOpenIDConnect(OpenIDConnect):
    """OpenID Connect with both spellings of Google's issuer."""

    protocol_name = "google_sign_in"
    issuer_aliases = (ISSUER_WITHOUT_SCHEME,)
