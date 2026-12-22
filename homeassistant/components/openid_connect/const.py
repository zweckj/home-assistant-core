"""Constants for the OpenID Connect integration."""

DOMAIN = "openid_connect"

CONF_ISSUER = "issuer"
# Always off here; stored so a version that offers it reads every entry alike.
CONF_ALLOW_INSECURE_TRANSPORT = "allow_insecure_transport"

# Shown next to the linked identity, so the user can tell their accounts apart.
ACCOUNT_NAME_CLAIM = "email"
