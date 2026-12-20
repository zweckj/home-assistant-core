"""Identity provider clients of the engine, on top of aiooidc.

The protocol itself, with every check of what an identity provider sends,
is in aiooidc. This module binds it to Home Assistant's HTTP session and
turns a sign-in into the identity the engine keys credentials by.
"""

from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import logging
from typing import TYPE_CHECKING, Any, override

from aiooidc.rp import (
    DEFAULT_POLICY,
    ClientAuthMethod,
    OAuth2Client,
    OidcConfigurationError,
    OidcError,
    Policy,
    ProviderMetadata,
    RelyingParty,
    TokenResponse,
    bearer_get_json,
    discover,
)
from yarl import URL

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import DEFAULT_SCOPES

_LOGGER = logging.getLogger(__name__)

_INSECURE_TRANSPORT_POLICY = Policy(allow_insecure_transport=True)


class OidcSignInError(OidcError):
    """Raised when a sign-in returned no usable identity, naming the abort reason."""

    def __init__(self, reason: str, message: str) -> None:
        """Initialize the error."""
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True, kw_only=True, slots=True)
class Identity:
    """Who signed in at the identity provider."""

    subject: str
    account_name: str | None = None
    # The verified ID token claims; None without OpenID Connect.
    claims: dict[str, Any] | None = None


def claim_as_str(value: Any) -> str | None:
    """Return a claim that has to be a string."""
    return value if isinstance(value, str) else None


def _policy(allow_insecure_transport: bool) -> Policy:
    """Return the protocol policy, which only widens the scheme to HTTP."""
    return _INSECURE_TRANSPORT_POLICY if allow_insecure_transport else DEFAULT_POLICY


async def async_discover(
    hass: HomeAssistant, discovery_url: str, *, allow_insecure_transport: bool = False
) -> ProviderMetadata:
    """Fetch and validate provider metadata without enforcing an issuer."""
    return await discover(
        discovery_url,
        session=async_get_clientsession(hass),
        policy=_policy(allow_insecure_transport),
    )


async def async_bearer_get(
    hass: HomeAssistant,
    url: str,
    access_token: str,
    *,
    endpoint: str,
    headers: Mapping[str, str] | None = None,
) -> Any:
    """Fetch a JSON document with a bearer token, refusing redirects."""
    return await bearer_get_json(
        url,
        access_token,
        session=async_get_clientsession(hass),
        headers=headers,
        endpoint=endpoint,
    )


class IdentityClient(ABC):
    """Sign users in at an identity provider."""

    # Keys the credentials of this identity provider, with the subject.
    issuer: str

    @abstractmethod
    async def async_check(self) -> None:
        """Raise OidcError if the identity provider is known to be unusable."""

    @abstractmethod
    async def async_authorize_url(
        self, *, redirect_uri: str, state: str, nonce: str, code_verifier: str
    ) -> str:
        """Return the URL to send the user to."""

    async def async_verify_authorization_issuer(self, iss: str | None) -> None:
        """Check who sent the browser back with the code (RFC 9207).

        All identity providers share one redirect URI, so without this a
        malicious one could get the code of another sent to it.
        """
        if iss is not None and iss != self.issuer:
            raise OidcError("The authorization response comes from another issuer")

    @abstractmethod
    async def async_exchange_code(
        self, *, code: str, redirect_uri: str, code_verifier: str
    ) -> TokenResponse:
        """Exchange an authorization code for tokens."""

    @abstractmethod
    async def async_identity(self, tokens: TokenResponse, *, nonce: str) -> Identity:
        """Return who signed in, raising OidcSignInError."""

    @abstractmethod
    async def async_revoke_token(self, token: str) -> None:
        """Ask the identity provider to revoke a token, ignoring failures."""


class OidcClient(IdentityClient):
    """Sign users in at an OpenID Connect provider."""

    def __init__(
        self,
        hass: HomeAssistant,
        *,
        issuer: str,
        client_id: str,
        client_secret: str | None = None,
        discovery_url: str | None = None,
        scopes: Sequence[str] = DEFAULT_SCOPES,
        issuer_aliases: Sequence[str] = (),
        account_name_claim: str | None = None,
        allow_insecure_transport: bool = False,
    ) -> None:
        """Initialize the client, raising OidcError for a bad argument."""
        self._rp = RelyingParty(
            issuer=issuer,
            client_id=client_id,
            client_secret=client_secret,
            discovery_url=discovery_url,
            scopes=scopes,
            issuer_aliases=issuer_aliases,
            policy=_policy(allow_insecure_transport),
            session=async_get_clientsession(hass),
        )
        self.issuer = issuer
        self.account_name_claim = account_name_claim
        self.allow_insecure_transport = allow_insecure_transport

    @override
    async def async_check(self) -> None:
        """Raise OidcError if the discovery document cannot be read."""
        await self._rp.metadata()

    @override
    async def async_authorize_url(
        self, *, redirect_uri: str, state: str, nonce: str, code_verifier: str
    ) -> str:
        """Return the URL to send the user to."""
        return await self._rp.authorization_url(
            redirect_uri=redirect_uri,
            state=state,
            nonce=nonce,
            code_verifier=code_verifier,
        )

    @override
    async def async_verify_authorization_issuer(self, iss: str | None) -> None:
        """Also require the iss parameter when the provider announces it."""
        await self._rp.verify_authorization_response_issuer(iss)

    @override
    async def async_exchange_code(
        self, *, code: str, redirect_uri: str, code_verifier: str
    ) -> TokenResponse:
        """Exchange an authorization code for tokens."""
        return await self._rp.exchange_code(
            code=code, redirect_uri=redirect_uri, code_verifier=code_verifier
        )

    async def async_refresh_token(self, refresh_token: str) -> TokenResponse:
        """Exchange a refresh token for a fresh set of tokens."""
        return await self._rp.refresh(refresh_token)

    async def async_verify_id_token(
        self, id_token: str, *, nonce: str, access_token: str
    ) -> dict[str, Any]:
        """Verify the ID token of a sign-in and return its claims."""
        return await self._rp.verify_id_token(
            id_token, nonce=nonce, access_token=access_token
        )

    async def async_verify_refreshed_id_token(
        self, id_token: str, *, original_claims: Mapping[str, Any], access_token: str
    ) -> dict[str, Any]:
        """Verify an ID token returned by a refresh against the sign-in's claims."""
        return await self._rp.verify_id_token(
            id_token, original_claims=original_claims, access_token=access_token
        )

    async def async_merge_userinfo(
        self, claims: dict[str, Any], access_token: str
    ) -> dict[str, Any]:
        """Complete the ID token claims with the userinfo endpoint."""
        info = await self._rp.userinfo(access_token, subject=claims["sub"])
        return claims if info is None else info | claims

    @override
    async def async_revoke_token(self, token: str) -> None:
        """Ask the provider to revoke a token, ignoring failures."""
        try:
            await self._rp.revoke(token)
        except OidcError as err:
            _LOGGER.debug("Could not revoke token at the identity provider: %s", err)

    @override
    async def async_identity(self, tokens: TokenResponse, *, nonce: str) -> Identity:
        """Return who the verified ID token names."""
        # aiooidc refuses a code response without an ID token.
        if TYPE_CHECKING:
            assert tokens.id_token is not None
        try:
            claims = await self.async_verify_id_token(
                tokens.id_token, nonce=nonce, access_token=tokens.access_token
            )
        except OidcError as err:
            raise OidcSignInError(
                "invalid_id_token", f"Rejected the ID token: {err}"
            ) from err
        return Identity(
            subject=claims["sub"],
            account_name=claim_as_str(claims.get(self.account_name_claim))
            if self.account_name_claim
            else None,
            claims=claims,
        )


def _require_issuer(issuer: str, *, allow_insecure_transport: bool) -> str:
    """Return an issuer held to the endpoint URL rule of aiooidc."""
    schemes = ("https", "http") if allow_insecure_transport else ("https",)
    try:
        url = URL(issuer)
        valid = (
            url.scheme in schemes
            and bool(url.host)
            and url.user is None
            and url.password is None
            and not url.fragment
        )
    except ValueError:
        valid = False
    if not valid:
        raise OidcConfigurationError(
            "issuer must be an https URL without credentials or a fragment"
        )
    return issuer


class OAuth2IdentityClient(IdentityClient):
    """Sign users in with plain OAuth2 and an account lookup of the subclass.

    Without a signed ID token the identity rests on the access token alone, so
    these accounts can only be linked.
    """

    def __init__(
        self,
        hass: HomeAssistant,
        *,
        issuer: str,
        authorize_url: str,
        token_url: str,
        client_id: str,
        client_secret: str | None,
        scopes: Sequence[str] = (),
        token_auth_method: ClientAuthMethod = ClientAuthMethod.CLIENT_SECRET_BASIC,
        allow_insecure_transport: bool = False,
    ) -> None:
        """Initialize the client, raising OidcError for a bad argument."""
        self.hass = hass
        # aiooidc's OAuth2 client has no issuer, so it is checked here.
        self.issuer = _require_issuer(
            issuer, allow_insecure_transport=allow_insecure_transport
        )
        self._oauth2 = OAuth2Client(
            authorization_endpoint=authorize_url,
            token_endpoint=token_url,
            client_id=client_id,
            client_secret=client_secret,
            scopes=scopes,
            token_endpoint_auth_method=token_auth_method,
            policy=_policy(allow_insecure_transport),
            session=async_get_clientsession(hass),
        )

    @override
    async def async_authorize_url(
        self, *, redirect_uri: str, state: str, nonce: str, code_verifier: str
    ) -> str:
        """Return the URL to send the user to; plain OAuth2 has no nonce."""
        return self._oauth2.authorization_url(
            redirect_uri=redirect_uri, state=state, code_verifier=code_verifier
        )

    @override
    async def async_exchange_code(
        self, *, code: str, redirect_uri: str, code_verifier: str
    ) -> TokenResponse:
        """Exchange an authorization code for tokens."""
        return await self._oauth2.exchange_code(
            code=code, redirect_uri=redirect_uri, code_verifier=code_verifier
        )

    @override
    async def async_check(self) -> None:
        """Do nothing; plain OAuth2 publishes nothing to check before a sign-in."""

    @abstractmethod
    async def async_fetch_identity(self, access_token: str) -> tuple[str, str | None]:
        """Return the subject and the optional account name for an access token."""

    @override
    async def async_identity(self, tokens: TokenResponse, *, nonce: str) -> Identity:
        """Return the account the access token belongs to."""
        try:
            subject, account_name = await self.async_fetch_identity(tokens.access_token)
        except OidcError as err:
            raise OidcSignInError(
                "authorize_failed", f"Could not look up the account: {err}"
            ) from err
        return Identity(subject=subject, account_name=account_name)

    @override
    async def async_revoke_token(self, token: str) -> None:
        """Do nothing; the access token is discarded after the lookup."""
