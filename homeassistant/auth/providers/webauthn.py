"""WebAuthn authentication provider for Home Assistant."""

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
import logging
from time import monotonic, time
from typing import Any, Final, NamedTuple, Self, override

import probatio
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.bytes_to_base64url import bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.options_to_json_dict import options_to_json_dict
from webauthn.helpers.parse_authentication_credential_json import (
    parse_authentication_credential_json,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialCreationOptions,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialRequestOptions,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
import yarl

from homeassistant.const import CONF_ID
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.json import json_dumps
from homeassistant.helpers.network import get_cloud_urls, is_hass_url
from homeassistant.util.network import is_ip_address

from .. import LastLoginMethodError
from ..auth_store import AuthStore
from ..models import AuthFlowContext, AuthFlowResult, Credentials, User, UserMeta
from . import (
    AUTH_PROVIDER_SCHEMA,
    AUTH_PROVIDERS,
    AuthProvider,
    InvalidStepUpError,
    LoginFlow,
    StepUpUnavailableError,
)

_LOGGER = logging.getLogger(__name__)

WEBAUTHN_PROVIDER_TYPE: Final = "webauthn"

# WebAuthn recommends 5 to 10 minutes when user verification is required.
CEREMONY_TIMEOUT_MS: Final = 300000
# Bounds the auth store and the allow list of a step up.
MAX_PASSKEYS_PER_USER: Final = 20

CONF_RP_NAME: Final = "rp_name"
CONF_AUTHENTICATION_CREDENTIAL: Final = "authentication_credential"
CONF_CREDENTIAL_ID: Final = "credential_id"

DEFAULT_CREDENTIAL_NAME: Final = "Passkey"


def _disallow_id(conf: dict[str, Any]) -> dict[str, Any]:
    """Disallow ID in config."""
    if CONF_ID in conf:
        raise probatio.Invalid("ID is not allowed for the webauthn auth provider.")

    return conf


CONFIG_SCHEMA = probatio.All(
    AUTH_PROVIDER_SCHEMA.extend(
        {
            probatio.Optional(CONF_RP_NAME, default="Home Assistant"): str,
        }
    ),
    _disallow_id,
)


class _RelyingParty(NamedTuple):
    """Relying party a WebAuthn ceremony runs for."""

    id: str
    origin: str


@callback
def _async_relying_party(hass: HomeAssistant, origin: str | None) -> _RelyingParty:
    """Return the relying party for an origin, which must be HTTPS and not an IP."""
    if origin is None:
        raise InvalidOriginError("No origin to run a WebAuthn ceremony for.")
    try:
        url = yarl.URL(origin).origin()
    except ValueError as err:
        raise InvalidOriginError(f"Cannot use {origin} for WebAuthn.") from err

    # The ASCII form: browsers hash the punycode of an internationalized host.
    host = url.raw_host
    if url.scheme != "https" or host is None or is_ip_address(host):
        raise InvalidOriginError(f"Cannot use {origin} for WebAuthn.")

    if not is_hass_url(hass, str(url)):
        raise InvalidOriginError(f"{origin} is not a known Home Assistant URL.")

    return _RelyingParty(host, str(url))


class _PendingChallenge(NamedTuple):
    """The challenge of a ceremony and when it runs out."""

    challenge: bytes
    # The timeout in the options is only a hint to the client. Monotonic.
    expires_at: float

    @classmethod
    def of(
        cls,
        options: PublicKeyCredentialCreationOptions | PublicKeyCredentialRequestOptions,
    ) -> Self:
        """Return the pending challenge of ceremony options."""
        return cls(options.challenge, monotonic() + CEREMONY_TIMEOUT_MS / 1000)

    @property
    def expired(self) -> bool:
        """Return if the ceremony ran out."""
        return monotonic() > self.expires_at


@callback
def _async_served_relying_party_ids(hass: HomeAssistant) -> set[str]:
    """Return the relying party IDs a passkey ceremony can currently run for."""
    bases = [hass.config.internal_url, hass.config.external_url, *get_cloud_urls(hass)]

    rp_ids: set[str] = set()
    for base in bases:
        try:
            rp_ids.add(_async_relying_party(hass, base).id)
        except InvalidAuthError:
            continue
    return rp_ids


@dataclass(kw_only=True)
class WebAuthnCredential:
    """A passkey, as stored in the data of its credentials."""

    credential_id: str
    rp_id: str
    credential_public_key: str
    sign_count: int
    name: str = DEFAULT_CREDENTIAL_NAME
    created_at: float = field(default_factory=time)
    # None until the passkey first signs in.
    last_used_at: float | None = None

    def as_meta(self) -> dict[str, Any]:
        """Return what the user may see of the passkey."""
        return {
            "credential_id": self.credential_id,
            "rp_id": self.rp_id,
            "name": self.name,
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
        }


class InvalidAuthError(HomeAssistantError):
    """Raised when submitting invalid authentication."""


class InvalidOriginError(InvalidAuthError):
    """Raised when a ceremony can't run for the origin of the request."""


class TooManyPasskeysError(HomeAssistantError):
    """Raised when a user already has as many passkeys as allowed."""


class CredentialNotFoundError(HomeAssistantError):
    """Raised when submitting invalid credential."""


class CredentialAlreadyRegisteredError(HomeAssistantError):
    """Raised when a credential ID is already registered."""


@AUTH_PROVIDERS.register(WEBAUTHN_PROVIDER_TYPE)
class WebAuthnProvider(AuthProvider):
    """WebAuthn authentication provider for Home Assistant.

    Every passkey is its own credentials, which store it in their data.
    """

    DEFAULT_TITLE = "WebAuthn Provider"

    def __init__(
        self, hass: HomeAssistant, store: AuthStore, config: dict[str, Any]
    ) -> None:
        """Initialize an auth provider."""
        super().__init__(hass, store, config)
        # The credential ID of every registered passkey, for the synchronous
        # login check and to refuse a passkey registered twice.
        self._credential_ids: set[str] = set()
        # The pending ceremonies, by user ID.
        self._pending_registrations: dict[str, _PendingChallenge] = {}
        self._pending_step_ups: dict[str, _PendingChallenge] = {}

    @property
    @override
    def support_step_up(self) -> bool:
        """Return that a signed in user can re-verify with a passkey."""
        return True

    @property
    @override
    def support_multiple_credentials(self) -> bool:
        """Return True, as every passkey has its own credentials."""
        return True

    @override
    async def async_initialize(self) -> None:
        """Initialize the auth provider."""
        self._credential_ids = {
            credentials.data[CONF_CREDENTIAL_ID]
            for credentials in await self.async_credentials()
        }

    @override
    async def async_login_flow(
        self, context: AuthFlowContext | None
    ) -> WebAuthnLoginFlow:
        """Return a flow to login."""
        return WebAuthnLoginFlow(self)

    @callback
    @override
    def async_can_start_login(self, context: AuthFlowContext) -> bool:
        """Return if anybody has a passkey to sign in with.

        Browsers send no Origin when listing the providers, so whether it can be
        used from there is only checked when the flow starts.
        """
        return bool(self._credential_ids)

    @callback
    @override
    def async_is_fallback_login(self, credentials: Credentials) -> bool:
        """Return if the passkey is one this instance can still sign in with."""
        return credentials.data["rp_id"] in _async_served_relying_party_ids(self.hass)

    @callback
    def _async_passkeys(self, user: User) -> list[Credentials]:
        """Return the credentials of the user's passkeys."""
        return [
            credentials
            for credentials in user.credentials
            if credentials.auth_provider_type == self.type
            and credentials.auth_provider_id == self.id
        ]

    @callback
    def _async_passkey(self, user: User, credential_id: str) -> Credentials | None:
        """Return the credentials of one of the user's passkeys."""
        for credentials in self._async_passkeys(user):
            if credentials.data[CONF_CREDENTIAL_ID] == credential_id:
                return credentials
        return None

    @callback
    def _async_descriptors(
        self, user: User, rp_id: str
    ) -> list[PublicKeyCredentialDescriptor]:
        """Return the descriptors of the user's passkeys for a relying party."""
        return [
            PublicKeyCredentialDescriptor(
                id=base64url_to_bytes(credentials.data[CONF_CREDENTIAL_ID])
            )
            for credentials in self._async_passkeys(user)
            if credentials.data["rp_id"] == rp_id
        ]

    async def async_start_registration(
        self, user: User, origin: str | None
    ) -> dict[str, Any]:
        """Return the options the client needs to create a passkey."""
        relying_party = _async_relying_party(self.hass, origin)
        if len(self._async_passkeys(user)) >= MAX_PASSKEYS_PER_USER:
            raise TooManyPasskeysError(
                f"A user can have at most {MAX_PASSKEYS_PER_USER} passkeys."
            )

        options = generate_registration_options(
            rp_name=self.config[CONF_RP_NAME],
            rp_id=relying_party.id,
            # Returned as the user handle on login, identifying the account.
            user_id=user.id.encode(),
            user_name=user.name or user.id,
            exclude_credentials=self._async_descriptors(user, relying_party.id),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            timeout=CEREMONY_TIMEOUT_MS,
        )
        self._pending_registrations[user.id] = _PendingChallenge.of(options)
        return options_to_json_dict(options)

    async def async_verify_registration(
        self,
        user: User,
        credential: dict[str, Any],
        origin: str | None,
        name: str | None = None,
    ) -> None:
        """Complete the registration of a new WebAuthn credential."""
        relying_party = _async_relying_party(self.hass, origin)
        pending = self._pending_registrations.pop(user.id, None)
        if pending is None or pending.expired:
            raise InvalidAuthError("No pending registration found for user.")

        try:
            verification = verify_registration_response(
                credential=credential,
                expected_challenge=pending.challenge,
                expected_rp_id=relying_party.id,
                expected_origin=relying_party.origin,
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError) as err:
            raise InvalidAuthError("Registration failed.") from err

        passkey = WebAuthnCredential(
            credential_id=bytes_to_base64url(verification.credential_id),
            name=name or DEFAULT_CREDENTIAL_NAME,
            rp_id=relying_party.id,
            credential_public_key=bytes_to_base64url(
                verification.credential_public_key
            ),
            sign_count=verification.sign_count,
        )

        # Claimed before linking awaits, so two registrations cannot race.
        if passkey.credential_id in self._credential_ids:
            raise CredentialAlreadyRegisteredError("Credential is already registered.")
        self._credential_ids.add(passkey.credential_id)
        try:
            await self.hass.auth.async_link_user(
                user, self.async_create_credentials(asdict(passkey))
            )
        except BaseException:
            self._credential_ids.discard(passkey.credential_id)
            raise

    @override
    async def async_will_remove_credentials(self, credentials: Credentials) -> None:
        """Forget the passkey when its credentials are removed."""
        self._credential_ids.discard(credentials.data[CONF_CREDENTIAL_ID])

    @callback
    def async_start_authentication(
        self, origin: str | None, user: User | None = None
    ) -> tuple[_PendingChallenge, dict[str, Any]]:
        """Return the challenge and the options of a passkey sign-in.

        With a user, only their passkeys for this relying party are offered.
        """
        relying_party = _async_relying_party(self.hass, origin)
        allow_credentials: list[PublicKeyCredentialDescriptor] | None = None
        if user is not None:
            allow_credentials = self._async_descriptors(user, relying_party.id)
            # An empty list would let the browser offer any passkey.
            if not allow_credentials:
                raise InvalidAuthError(
                    f"No passkey of this user for {relying_party.id}."
                )
        options = generate_authentication_options(
            rp_id=relying_party.id,
            allow_credentials=allow_credentials,
            user_verification=UserVerificationRequirement.REQUIRED,
            timeout=CEREMONY_TIMEOUT_MS,
        )
        return _PendingChallenge.of(options), options_to_json_dict(options)

    async def async_verify_authentication(
        self,
        credential: str | dict[str, Any],
        challenge: bytes,
        origin: str | None,
        user: User | None = None,
    ) -> Credentials:
        """Complete the authentication process and return the passkey used.

        Without a user, the user handle of the passkey names them.
        """
        relying_party = _async_relying_party(self.hass, origin)
        try:
            # A malformed user handle raises a ValueError.
            parsed = parse_authentication_credential_json(credential)
            user_id = (
                None
                if parsed.response.user_handle is None
                else parsed.response.user_handle.decode()
            )
        except (WebAuthnException, ValueError) as err:
            raise InvalidAuthError("Malformed credential.") from err
        if user is None:
            if user_id is None:
                raise InvalidAuthError("Credential is not discoverable.")
            user = await self.hass.auth.async_get_user(user_id)
        # Only an empty allow list guarantees a user handle, so it is optional
        # when the user is known, but must not name another one.
        elif user_id is not None and user_id != user.id:
            raise InvalidAuthError("Passkey does not belong to this user.")

        # The user and the credential ID have to name the same passkey.
        if (
            user is None
            or (credentials := self._async_passkey(user, parsed.id)) is None
        ):
            raise InvalidAuthError("No registered credentials found for user.")
        passkey = WebAuthnCredential(**credentials.data)

        try:
            response = verify_authentication_response(
                credential=parsed,
                expected_challenge=challenge,
                expected_rp_id=relying_party.id,
                expected_origin=relying_party.origin,
                credential_public_key=base64url_to_bytes(passkey.credential_public_key),
                credential_current_sign_count=passkey.sign_count,
                require_user_verification=True,
            )
        # A stored key that is not on its curve raises a ValueError.
        except (WebAuthnException, ValueError) as err:
            raise InvalidAuthError("Authentication failed.") from err

        passkey.sign_count = response.new_sign_count
        passkey.last_used_at = time()
        self.hass.auth.async_update_user_credentials_data(credentials, asdict(passkey))
        return credentials

    @callback
    @override
    def async_can_step_up(self, user: User, context: AuthFlowContext) -> bool:
        """Return if the user has a passkey for the host they are on."""
        try:
            relying_party = _async_relying_party(self.hass, context.get("origin"))
        except InvalidAuthError:
            return False
        return bool(self._async_descriptors(user, relying_party.id))

    @override
    async def async_start_step_up(
        self, user: User, context: AuthFlowContext | None
    ) -> dict[str, Any]:
        """Return the options the client needs to build a passkey proof."""
        try:
            pending, options = self.async_start_authentication(
                context.get("origin") if context else None, user
            )
        except InvalidAuthError as err:
            raise StepUpUnavailableError(str(err)) from err
        self._pending_step_ups[user.id] = pending
        return options

    @override
    async def async_verify_step_up(
        self, user: User, data: Mapping[str, Any], context: AuthFlowContext | None
    ) -> None:
        """Verify a passkey proof from an already signed in user."""
        origin = context.get("origin") if context else None
        # Checked first, so a request from elsewhere doesn't use up the challenge.
        try:
            _async_relying_party(self.hass, origin)
        except InvalidAuthError as err:
            raise InvalidStepUpError("No origin to verify a passkey against.") from err

        pending = self._pending_step_ups.pop(user.id, None)
        if pending is None or pending.expired:
            raise InvalidStepUpError("No pending step up challenge for user.")

        if (credential := data.get(CONF_AUTHENTICATION_CREDENTIAL)) is None:
            raise InvalidStepUpError("No credential to verify.")

        # A passkey proves whoever holds it, so it has to be one of this user's.
        try:
            await self.async_verify_authentication(
                credential, pending.challenge, origin, user
            )
        except InvalidAuthError as err:
            raise InvalidStepUpError("Passkey step up failed.") from err

    async def async_delete_credential(self, user: User, credential_id: str) -> None:
        """Delete a registered credential."""
        if (credentials := self._async_passkey(user, credential_id)) is None:
            raise CredentialNotFoundError("Credential not found.")

        # A passkey for a relying party this instance no longer serves can't sign
        # in, so it doesn't protect the account and can always go.
        if self.async_is_fallback_login(
            credentials
        ) and not self.hass.auth.async_has_other_login_method(user, credentials):
            raise LastLoginMethodError(
                "Cannot delete the last passkey without another way to log in."
            )

        await self.hass.auth.async_remove_credentials(credentials)

    @callback
    def async_list_credentials(self, user: User) -> list[WebAuthnCredential]:
        """Return the passkeys of a user."""
        return [
            WebAuthnCredential(**credentials.data)
            for credentials in self._async_passkeys(user)
        ]

    @callback
    def async_rename_credential(
        self, user: User, credential_id: str, new_name: str
    ) -> None:
        """Rename a registered credential for a user."""
        if (credentials := self._async_passkey(user, credential_id)) is None:
            raise CredentialNotFoundError("Credential not found.")
        self.hass.auth.async_update_user_credentials_data(
            credentials, {**credentials.data, "name": new_name}
        )

    @override
    async def async_user_meta_for_credentials(
        self, credentials: Credentials
    ) -> UserMeta:
        """Refuse, as only an existing user can register a passkey."""
        raise NotImplementedError


class WebAuthnLoginFlow(LoginFlow[WebAuthnProvider]):
    """Handler for the login flow."""

    _pending: _PendingChallenge

    @override
    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> AuthFlowResult:
        """Initialize the login flow."""
        errors: dict[str, str] = {}
        # Client supplied, so the origin is checked again for every ceremony.
        origin = self.context.get("origin")

        if user_input is not None:
            if self._pending.expired:
                _LOGGER.debug("Passkey login rejected: challenge expired")
                errors["base"] = "invalid_auth"
            else:
                try:
                    credentials = await self._auth_provider.async_verify_authentication(
                        user_input[CONF_AUTHENTICATION_CREDENTIAL],
                        self._pending.challenge,
                        origin,
                    )
                except InvalidAuthError as err:
                    _LOGGER.debug("Passkey login rejected: %s", err, exc_info=True)
                    errors["base"] = "invalid_auth"
                else:
                    return await self.async_finish(credentials)

        try:
            self._pending, options = self._auth_provider.async_start_authentication(
                origin
            )
        except InvalidAuthError as err:
            _LOGGER.debug("Cannot offer a passkey login: %s", err)
            return self.async_abort(reason="invalid_origin")

        return self.async_show_form(
            step_id="init",
            data_schema=probatio.Schema(
                {
                    probatio.Required(CONF_AUTHENTICATION_CREDENTIAL): str,
                }
            ),
            description_placeholders={"webauthn_options": json_dumps(options)},
            errors=errors,
        )
