"""WebAuthn authentication provider for Home Assistant."""

from collections.abc import Mapping
from contextlib import suppress
from dataclasses import asdict, dataclass, field
import logging
from time import time
from typing import Any, Final, NamedTuple, cast, override

import probatio
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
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
from homeassistant.helpers.network import NoURLAvailableError, get_url, is_hass_url
from homeassistant.util.network import is_ip_address

from ..auth_store import AuthStore
from ..models import AuthFlowContext, AuthFlowResult, Credentials, User, UserMeta
from . import (
    AUTH_PROVIDER_SCHEMA,
    AUTH_PROVIDERS,
    AuthProvider,
    InvalidStepUpError,
    LoginFlow,
)

_LOGGER = logging.getLogger(__name__)

WEBAUTHN_PROVIDER_TYPE: Final = "webauthn"

SIGN_IN_TIMEOUT_MS: Final = 60000
REGISTER_TIMEOUT_MS: Final = 60000

CONF_RP_NAME: Final = "rp_name"
CONF_AUTHENTICATION_CREDENTIAL: Final = "authentication_credential"
CONF_CREDENTIAL_ID: Final = "credential_id"

DEFAULT_CREDENTIAL_NAME: Final = "Passkey"

# The companion apps are associated with this domain, so a passkey they create
# survives moving to a new device.
RESTORE_RP_ID: Final = "my.home-assistant.io"
RESTORE_ORIGINS: Final[list[str]] = [f"https://{RESTORE_RP_ID}"]
# Every installation shares that relying party and nothing in a restore
# assertion names the instance it was made for, so a sign in could be relayed
# from one instance to another. Held back until a login path binds assertions.
RESTORE_KEYS_ENABLED: Final = False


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
    # Also list because iOS and Android report the ceremony under different origins.
    origin: str | list[str]


@callback
def _async_relying_party(
    hass: HomeAssistant, origin: str | None, restore: bool = False
) -> _RelyingParty:
    """Return the relying party for a restore key or an HTTPS browser origin."""
    if restore:
        if not RESTORE_KEYS_ENABLED:
            raise InvalidAuthError("Restore keys are not available yet.")
        return _RelyingParty(RESTORE_RP_ID, RESTORE_ORIGINS)
    if origin is None:
        raise InvalidAuthError("No origin to run a WebAuthn ceremony for.")
    try:
        url = yarl.URL(origin).origin()
    except ValueError as err:
        raise InvalidAuthError(f"Cannot use {origin} for WebAuthn.") from err

    if url.scheme != "https" or url.host is None or is_ip_address(url.host):
        raise InvalidAuthError(f"Cannot use {origin} for WebAuthn.")

    if not is_hass_url(hass, str(url)):
        raise InvalidAuthError(f"{origin} is not a known Home Assistant URL.")

    return _RelyingParty(url.host, str(url))


@callback
def _async_served_relying_party_ids(hass: HomeAssistant) -> set[str]:
    """Return the relying party IDs a passkey ceremony can currently run for."""
    bases = [hass.config.internal_url, hass.config.external_url]
    with suppress(NoURLAvailableError):
        bases.append(get_url(hass, require_cloud=True))

    rp_ids: set[str] = set()
    for base in bases:
        if base is None:
            continue
        try:
            rp_ids.add(_async_relying_party(hass, base).id)
        except InvalidAuthError:
            continue
    return rp_ids


@callback
def async_get_provider(hass: HomeAssistant) -> WebAuthnProvider:
    """Get the provider."""
    for prv in hass.auth.auth_providers:
        if prv.type == WEBAUTHN_PROVIDER_TYPE:
            return cast(WebAuthnProvider, prv)
    raise RuntimeError("Provider not found")


@dataclass(kw_only=True)
class WebAuthnCredentialMeta:
    """Class to hold WebAuthn credential metadata."""

    credential_id: str
    rp_id: str
    name: str = DEFAULT_CREDENTIAL_NAME
    created_at: float = field(default_factory=time)
    last_used_at: float = field(default_factory=time)


@dataclass(kw_only=True)
class WebAuthnCredential(WebAuthnCredentialMeta):
    """A passkey, as stored in the data of its credentials."""

    credential_public_key: str
    sign_count: int


class InvalidAuthError(HomeAssistantError):
    """Raised when submitting invalid authentication."""


class CredentialNotFoundError(HomeAssistantError):
    """Raised when submitting invalid credential."""


class CredentialAlreadyRegisteredError(HomeAssistantError):
    """Raised when a credential ID is already registered."""


class LastLoginMethodError(HomeAssistantError):
    """Raised when deleting a credential would lock the user out."""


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
        # Challenge and deadline of each user's pending ceremony.
        self._pending_registration_challenges: dict[str, tuple[bytes, float]] = {}
        self._pending_step_up_challenges: dict[str, tuple[bytes, float]] = {}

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
        """Return if anybody has a passkey to sign in with."""
        return bool(self._credential_ids)

    @callback
    @override
    def async_can_login_with_credentials(self, credentials: Credentials) -> bool:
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
        """Return the user's passkeys for a relying party, as the client names them."""
        return [
            PublicKeyCredentialDescriptor(
                id=base64url_to_bytes(credentials.data[CONF_CREDENTIAL_ID])
            )
            for credentials in self._async_passkeys(user)
            if credentials.data["rp_id"] == rp_id
        ]

    async def async_start_registration(
        self, user: User, origin: str | None, restore: bool = False
    ) -> PublicKeyCredentialCreationOptions:
        """Register a new WebAuthn credential."""
        relying_party = _async_relying_party(self.hass, origin, restore)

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
            timeout=REGISTER_TIMEOUT_MS,
        )

        self._pending_registration_challenges[user.id] = (
            options.challenge,
            time() + REGISTER_TIMEOUT_MS / 1000,
        )

        _LOGGER.debug(
            "Registration options for %s: %s", user.id, options_to_json(options)
        )
        return options

    async def async_verify_registration(
        self,
        user: User,
        credential: dict[str, Any],
        origin: str | None,
        name: str | None = None,
        restore: bool = False,
    ) -> None:
        """Complete the registration of a new WebAuthn credential."""
        pending = self._pending_registration_challenges.pop(user.id, None)
        # The timeout in the options is only a hint to the client.
        if pending is None or time() > pending[1]:
            raise InvalidAuthError("No pending registration found for user.")
        challenge = pending[0]

        relying_party = _async_relying_party(self.hass, origin, restore)

        try:
            verification = verify_registration_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=relying_party.id,
                expected_origin=relying_party.origin,
                require_user_verification=True,
            )
        except WebAuthnException as err:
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
        """Drop the passkey and its sessions when its credentials are removed."""
        await self.hass.auth.async_remove_refresh_tokens_for_credentials(credentials)
        self._credential_ids.discard(credentials.data[CONF_CREDENTIAL_ID])

    async def async_start_authentication(
        self, origin: str | None, restore: bool = False
    ) -> PublicKeyCredentialRequestOptions:
        """Start the authentication process."""

        options = generate_authentication_options(
            rp_id=_async_relying_party(self.hass, origin, restore).id,
            user_verification=UserVerificationRequirement.REQUIRED,
            timeout=SIGN_IN_TIMEOUT_MS,
        )
        _LOGGER.debug("Authentication options: %s", options_to_json(options))
        return options

    async def async_verify_authentication(
        self,
        credential: str | dict[str, Any],
        challenge: bytes,
        origin: str | None,
        restore: bool = False,
    ) -> Credentials:
        """Complete the authentication process and return the passkey used."""

        try:
            parsed = parse_authentication_credential_json(credential)
        except WebAuthnException as err:
            raise InvalidAuthError("Malformed credential.") from err

        if (user_handle := parsed.response.user_handle) is None:
            raise InvalidAuthError("Credential is not discoverable.")

        try:
            user_id = user_handle.decode()
        except UnicodeDecodeError as err:
            raise InvalidAuthError("Invalid user handle.") from err

        relying_party = _async_relying_party(self.hass, origin, restore)

        # The user handle and the credential ID have to name the same passkey.
        if (user := await self.hass.auth.async_get_user(user_id)) is None or (
            credentials := self._async_passkey(user, parsed.id)
        ) is None:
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
        except WebAuthnException as err:
            raise InvalidAuthError("Authentication failed.") from err

        passkey.sign_count = response.new_sign_count
        passkey.last_used_at = time()
        self.hass.auth.async_update_user_credentials_data(credentials, asdict(passkey))
        return credentials

    @override
    async def async_start_step_up(
        self, user: User, context: AuthFlowContext | None
    ) -> dict[str, Any]:
        """Return the options the client needs to build a passkey proof."""
        context = context or AuthFlowContext()
        relying_party = _async_relying_party(
            self.hass, context.get("origin"), context.get("restore", False)
        )
        options = generate_authentication_options(
            rp_id=relying_party.id,
            # The user is known here, so only their own passkeys are offered.
            allow_credentials=self._async_descriptors(user, relying_party.id),
            user_verification=UserVerificationRequirement.REQUIRED,
            timeout=SIGN_IN_TIMEOUT_MS,
        )
        self._pending_step_up_challenges[user.id] = (
            options.challenge,
            time() + SIGN_IN_TIMEOUT_MS / 1000,
        )
        return options_to_json_dict(options)

    @override
    async def async_verify_step_up(
        self, user: User, data: Mapping[str, Any], context: AuthFlowContext | None
    ) -> None:
        """Verify a passkey proof from an already signed in user."""
        context = context or AuthFlowContext()
        origin = context.get("origin")
        restore = context.get("restore", False)
        if origin is None and not restore:
            raise InvalidStepUpError("No origin to verify a passkey against.")

        challenge = self._pending_step_up_challenges.pop(user.id, None)
        # The timeout in the options is only a hint to the client.
        if challenge is None or time() > challenge[1]:
            raise InvalidStepUpError("No pending step up challenge for user.")

        if (credential := data.get(CONF_AUTHENTICATION_CREDENTIAL)) is None:
            raise InvalidStepUpError("No credential to verify.")

        try:
            credentials = await self.async_verify_authentication(
                credential, challenge[0], origin, restore
            )
        except InvalidAuthError as err:
            raise InvalidStepUpError("Passkey step up failed.") from err

        # A passkey proves whoever holds it, so it has to be one of this user's.
        if credentials not in self._async_passkeys(user):
            raise InvalidStepUpError("Passkey does not belong to this user.")

    async def async_delete_credential(self, user: User, credential_id: str) -> None:
        """Delete a registered credential."""
        if (credentials := self._async_passkey(user, credential_id)) is None:
            raise CredentialNotFoundError("Credential not found.")

        # A passkey for a relying party this instance no longer serves can't sign
        # in, so it doesn't protect the account and can always go.
        if self.async_can_login_with_credentials(
            credentials
        ) and not self.hass.auth.async_has_other_login_method(user, credentials):
            raise LastLoginMethodError(
                "Cannot delete the last passkey without another way to log in."
            )

        await self.hass.auth.async_remove_credentials(credentials)

    @callback
    def async_list_credentials_meta(self, user: User) -> list[WebAuthnCredentialMeta]:
        """List all registered credentials for a user."""
        return [
            WebAuthnCredentialMeta(
                credential_id=passkey.credential_id,
                rp_id=passkey.rp_id,
                name=passkey.name,
                created_at=passkey.created_at,
                last_used_at=passkey.last_used_at,
            )
            for passkey in (
                WebAuthnCredential(**credentials.data)
                for credentials in self._async_passkeys(user)
            )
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

    _challenge: bytes
    _challenge_expires_at: float

    @override
    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> AuthFlowResult:
        """Initialize the login flow."""

        errors: dict[str, str] = {}
        # Client supplied, so the origin is checked again for every ceremony.
        origin = self.context.get("origin")
        restore = self.context.get("restore", False)
        if origin is None and not restore:
            return self.async_abort(reason="missing_origin")

        if user_input is not None:
            # The timeout in the options is only a hint to the client.
            if time() > self._challenge_expires_at:
                _LOGGER.debug("Passkey login rejected: challenge expired")
                errors["base"] = "invalid_auth"
            else:
                try:
                    credentials = await self._auth_provider.async_verify_authentication(
                        user_input[CONF_AUTHENTICATION_CREDENTIAL],
                        self._challenge,
                        origin,
                        restore,
                    )
                except InvalidAuthError as err:
                    _LOGGER.debug("Passkey login rejected: %s", err, exc_info=True)
                    errors["base"] = "invalid_auth"
                else:
                    return await self.async_finish(credentials)

        try:
            options = await self._auth_provider.async_start_authentication(
                origin, restore
            )
        except InvalidAuthError as err:
            _LOGGER.debug("Cannot offer a passkey login: %s", err)
            return self.async_abort(reason="invalid_origin")

        self._challenge = options.challenge
        self._challenge_expires_at = time() + SIGN_IN_TIMEOUT_MS / 1000
        return self.async_show_form(
            step_id="init",
            data_schema=probatio.Schema(
                {
                    probatio.Required(CONF_AUTHENTICATION_CREDENTIAL): str,
                }
            ),
            description_placeholders={"webauthn_options": options_to_json(options)},
            errors=errors,
        )
