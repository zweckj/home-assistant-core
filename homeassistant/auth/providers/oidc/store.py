"""Storage for the OpenID Connect auth provider engine."""

from dataclasses import asdict, dataclass
import logging
import time
from typing import Any

import probatio

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.storage import Store

from .const import REVALIDATE_REFRESH_RATIO, STORAGE_KEY, STORAGE_VERSION
from .spec import AccountPolicy

_LOGGER = logging.getLogger(__name__)

SAVE_DELAY = 1


@dataclass(kw_only=True, slots=True)
class IdentityProviderRecord:
    """Persisted identity provider registry record."""

    idp_id: str
    domain: str
    accounts: AccountPolicy
    trust_key: str


@dataclass(kw_only=True, slots=True)
class OidcSession:
    """The identity provider session backing a Home Assistant credential."""

    credential_id: str
    idp_id: str
    # The claims of the sign-in's ID token that a refreshed one has to repeat
    # (OpenID Connect Core 12.2), sub among them.
    id_token_claims: dict[str, Any]
    revalidate_after: float = 0.0
    refresh_after: float = 0.0
    refresh_token: str | None = None
    is_admin: bool = False

    @property
    def subject(self) -> str:
        """Return the subject the identity provider knows the user by."""
        return str(self.id_token_claims["sub"])

    def mark_validated(self, revalidate_interval: float) -> None:
        """Push the deadlines out after the identity provider confirmed us."""
        now = time.time()
        self.revalidate_after = now + revalidate_interval
        self.refresh_after = now + revalidate_interval * REVALIDATE_REFRESH_RATIO


_OPTIONAL_STR = probatio.Any(str, None)
_TIMESTAMP = probatio.Any(int, float)

# Keys written by a newer version are dropped rather than rejected.
_STORAGE_SCHEMA = probatio.Schema(
    {
        probatio.Optional("records", default={}): dict,
        probatio.Optional("sessions", default={}): dict,
    },
    extra=probatio.REMOVE_EXTRA,
)

# Records are stored by identity provider ID, sessions by credential ID.
_RECORD_SCHEMA = probatio.Schema(
    {
        probatio.Required("domain"): str,
        probatio.Required("accounts"): probatio.Coerce(AccountPolicy),
        probatio.Required("trust_key"): str,
    },
    extra=probatio.REMOVE_EXTRA,
)

_SESSION_SCHEMA = probatio.Schema(
    {
        probatio.Required("idp_id"): str,
        probatio.Required("id_token_claims"): probatio.Schema(
            {probatio.Required("sub"): str}, extra=probatio.ALLOW_EXTRA
        ),
        probatio.Optional("revalidate_after"): _TIMESTAMP,
        probatio.Optional("refresh_after"): _TIMESTAMP,
        probatio.Optional("refresh_token"): _OPTIONAL_STR,
        probatio.Optional("is_admin"): bool,
    },
    extra=probatio.REMOVE_EXTRA,
)


class OidcStore:
    """Persist identity provider registry records and sessions."""

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialize the store."""
        self._store = Store[dict[str, Any]](
            hass, STORAGE_VERSION, STORAGE_KEY, private=True, atomic_writes=True
        )
        self.records: dict[str, IdentityProviderRecord] = {}
        self.sessions: dict[str, OidcSession] = {}

    async def async_load(self) -> None:
        """Load the stored data."""
        data: Any = await self._store.async_load()
        if data is None:
            return

        try:
            data = _STORAGE_SCHEMA(data)
        except probatio.Invalid:
            _LOGGER.exception("Discarding unreadable OIDC storage")
            return

        for idp_id, raw_record in data["records"].items():
            try:
                record = IdentityProviderRecord(
                    idp_id=idp_id, **_RECORD_SCHEMA(raw_record)
                )
            except probatio.Invalid:
                _LOGGER.exception("Discarding unreadable OIDC identity provider record")
                continue
            self.records[idp_id] = record

        for credential_id, raw_session in data["sessions"].items():
            try:
                session = OidcSession(
                    credential_id=credential_id, **_SESSION_SCHEMA(raw_session)
                )
            except probatio.Invalid:
                _LOGGER.exception("Discarding unreadable OIDC session")
                continue
            if session.idp_id not in self.records:
                _LOGGER.error(
                    "Discarding an OIDC session of an unregistered identity provider"
                )
                continue
            self.sessions[credential_id] = session

    @callback
    def _data_to_save(self) -> dict[str, Any]:
        """Return the data to store."""
        return {
            "records": {
                idp_id: {
                    "domain": record.domain,
                    "accounts": record.accounts.value,
                    "trust_key": record.trust_key,
                }
                for idp_id, record in self.records.items()
            },
            "sessions": {
                credential_id: {
                    key: value
                    for key, value in asdict(session).items()
                    if key != "credential_id"
                }
                for credential_id, session in self.sessions.items()
            },
        }

    @callback
    def async_schedule_save(self) -> None:
        """Schedule saving the data."""
        self._store.async_delay_save(self._data_to_save, SAVE_DELAY)

    @callback
    def async_set_record(self, record: IdentityProviderRecord) -> None:
        """Store an identity provider registry record."""
        self.records[record.idp_id] = record
        self.async_schedule_save()

    @callback
    def async_remove_record(self, idp_id: str) -> None:
        """Drop an identity provider registry record; its sessions ended before."""
        if self.records.pop(idp_id, None) is not None:
            self.async_schedule_save()

    @callback
    def async_set_session(self, session: OidcSession) -> None:
        """Store an identity provider session."""
        self.sessions[session.credential_id] = session
        self.async_schedule_save()

    @callback
    def async_remove_session(self, credential_id: str) -> OidcSession | None:
        """Drop an identity provider session."""
        if (session := self.sessions.pop(credential_id, None)) is not None:
            self.async_schedule_save()
        return session
