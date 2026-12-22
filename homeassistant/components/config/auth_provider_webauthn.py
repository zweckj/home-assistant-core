"""Offer API to configure the WebAuthn auth provider."""

from collections.abc import Awaitable, Callable, Coroutine
from functools import wraps
from typing import Any, Final, cast

import probatio

from homeassistant.auth import LastLoginMethodError
from homeassistant.auth.providers.webauthn import (
    WEBAUTHN_PROVIDER_TYPE,
    CredentialAlreadyRegisteredError,
    CredentialNotFoundError,
    InvalidAuthError,
    InvalidOriginError,
    TooManyPasskeysError,
    WebAuthnProvider,
)
from homeassistant.components import websocket_api
from homeassistant.core import HomeAssistant, callback

_ERRORS: Final[dict[type[Exception], str]] = {
    InvalidAuthError: "invalid_auth",
    InvalidOriginError: "invalid_origin",
    CredentialAlreadyRegisteredError: "credential_already_registered",
    CredentialNotFoundError: "credential_not_found",
    LastLoginMethodError: "last_login_method",
    TooManyPasskeysError: "too_many_passkeys",
}

_PASSKEY_NAME = probatio.All(str, probatio.Length(min=1, max=64))

type _Handler = Callable[
    [HomeAssistant, websocket_api.ActiveConnection, dict[str, Any], WebAuthnProvider],
    Awaitable[None],
]


def _with_provider(
    func: _Handler,
) -> Callable[
    [HomeAssistant, websocket_api.ActiveConnection, dict[str, Any]],
    Coroutine[Any, Any, None],
]:
    """Pass the provider to the handler and report its errors."""

    @wraps(func)
    async def with_provider(
        hass: HomeAssistant,
        connection: websocket_api.ActiveConnection,
        msg: dict[str, Any],
    ) -> None:
        if (
            provider := hass.auth.get_auth_provider(WEBAUTHN_PROVIDER_TYPE, None)
        ) is None:
            connection.send_error(
                msg["id"], "not_enabled", "The WebAuthn auth provider is not enabled"
            )
            return
        try:
            await func(hass, connection, msg, cast(WebAuthnProvider, provider))
        except tuple(_ERRORS) as err:
            connection.send_error(msg["id"], _ERRORS[type(err)], str(err))

    return with_provider


@callback
def async_setup(hass: HomeAssistant) -> bool:
    """Enable the Home Assistant views."""
    websocket_api.async_register_command(hass, websocket_list)
    websocket_api.async_register_command(hass, websocket_register)
    websocket_api.async_register_command(hass, websocket_delete)
    websocket_api.async_register_command(hass, websocket_register_verify)
    websocket_api.async_register_command(hass, websocket_rename)
    return True


@websocket_api.websocket_command(
    {
        probatio.Required("type"): "config/auth_provider/webauthn/list",
    }
)
@websocket_api.async_response
@_with_provider
async def websocket_list(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
    provider: WebAuthnProvider,
) -> None:
    """List credentials for a user."""
    connection.send_result(
        msg["id"],
        [
            passkey.as_meta()
            for passkey in provider.async_list_credentials(connection.user)
        ],
    )


@websocket_api.websocket_command(
    {
        probatio.Required("type"): "config/auth_provider/webauthn/register",
    }
)
@websocket_api.require_step_up
@websocket_api.async_response
@_with_provider
async def websocket_register(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
    provider: WebAuthnProvider,
) -> None:
    """Start registration of new credentials."""
    if connection.user.system_generated:
        connection.send_error(
            msg["id"],
            "system_generated",
            "Cannot add credentials to a system generated user.",
        )
        return

    connection.send_result(
        msg["id"],
        await provider.async_start_registration(connection.user, connection.origin),
    )


@websocket_api.websocket_command(
    {
        probatio.Required("type"): "config/auth_provider/webauthn/register_verify",
        probatio.Required("credential"): dict,
        probatio.Optional("name"): _PASSKEY_NAME,
    },
)
@websocket_api.async_response
@_with_provider
async def websocket_register_verify(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
    provider: WebAuthnProvider,
) -> None:
    """Verify registration of new credentials."""
    # Finishing a registration needs a person, like starting one does.
    if (
        hass.auth.async_get_interactive_refresh_token(connection.refresh_token_id)
        is None
    ):
        connection.send_error(
            msg["id"], websocket_api.ERR_UNAUTHORIZED, "Interactive session required"
        )
        return

    await provider.async_verify_registration(
        connection.user, msg["credential"], connection.origin, msg.get("name")
    )
    connection.send_result(msg["id"])


@websocket_api.websocket_command(
    {
        probatio.Required("type"): "config/auth_provider/webauthn/delete",
        probatio.Required("credential_id"): str,
    },
)
@websocket_api.require_step_up
@websocket_api.async_response
@_with_provider
async def websocket_delete(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
    provider: WebAuthnProvider,
) -> None:
    """Delete a credential."""
    with connection.async_defer_auth_close():
        await provider.async_delete_credential(connection.user, msg["credential_id"])
        connection.send_result(msg["id"])


@websocket_api.websocket_command(
    {
        probatio.Required("type"): "config/auth_provider/webauthn/rename",
        probatio.Required("credential_id"): str,
        probatio.Required("name"): _PASSKEY_NAME,
    },
)
@websocket_api.async_response
@_with_provider
async def websocket_rename(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
    provider: WebAuthnProvider,
) -> None:
    """Rename a credential."""
    provider.async_rename_credential(connection.user, msg["credential_id"], msg["name"])
    connection.send_result(msg["id"])
