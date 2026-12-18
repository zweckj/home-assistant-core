"""Tests for the login flow."""

import asyncio
from dataclasses import asdict
from datetime import timedelta
from http import HTTPStatus
from ipaddress import ip_address
import json
import time
from typing import Any
from unittest.mock import Mock, patch

from aiohttp import ClientResponse, ClientWebSocketResponse, WSMsgType, web
from aiohttp.test_utils import TestClient
import pytest
from pytest_homeassistant.common import (
    CLIENT_ID,
    CLIENT_REDIRECT_URI,
    async_fire_time_changed,
)
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker
from pytest_homeassistant.typing import ClientSessionGenerator
from webauthn.authentication.verify_authentication_response import (
    VerifiedAuthentication,
)
from webauthn.helpers.bytes_to_base64url import bytes_to_base64url
from webauthn.helpers.structs import CredentialDeviceType
from yarl import URL

from homeassistant.auth import AuthManagerFlowManager
from homeassistant.auth.models import Credentials
from homeassistant.auth.providers.oidc import OidcAuthProvider
from homeassistant.auth.providers.oidc.client import OidcTransientError, TokenResponse
from homeassistant.auth.providers.oidc.spec import (
    AccountPolicy,
    IdentityProvider,
    OpenIDConnect,
)
from homeassistant.auth.providers.webauthn import WebAuthnCredential, WebAuthnProvider
from homeassistant.components.auth import indieauth, login_flow
from homeassistant.components.auth.identity_providers import LOGIN_CALLBACK_PATH
from homeassistant.components.websocket_api import (
    auth as websocket_auth,
    http as websocket_http,
)
from homeassistant.core import HomeAssistant
from homeassistant.core_config import async_process_ha_core_config
from homeassistant.helpers.network import NoURLAvailableError
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util

from . import BASE_CONFIG, async_setup_auth

_TRUSTED_NETWORKS_CONFIG = {
    "type": "trusted_networks",
    "trusted_networks": ["192.168.0.1"],
    "trusted_users": {
        "192.168.0.1": [
            "a1ab982744b64757bf80515589258924",
            {"group": "system-group"},
        ]
    },
}


@pytest.mark.parametrize(
    ("ip", "preselect_remember_me"),
    [
        ("192.168.1.10", True),
        ("::ffff:192.168.0.10", True),
        ("1.2.3.4", False),
        ("2001:db8::1", False),
    ],
)
@pytest.mark.parametrize(
    ("provider_configs", "expected"),
    [
        (
            BASE_CONFIG,
            [{"name": "Example", "type": "insecure_example", "id": None}],
        ),
        (
            [{"type": "homeassistant"}],
            [
                {
                    "name": "Home Assistant Local",
                    "type": "homeassistant",
                    "id": None,
                }
            ],
        ),
    ],
)
async def test_fetch_auth_providers(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    provider_configs: list[dict[str, Any]],
    expected: list[dict[str, Any]],
    ip: str,
    preselect_remember_me: bool,
) -> None:
    """Test fetching auth providers."""
    client = await async_setup_auth(
        hass, aiohttp_client, provider_configs, custom_ip=ip
    )
    resp = await client.get("/auth/providers")

    assert resp.status == HTTPStatus.OK
    assert await resp.json() == {
        "providers": expected,
        "preselect_remember_me": preselect_remember_me,
    }


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        (
            "192.168.0.1",
            [{"name": "Trusted Networks", "type": "trusted_networks", "id": None}],
        ),
        ("::ffff:192.168.0.10", []),
        ("1.2.3.4", []),
        ("2001:db8::1", []),
    ],
)
async def test_fetch_auth_providers_trusted_network(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    expected: list[dict[str, Any]],
    ip: str,
) -> None:
    """Test fetching auth providers."""
    client = await async_setup_auth(
        hass, aiohttp_client, [_TRUSTED_NETWORKS_CONFIG], custom_ip=ip
    )
    resp = await client.get("/auth/providers")
    assert resp.status == HTTPStatus.OK
    assert (await resp.json())["providers"] == expected


async def test_fetch_auth_providers_skips_providers_that_cannot_start_login(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test a provider that cannot be used right now is left off the list."""
    client = await async_setup_auth(hass, aiohttp_client, BASE_CONFIG)
    with patch(
        "homeassistant.auth.providers.insecure_example.ExampleAuthProvider"
        ".async_can_start_login",
        return_value=False,
    ):
        resp = await client.get("/auth/providers")

    assert resp.status == HTTPStatus.OK
    assert (await resp.json())["providers"] == []


async def test_fetch_auth_providers_includes_domain(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test fetching auth providers includes the brand domain when set."""
    client = await async_setup_auth(hass, aiohttp_client, BASE_CONFIG)
    with patch(
        "homeassistant.auth.providers.insecure_example.ExampleAuthProvider.domain",
        new=property(lambda self: "insecure_example"),
    ):
        resp = await client.get("/auth/providers")

    assert resp.status == HTTPStatus.OK
    assert (await resp.json())["providers"] == [
        {
            "name": "Example",
            "type": "insecure_example",
            "id": None,
            "domain": "insecure_example",
        }
    ]


async def test_login_flow_refuses_providers_that_cannot_start_login(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test a provider left off the login screen can't be started directly."""
    client = await async_setup_auth(hass, aiohttp_client, BASE_CONFIG)
    with patch(
        "homeassistant.auth.providers.insecure_example.ExampleAuthProvider"
        ".async_can_start_login",
        return_value=False,
    ):
        resp = await client.post(
            "/auth/login_flow",
            json={
                "client_id": CLIENT_ID,
                "handler": ["insecure_example", None],
                "redirect_uri": CLIENT_REDIRECT_URI,
            },
        )

    assert resp.status == HTTPStatus.NOT_FOUND
    assert await resp.json() == {"message": "Invalid handler specified"}


async def test_login_flow_trusted_networks_from_trusted_network(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test a trusted networks login can be started from a trusted network."""
    client = await async_setup_auth(
        hass, aiohttp_client, [_TRUSTED_NETWORKS_CONFIG], custom_ip="192.168.0.1"
    )
    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["trusted_networks", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )

    assert resp.status == HTTPStatus.OK


@pytest.mark.parametrize(
    "provider_configs",
    [
        pytest.param([_TRUSTED_NETWORKS_CONFIG], id="untrusted-network"),
        pytest.param(BASE_CONFIG, id="not-configured"),
    ],
)
async def test_login_flow_hides_unavailable_trusted_networks(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    provider_configs: list[dict[str, Any]],
) -> None:
    """Test trusted networks from outside is answered like it isn't configured."""
    client = await async_setup_auth(
        hass, aiohttp_client, provider_configs, custom_ip="1.2.3.4"
    )
    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["trusted_networks", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )

    assert resp.status == HTTPStatus.NOT_FOUND
    assert await resp.json() == {"message": "Invalid handler specified"}


async def test_fetch_auth_providers_onboarding(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test fetching auth providers."""
    client = await async_setup_auth(hass, aiohttp_client)
    with patch(
        "homeassistant.components.onboarding.async_is_user_onboarded",
        return_value=False,
    ):
        resp = await client.get("/auth/providers")
    assert resp.status == HTTPStatus.BAD_REQUEST
    assert await resp.json() == {
        "message": "Onboarding not finished",
        "code": "onboarding_required",
    }


async def test_cannot_get_flows_in_progress(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test we cannot get flows in progress."""
    client = await async_setup_auth(hass, aiohttp_client, [])
    resp = await client.get("/auth/login_flow")
    assert resp.status == HTTPStatus.METHOD_NOT_ALLOWED


async def test_invalid_username_password(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test we cannot get flows in progress."""
    client = await async_setup_auth(hass, aiohttp_client)
    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )
    assert resp.status == HTTPStatus.OK
    step = await resp.json()

    # Incorrect username
    with patch(
        "homeassistant.components.auth.login_flow.process_wrong_login"
    ) as mock_process_wrong_login:
        resp = await client.post(
            f"/auth/login_flow/{step['flow_id']}",
            json={
                "client_id": CLIENT_ID,
                "username": "wrong-user",
                "password": "test-pass",
            },
        )

    assert resp.status == HTTPStatus.OK
    step = await resp.json()
    assert len(mock_process_wrong_login.mock_calls) == 1

    assert step["step_id"] == "init"
    assert step["errors"]["base"] == "invalid_auth"

    # Incorrect password
    with patch(
        "homeassistant.components.auth.login_flow.process_wrong_login"
    ) as mock_process_wrong_login:
        resp = await client.post(
            f"/auth/login_flow/{step['flow_id']}",
            json={
                "client_id": CLIENT_ID,
                "username": "test-user",
                "password": "wrong-pass",
            },
        )

    assert resp.status == HTTPStatus.OK
    step = await resp.json()
    assert len(mock_process_wrong_login.mock_calls) == 1

    assert step["step_id"] == "init"
    assert step["errors"]["base"] == "invalid_auth"

    # Incorrect username and invalid redirect URI fails on wrong login
    with patch(
        "homeassistant.components.auth.login_flow.process_wrong_login"
    ) as mock_process_wrong_login:
        resp = await client.post(
            f"/auth/login_flow/{step['flow_id']}",
            json={
                "client_id": CLIENT_ID,
                "username": "wrong-user",
                "password": "test-pass",
            },
        )

    assert resp.status == HTTPStatus.OK
    step = await resp.json()
    assert len(mock_process_wrong_login.mock_calls) == 1

    assert step["step_id"] == "init"
    assert step["errors"]["base"] == "invalid_auth"


async def test_invalid_redirect_uri(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test invalid redirect URI."""
    client = await async_setup_auth(hass, aiohttp_client)
    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": "https://some-other-domain.com",
        },
    )
    assert resp.status == HTTPStatus.OK
    step = await resp.json()

    with (
        patch(
            "homeassistant.components.auth.indieauth.fetch_redirect_uris",
            return_value=[],
        ),
        patch(
            "homeassistant.components.http.ban.process_wrong_login"
        ) as mock_process_wrong_login,
    ):
        resp = await client.post(
            f"/auth/login_flow/{step['flow_id']}",
            json={
                "client_id": CLIENT_ID,
                "username": "test-user",
                "password": "test-pass",
            },
        )

    assert resp.status == HTTPStatus.FORBIDDEN
    data = await resp.json()
    assert len(mock_process_wrong_login.mock_calls) == 1

    assert data["message"] == "Invalid redirect URI"


@pytest.mark.parametrize(
    "authorization_data",
    [{}, {"response_type": "code"}],
)
async def test_login_exist_user(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    authorization_data: dict[str, str],
) -> None:
    """Test logging in with exist user."""
    client = await async_setup_auth(hass, aiohttp_client, setup_api=True)
    cred = await hass.auth.auth_providers[0].async_get_or_create_credentials(
        {"username": "test-user"}
    )
    await hass.auth.async_get_or_create_user(cred)

    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
            **authorization_data,
        },
    )
    assert resp.status == HTTPStatus.OK
    step = await resp.json()

    with patch(
        "homeassistant.components.auth.login_flow.process_success_login"
    ) as mock_process_success_login:
        resp = await client.post(
            f"/auth/login_flow/{step['flow_id']}",
            json={
                "client_id": CLIENT_ID,
                "username": "test-user",
                "password": "test-pass",
            },
        )

    assert resp.status == HTTPStatus.OK
    step = await resp.json()
    assert step["type"] == "create_entry"
    assert len(step["result"]) > 1
    assert len(mock_process_success_login.mock_calls) == 1


async def test_login_local_only_user(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test logging in with local only user."""
    client = await async_setup_auth(hass, aiohttp_client, setup_api=True)
    cred = await hass.auth.auth_providers[0].async_get_or_create_credentials(
        {"username": "test-user"}
    )
    user = await hass.auth.async_get_or_create_user(cred)
    await hass.auth.async_update_user(user, local_only=True)

    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )
    assert resp.status == HTTPStatus.OK
    step = await resp.json()

    with patch(
        "homeassistant.components.auth.login_flow.async_user_not_allowed_do_auth",
        return_value="User is local only",
    ) as mock_not_allowed_do_auth:
        resp = await client.post(
            f"/auth/login_flow/{step['flow_id']}",
            json={
                "client_id": CLIENT_ID,
                "username": "test-user",
                "password": "test-pass",
            },
        )

    assert resp.status == HTTPStatus.FORBIDDEN
    assert len(mock_not_allowed_do_auth.mock_calls) == 1
    assert await resp.json() == {"message": "Login blocked: User is local only"}


async def test_login_exist_user_ip_changes(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test logging in and the ip address changes results in an rejection."""
    client = await async_setup_auth(hass, aiohttp_client, setup_api=True)
    cred = await hass.auth.auth_providers[0].async_get_or_create_credentials(
        {"username": "test-user"}
    )
    await hass.auth.async_get_or_create_user(cred)

    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )
    assert resp.status == 200
    step = await resp.json()

    #
    # Here we modify the ip_address in the context to make sure
    # when ip address changes in the middle of the login flow we prevent logins.
    #
    # This method was chosen because it seemed less likely to break
    # vs patching aiohttp internals to fake the ip address
    #
    for flow_id, flow in hass.auth.login_flow._progress.items():
        assert flow_id == step["flow_id"]
        flow.context["ip_address"] = "10.2.3.1"

    resp = await client.post(
        f"/auth/login_flow/{step['flow_id']}",
        json={
            "client_id": CLIENT_ID,
            "redirect_uri": CLIENT_REDIRECT_URI,
            "username": "test-user",
            "password": "test-pass",
        },
    )

    assert resp.status == 400
    response = await resp.json()
    assert response == {"message": "IP address changed"}


async def test_login_flow_rejects_a_changed_client_id(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test a flow cannot be finished for another client than it was started for."""
    client = await async_setup_auth(hass, aiohttp_client, setup_api=True)
    cred = await hass.auth.auth_providers[0].async_get_or_create_credentials(
        {"username": "test-user"}
    )
    await hass.auth.async_get_or_create_user(cred)

    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )
    step = await resp.json()

    resp = await client.post(
        f"/auth/login_flow/{step['flow_id']}",
        json={
            "client_id": "https://other.example.com/",
            "username": "test-user",
            "password": "test-pass",
        },
    )

    assert resp.status == 400
    assert await resp.json() == {"message": "Client ID changed"}


async def test_a_flow_without_an_external_step_gets_no_browser_cookie(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test only a login that leaves the browser is tied back to it."""
    client = await async_setup_auth(hass, aiohttp_client)

    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )
    step = await resp.json()

    assert step["type"] == "form"
    assert f"hass_login_browser_{step['flow_id']}" not in resp.cookies


@pytest.mark.parametrize(
    ("query", "status"),
    [
        ("code=the-code", HTTPStatus.BAD_REQUEST),
        ("code=the-code&state=not-a-token", HTTPStatus.BAD_REQUEST),
    ],
    ids=["no state", "unsigned state"],
)
async def test_login_callback_requires_a_state_we_signed(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    query: str,
    status: HTTPStatus,
) -> None:
    """Test the callback refuses anything it cannot tie back to a login."""
    client = await async_setup_auth(hass, aiohttp_client)

    resp = await client.get(f"{LOGIN_CALLBACK_PATH}?{query}")

    assert resp.status == status


async def test_login_callback_rejects_an_unknown_flow(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test a correctly signed state for a flow that is gone is refused."""
    client = await async_setup_auth(hass, aiohttp_client)
    state = hass.auth.login_flow.async_encode_external_state("does-not-exist")

    resp = await client.get(f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}")

    assert resp.status == HTTPStatus.NOT_FOUND


async def test_login_callback_rejects_a_flow_that_is_not_parked(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test a flow waiting on a form cannot be advanced through the callback."""
    client = await async_setup_auth(hass, aiohttp_client)

    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )
    flow_id = (await resp.json())["flow_id"]
    state = hass.auth.login_flow.async_encode_external_state(flow_id)

    resp = await client.get(f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}")

    assert resp.status == HTTPStatus.NOT_FOUND
    assert hass.auth.login_flow.async_get(flow_id)["step_id"] == "init"


@pytest.mark.parametrize(
    ("flow_type", "expected"),
    [("authorize", False), (None, False)],
    ids=["authorize", "default"],
)
async def test_login_flow_marks_account_linking(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    flow_type: str | None,
    expected: bool,
) -> None:
    """Test the flow can tell an account link apart from a plain sign in."""
    client = await async_setup_auth(hass, aiohttp_client)
    user = await hass.auth.async_create_user(name="Hello")
    refresh_token = await hass.auth.async_create_refresh_token(user, CLIENT_ID)
    access_token = hass.auth.async_create_access_token(refresh_token)

    body = {
        "client_id": CLIENT_ID,
        "handler": ["insecure_example", None],
        "redirect_uri": CLIENT_REDIRECT_URI,
    }
    if flow_type is not None:
        body["type"] = flow_type

    resp = await client.post(
        "/auth/login_flow",
        json=body,
        headers={"authorization": f"Bearer {access_token}"},
    )

    assert resp.status == HTTPStatus.OK
    flow_id = (await resp.json())["flow_id"]

    context = hass.auth.login_flow.async_get(flow_id)["context"]
    assert context["link_user"] is expected
    assert context.get("link_user_id") == (user.id if expected else None)


async def test_login_flow_marks_account_linking_for_authenticated_user(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test the link flow records the user who started it."""
    client = await async_setup_auth(hass, aiohttp_client)
    user = await hass.auth.async_create_user(name="Hello")
    refresh_token = await hass.auth.async_create_refresh_token(user, CLIENT_ID)
    access_token = hass.auth.async_create_access_token(refresh_token)

    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
            "type": "link_user",
        },
        headers={"authorization": "Bearer " + access_token},
    )

    assert resp.status == HTTPStatus.OK
    flow = hass.auth.login_flow.async_get((await resp.json())["flow_id"])
    assert flow["context"]["link_user"] is True
    assert flow["context"]["link_user_id"] == user.id


async def _async_post_while_held(
    client: TestClient,
    flow_id: str,
    body: dict[str, str],
    held: asyncio.Event,
    release: asyncio.Event,
) -> tuple[ClientResponse, ClientResponse]:
    """Post to a flow twice, the second time while the first request is held."""
    first = asyncio.create_task(client.post(f"/auth/login_flow/{flow_id}", json=body))
    await held.wait()
    second = await client.post(f"/auth/login_flow/{flow_id}", json=body)
    release.set()
    return await first, second


@pytest.mark.parametrize(
    ("owner", "held_name"),
    [
        pytest.param(AuthManagerFlowManager, "async_configure", id="running-step"),
        # A finished flow is gone while its response is built.
        pytest.param(indieauth, "verify_redirect_uri", id="building-response"),
    ],
)
async def test_concurrent_requests_cannot_advance_the_same_flow(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    owner: object,
    held_name: str,
) -> None:
    """Test a second request gets a conflict rather than racing the first one."""
    client = await async_setup_auth(hass, aiohttp_client)
    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )
    flow_id = (await resp.json())["flow_id"]

    held = asyncio.Event()
    release = asyncio.Event()
    original = getattr(owner, held_name)

    async def held_call(*args: Any, **kwargs: Any) -> Any:
        held.set()
        await release.wait()
        return await original(*args, **kwargs)

    with (
        patch.object(owner, held_name, held_call),
        patch(
            "homeassistant.components.http.ban.process_wrong_login"
        ) as mock_process_wrong_login,
    ):
        first, second = await _async_post_while_held(
            client,
            flow_id,
            {"client_id": CLIENT_ID, "username": "test-user", "password": "test-pass"},
            held,
            release,
        )

    assert second.status == HTTPStatus.CONFLICT
    assert await second.json() == {"message": "Flow request already in progress"}
    assert first.status == HTTPStatus.OK
    assert (await first.json())["type"] == "create_entry"
    # A busy flow is not a failed login, so the client is not banned for it.
    mock_process_wrong_login.assert_not_called()


@pytest.mark.parametrize(
    ("first_input", "first_status"),
    [
        pytest.param(
            {"username": "test-user", "password": "wrong-pass"},
            HTTPStatus.OK,
            id="invalid-password",
        ),
        # The step's schema rejects it, so async_configure raises.
        pytest.param({"username": "test-user"}, HTTPStatus.BAD_REQUEST, id="raised"),
    ],
)
async def test_flow_can_be_continued_after_a_request(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    first_input: dict[str, str],
    first_status: HTTPStatus,
) -> None:
    """Test a flow is no longer busy once a request has finished."""
    client = await async_setup_auth(hass, aiohttp_client)
    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )
    flow_id = (await resp.json())["flow_id"]

    resp = await client.post(
        f"/auth/login_flow/{flow_id}", json={"client_id": CLIENT_ID, **first_input}
    )
    assert resp.status == first_status

    resp = await client.post(
        f"/auth/login_flow/{flow_id}",
        json={"client_id": CLIENT_ID, "username": "test-user", "password": "test-pass"},
    )
    assert resp.status == HTTPStatus.OK
    assert (await resp.json())["type"] == "create_entry"


@pytest.mark.parametrize(
    ("counted_by", "login_input", "first_status"),
    [
        pytest.param(
            "homeassistant.components.auth.login_flow.process_wrong_login",
            {"username": "test-user", "password": "wrong-pass"},
            HTTPStatus.OK,
            id="invalid-password",
        ),
        pytest.param(
            "homeassistant.components.http.ban.process_wrong_login",
            {"username": "test-user"},
            HTTPStatus.BAD_REQUEST,
            id="malformed-input",
        ),
    ],
)
async def test_flow_stays_busy_until_a_failed_login_is_processed(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    counted_by: str,
    login_input: dict[str, str],
    first_status: HTTPStatus,
) -> None:
    """Test the next attempt waits until the previous failure has been counted."""
    client = await async_setup_auth(hass, aiohttp_client)
    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )
    flow_id = (await resp.json())["flow_id"]

    held = asyncio.Event()
    release = asyncio.Event()

    async def held_process_wrong_login(_request: web.Request) -> None:
        held.set()
        await release.wait()

    with patch(counted_by, held_process_wrong_login):
        first, second = await _async_post_while_held(
            client, flow_id, {"client_id": CLIENT_ID, **login_input}, held, release
        )

    assert second.status == HTTPStatus.CONFLICT
    assert first.status == first_status


@pytest.mark.usefixtures("current_request_with_host")  # Has example.com host
@pytest.mark.parametrize(
    ("config", "expected_url_prefix", "extra_response_data"),
    [
        (
            {
                "internal_url": "http://192.168.1.100:8123",
                # Current request matches external url
                "external_url": "https://example.com",
            },
            "https://example.com",
            {"issuer": "https://example.com"},
        ),
        (
            {
                # Current request matches internal url
                "internal_url": "https://example.com",
                "external_url": "https://other.com",
            },
            "https://example.com",
            {"issuer": "https://example.com"},
        ),
        (
            {
                # Current request does not match either url
                "internal_url": "https://other.com",
                "external_url": "https://again.com",
            },
            "",
            {},
        ),
    ],
    ids=["external_url", "internal_url", "no_match"],
)
async def test_well_known_auth_info(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    config: dict[str, str],
    expected_url_prefix: str,
    extra_response_data: dict[str, str],
) -> None:
    """Test well-known OAuth endpoint with different URL configurations."""
    await async_process_ha_core_config(hass, config)
    client = await async_setup_auth(hass, aiohttp_client, setup_api=True)
    resp = await client.get(
        "/.well-known/oauth-authorization-server",
    )
    assert resp.status == 200
    assert await resp.json() == {
        **extra_response_data,
        "authorization_endpoint": f"{expected_url_prefix}/auth/authorize",
        "token_endpoint": f"{expected_url_prefix}/auth/token",
        "revocation_endpoint": f"{expected_url_prefix}/auth/revoke",
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "client_id_metadata_document_supported": True,
        "code_challenge_methods_supported": ["S256"],
        "response_types_supported": ["code"],
        "service_documentation": "https://contributors.home-assistant.io/core/internals/auth-api/",
    }


@pytest.mark.usefixtures("current_request_with_host")  # Has example.com host
@pytest.mark.parametrize(
    "config",
    [
        pytest.param(
            {
                "internal_url": "http://192.168.1.100:8123",
                # Current request matches external url
                "external_url": "https://example.com",
            },
            id="external_url",
        ),
        pytest.param(
            {
                # Current request matches internal url
                "internal_url": "https://example.com",
                "external_url": "https://other.com",
            },
            id="internal_url",
        ),
    ],
)
@pytest.mark.parametrize(
    ("path", "expected_resource_suffix"),
    [
        pytest.param("/.well-known/oauth-protected-resource", "", id="root"),
        pytest.param(
            "/.well-known/oauth-protected-resource/api/",
            "/api/",
            id="protected-trailing-slash",
        ),
        pytest.param(
            "/.well-known/oauth-protected-resource/api/states",
            "/api/states",
            id="protected-get",
        ),
        pytest.param(
            "/.well-known/oauth-protected-resource/api/states/light.kitchen",
            "/api/states/light.kitchen",
            id="protected-dynamic",
        ),
        pytest.param(
            "/.well-known/oauth-protected-resource/api/services/light/turn_on",
            "/api/services/light/turn_on",
            id="protected-post-only",
        ),
        pytest.param(
            "/.well-known/oauth-protected-resource/api/states?ignored=1",
            "/api/states",
            id="query-ignored",
        ),
    ],
)
async def test_well_known_protected_resource(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    config: dict[str, str],
    path: str,
    expected_resource_suffix: str,
) -> None:
    """Test the well-known OAuth protected resource metadata endpoint per RFC9728."""
    await async_process_ha_core_config(hass, config)
    client = await async_setup_auth(hass, aiohttp_client, setup_api=True)
    resp = await client.get(path)
    assert resp.status == HTTPStatus.OK
    assert await resp.json() == {
        "resource": f"https://example.com{expected_resource_suffix}",
        "authorization_servers": ["https://example.com"],
        "resource_documentation": "https://contributors.home-assistant.io/core/internals/auth-api/",
    }


@pytest.mark.usefixtures("current_request_with_host")  # Has example.com host
@pytest.mark.parametrize(
    "path",
    [
        pytest.param("/.well-known/oauth-protected-resource", id="root"),
        pytest.param("/.well-known/oauth-protected-resource/api/", id="protected-path"),
    ],
)
async def test_well_known_protected_resource_no_url(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    path: str,
) -> None:
    """Test the protected resource metadata returns 404 when no URL is configured."""
    await async_process_ha_core_config(
        hass,
        {
            "internal_url": "https://other.com",
            "external_url": "https://again.com",
        },
    )
    client = await async_setup_auth(hass, aiohttp_client, setup_api=True)
    resp = await client.session.get(
        URL(f"http://{client.host}:{client.port}{path}", encoded=True)
    )
    assert resp.status == HTTPStatus.NOT_FOUND


@pytest.mark.usefixtures("current_request_with_host")  # Has example.com host
@pytest.mark.parametrize(
    "path",
    [
        pytest.param("/.well-known/oauth-protected-resource/", id="empty-suffix"),
        pytest.param(
            "/.well-known/oauth-protected-resource/unknown/path", id="unregistered"
        ),
        pytest.param(
            "/.well-known/oauth-protected-resource/auth/providers",
            id="unauthenticated-view",
        ),
        pytest.param(
            "/.well-known/oauth-protected-resource/auth/token",
            id="unauthenticated-post-view",
        ),
        pytest.param(
            "/.well-known/oauth-protected-resource//api/states",
            id="double-leading-slash",
        ),
        pytest.param("/.well-known/oauth-protected-resource/api/.", id="dot-segment"),
        pytest.param(
            "/.well-known/oauth-protected-resource/api/%2e%2e",
            id="encoded-dot-dot-segment",
        ),
        pytest.param(
            "/.well-known/oauth-protected-resource/api%2Fstates",
            id="encoded-slash",
        ),
    ],
)
async def test_well_known_protected_resource_not_found(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    path: str,
) -> None:
    """Test path-suffixed protected resource metadata rejects invalid or public paths."""
    await async_process_ha_core_config(
        hass,
        {
            "internal_url": "http://192.168.1.100:8123",
            "external_url": "https://example.com",
        },
    )
    client = await async_setup_auth(hass, aiohttp_client, setup_api=True)
    resp = await client.session.get(
        URL(f"http://{client.host}:{client.port}{path}", encoded=True)
    )
    assert resp.status == HTTPStatus.NOT_FOUND


_OIDC_IDP_ID = "test-idp"
_OIDC_ISSUER = "https://idp.example.com"
_OIDC_DISCOVERY = {
    "issuer": _OIDC_ISSUER,
    "authorization_endpoint": f"{_OIDC_ISSUER}/authorize",
    "token_endpoint": f"{_OIDC_ISSUER}/token",
    "jwks_uri": f"{_OIDC_ISSUER}/jwks",
    "id_token_signing_alg_values_supported": ["RS256"],
}


async def _setup_oidc(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> TestClient:
    """Set up authentication with a configured OpenID Connect provider."""
    aioclient_mock.get(
        f"{_OIDC_ISSUER}/.well-known/openid-configuration", json=_OIDC_DISCOVERY
    )
    aioclient_mock.get(f"{_OIDC_ISSUER}/jwks", json={"keys": []})

    client = await async_setup_auth(hass, aiohttp_client, [{"type": "oidc"}])
    await hass.auth.auth_providers[0].async_register_identity_provider(
        _OIDC_IDP_ID,
        domain="openid_connect",
        title="Example ID",
        spec=IdentityProvider(
            client_id="home-assistant",
            protocol=OpenIDConnect(
                issuer=_OIDC_ISSUER, admin_group="home_assistant_admin"
            ),
            accounts=AccountPolicy.PROVISION,
            revalidate_interval=timedelta(hours=1),
        ),
    )
    return client


async def _start_oidc_login(client: TestClient) -> str:
    """Start a login flow and return the state parameter sent to the provider."""
    with patch(
        "homeassistant.components.auth.identity_providers.get_url",
        return_value="https://ha.example.com",
    ):
        resp = await client.post(
            "/auth/login_flow",
            json={
                "client_id": CLIENT_ID,
                "handler": ["oidc", _OIDC_IDP_ID],
                "redirect_uri": CLIENT_REDIRECT_URI,
            },
        )
    assert resp.status == 200
    step = await resp.json()
    assert step["type"] == "external"
    return URL(step["url"]).query["state"]


async def test_oidc_login_aborts_without_a_callback_url(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test the flow tells why the identity provider can't send the user back."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    with patch(
        "homeassistant.components.auth.identity_providers.get_url",
        side_effect=NoURLAvailableError,
    ):
        resp = await client.post(
            "/auth/login_flow",
            json={
                "client_id": CLIENT_ID,
                "handler": ["oidc", _OIDC_IDP_ID],
                "redirect_uri": CLIENT_REDIRECT_URI,
            },
        )

    assert resp.status == 200
    step = await resp.json()
    assert step["type"] == "abort"
    assert step["reason"] == "no_url_available"


async def test_oidc_callback_resumes_the_flow(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test the callback hands the browser back to the frontend."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    state = await _start_oidc_login(client)

    resp = await client.get(
        f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}", allow_redirects=False
    )

    assert resp.status == 302
    location = URL(resp.headers["location"])
    assert location.path == "/auth/authorize"
    assert location.query["auth_callback"] == "1"
    # The authorize page needs to know where to send the user afterwards.
    assert location.query["client_id"] == CLIENT_ID
    assert location.query["redirect_uri"] == CLIENT_REDIRECT_URI
    # The authorization code is never handed out by this view.
    assert "code" not in location.query

    flow_id = location.query["flow_id"]
    assert hass.auth.login_flow.async_get(flow_id)["step_id"] == "finish"


@pytest.mark.parametrize(
    ("secure", "name", "path"),
    [
        pytest.param(True, "__Host-hass_login_browser_flow", "/", id="https"),
        pytest.param(False, "hass_login_browser_flow", "/auth", id="http"),
    ],
)
def test_browser_cookie_is_host_only_over_https(
    secure: bool, name: str, path: str
) -> None:
    """Test a sibling domain can't plant the browser cookie of an HTTPS login."""
    response = web.Response()

    login_flow._set_browser_token(Mock(secure=secure), response, "flow", "token")

    assert response.cookies[name]["path"] == path
    assert bool(response.cookies[name]["secure"]) is secure


def test_browser_cookie_without_host_prefix_is_ignored_over_https() -> None:
    """Test an HTTPS request only trusts the __Host- cookie."""
    request = Mock(secure=True, cookies={"hass_login_browser_flow": "token"})

    assert not login_flow._has_browser_token(
        request, {"flow_id": "flow", "context": {"browser_token": "token"}}
    )


async def test_oidc_callback_renews_the_browser_cookie(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test the finish step gets a full cookie budget after the provider detour."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    state = await _start_oidc_login(client)

    resp = await client.get(
        f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}", allow_redirects=False
    )

    assert resp.status == 302
    flow_id = URL(resp.headers["location"]).query["flow_id"]
    cookie = resp.cookies[f"hass_login_browser_{flow_id}"]
    assert cookie["max-age"] == "300"
    assert cookie["path"] == "/auth"
    assert cookie["httponly"]


async def test_oidc_complete_http_login(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test the complete OIDC browser flow issues Home Assistant tokens."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    root = hass.auth.auth_providers[0]
    assert isinstance(root, OidcAuthProvider)
    provider = root.async_get_child_provider(_OIDC_IDP_ID)
    assert provider is not None
    state = await _start_oidc_login(client)
    oidc_client = provider.async_client()

    with (
        patch.object(
            oidc_client,
            "async_exchange_code",
            return_value=TokenResponse(
                access_token="idp-access-token",
                id_token="id-token",
                refresh_token="idp-refresh-token",
            ),
        ),
        patch.object(
            oidc_client,
            "async_verify_id_token",
            return_value={
                "iss": _OIDC_ISSUER,
                "sub": "user-1234",
                "name": "Alice",
                "preferred_username": "alice",
            },
        ),
    ):
        resp = await client.get(
            f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}",
            allow_redirects=False,
        )
        flow_id = URL(resp.headers["location"]).query["flow_id"]
        resp = await client.post(
            f"/auth/login_flow/{flow_id}", json={"client_id": CLIENT_ID}
        )

    code = (await resp.json())["result"]
    resp = await client.post(
        "/auth/token",
        data={
            "client_id": CLIENT_ID,
            "grant_type": "authorization_code",
            "code": code,
        },
    )

    assert resp.status == HTTPStatus.OK
    tokens = await resp.json()
    refresh_token = hass.auth.async_validate_access_token(tokens["access_token"])
    assert refresh_token is not None
    assert refresh_token.user.name == "Alice"


_OIDC_CLAIMS = {
    "iss": _OIDC_ISSUER,
    "sub": "user-1234",
    "name": "Alice",
    "preferred_username": "alice",
}


async def _oidc_sign_in(hass: HomeAssistant, client: TestClient, **claims: Any) -> str:
    """Complete a browser login and return a Home Assistant access token."""
    root = hass.auth.auth_providers[0]
    assert isinstance(root, OidcAuthProvider)
    provider = root.async_get_child_provider(_OIDC_IDP_ID)
    assert provider is not None
    state = await _start_oidc_login(client)
    oidc_client = provider.async_client()

    with (
        patch.object(
            oidc_client,
            "async_exchange_code",
            return_value=TokenResponse(
                access_token="idp-access-token",
                id_token="id-token",
                refresh_token="idp-refresh-token",
            ),
        ),
        patch.object(
            oidc_client, "async_verify_id_token", return_value=_OIDC_CLAIMS | claims
        ),
    ):
        resp = await client.get(
            f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}", allow_redirects=False
        )
        flow_id = URL(resp.headers["location"]).query["flow_id"]
        resp = await client.post(
            f"/auth/login_flow/{flow_id}", json={"client_id": CLIENT_ID}
        )

    resp = await client.post(
        "/auth/token",
        data={
            "client_id": CLIENT_ID,
            "grant_type": "authorization_code",
            "code": (await resp.json())["result"],
        },
    )
    assert resp.status == HTTPStatus.OK
    return (await resp.json())["access_token"]


async def _authenticated_socket(
    client: TestClient, access_token: str
) -> ClientWebSocketResponse:
    """Return a WebSocket connection authenticated with an access token."""
    websocket = await client.ws_connect(websocket_http.URL)
    assert (await websocket.receive_json())["type"] == websocket_auth.TYPE_AUTH_REQUIRED
    await websocket.send_json(
        {"type": websocket_auth.TYPE_AUTH, "access_token": access_token}
    )
    assert (await websocket.receive_json())["type"] == websocket_auth.TYPE_AUTH_OK
    return websocket


async def _fire_event(websocket: ClientWebSocketResponse, message_id: int) -> Any:
    """Run a command over the connection that only an administrator may run."""
    await websocket.send_json(
        {"id": message_id, "type": "fire_event", "event_type": "test_event"}
    )
    return await websocket.receive_json()


async def test_oidc_withdrawing_admin_reaches_an_open_connection(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test a demotion takes effect on a connection that is already open."""
    assert await async_setup_component(hass, "websocket_api", {})
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    # Owners are never demoted, and the first account created owns the instance.
    await hass.auth.async_create_user("Owner")
    access_token = await _oidc_sign_in(hass, client, groups=["home_assistant_admin"])
    websocket = await _authenticated_socket(client, access_token)
    assert (await _fire_event(websocket, 1))["success"]

    root = hass.auth.auth_providers[0]
    assert isinstance(root, OidcAuthProvider)
    provider = root.async_get_child_provider(_OIDC_IDP_ID)
    assert provider is not None
    oidc_client = provider.async_client()
    session = next(iter(root.data.sessions.values()))
    session.refresh_after = time.time() - 1

    with (
        patch.object(
            oidc_client,
            "async_refresh_token",
            return_value=TokenResponse(access_token="at2", id_token="id-token-2"),
        ),
        patch.object(
            oidc_client,
            "async_verify_id_token",
            return_value=_OIDC_CLAIMS | {"groups": []},
        ),
    ):
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=6))
        await hass.async_block_till_done()

    result = await _fire_event(websocket, 2)
    assert not result["success"]
    assert result["error"]["code"] == "unauthorized"


async def test_oidc_deadline_disconnects_an_open_connection(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test the deadline closes a connection the identity provider disowned."""
    assert await async_setup_component(hass, "websocket_api", {})
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    access_token = await _oidc_sign_in(hass, client)
    websocket = await _authenticated_socket(client, access_token)

    root = hass.auth.auth_providers[0]
    assert isinstance(root, OidcAuthProvider)
    provider = root.async_get_child_provider(_OIDC_IDP_ID)
    assert provider is not None
    assert root.data is not None
    session = next(iter(root.data.sessions.values()))
    session.refresh_after = time.time() - 1
    session.revalidate_after = time.time() - 1

    with patch.object(
        provider.async_client(),
        "async_refresh_token",
        side_effect=OidcTransientError("Provider is down"),
    ):
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=6))
        await hass.async_block_till_done()

    assert not root.data.sessions
    assert hass.auth.async_validate_access_token(access_token) is None
    assert (await websocket.receive()).type is WSMsgType.CLOSE


async def test_concurrent_oidc_finish_posts_execute_once(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test only one request can execute a flow's final OIDC step."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    root = hass.auth.auth_providers[0]
    assert isinstance(root, OidcAuthProvider)
    provider = root.async_get_child_provider(_OIDC_IDP_ID)
    assert provider is not None
    state = await _start_oidc_login(client)
    resp = await client.get(
        f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}",
        allow_redirects=False,
    )
    flow_id = URL(resp.headers["location"]).query["flow_id"]
    exchange_started = asyncio.Event()
    release_exchange = asyncio.Event()
    exchange_calls = 0

    async def exchange_code(**kwargs: str) -> TokenResponse:
        nonlocal exchange_calls
        exchange_calls += 1
        if exchange_calls > 1:
            return TokenResponse(
                access_token="second-access-token",
                id_token="second-id-token",
                refresh_token="second-refresh-token",
            )
        exchange_started.set()
        await release_exchange.wait()
        return TokenResponse(
            access_token="idp-access-token",
            id_token="id-token",
            refresh_token="idp-refresh-token",
        )

    oidc_client = provider.async_client()
    with (
        patch.object(oidc_client, "async_exchange_code", side_effect=exchange_code),
        patch.object(
            oidc_client,
            "async_verify_id_token",
            return_value={
                "iss": _OIDC_ISSUER,
                "sub": "user-1234",
                "name": "Alice",
                "preferred_username": "alice",
            },
        ),
    ):
        first = asyncio.create_task(
            client.post(f"/auth/login_flow/{flow_id}", json={"client_id": CLIENT_ID})
        )
        await exchange_started.wait()
        second = await client.post(
            f"/auth/login_flow/{flow_id}", json={"client_id": CLIENT_ID}
        )
        release_exchange.set()
        first_response = await first

    assert second.status == HTTPStatus.CONFLICT
    assert first_response.status == HTTPStatus.OK
    assert (await first_response.json())["type"] == "create_entry"


async def test_oidc_callback_rejects_invalid_client_redirect(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test redirect validation happens before the authorization-code exchange."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    with patch(
        "homeassistant.components.auth.identity_providers.get_url",
        return_value="https://ha.example.com",
    ):
        resp = await client.post(
            "/auth/login_flow",
            json={
                "client_id": CLIENT_ID,
                "handler": ["oidc", _OIDC_IDP_ID],
                "redirect_uri": "https://other.example.com/callback",
            },
        )
    state = URL((await resp.json())["url"]).query["state"]

    with patch(
        "homeassistant.components.auth.indieauth.fetch_redirect_uris",
        return_value=[],
    ):
        resp = await client.get(
            f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}",
            allow_redirects=False,
        )

    assert resp.status == HTTPStatus.FORBIDDEN
    flow_id = hass.auth.login_flow.async_decode_external_state(state)
    assert flow_id is not None
    assert hass.auth.login_flow.async_get(flow_id)["step_id"] == "authorize"


async def test_concurrent_oidc_callbacks_advance_the_flow_once(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test two callbacks cannot both consume the external flow step."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    state = await _start_oidc_login(client)
    callback_url = f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}"
    both_validating = asyncio.Event()
    release_validation = asyncio.Event()
    validation_calls = 0

    async def verify_redirect_uri(*args: Any, **kwargs: Any) -> bool:
        nonlocal validation_calls
        validation_calls += 1
        if validation_calls == 2:
            both_validating.set()
        await release_validation.wait()
        return True

    with patch(
        "homeassistant.components.auth.login_flow.indieauth.verify_redirect_uri",
        side_effect=verify_redirect_uri,
    ):
        first = asyncio.create_task(client.get(callback_url, allow_redirects=False))
        second = asyncio.create_task(client.get(callback_url, allow_redirects=False))
        await both_validating.wait()
        release_validation.set()
        responses = await asyncio.gather(first, second)

    assert sorted(response.status for response in responses) == [
        HTTPStatus.FOUND,
        HTTPStatus.NOT_FOUND,
    ]
    flow_id = hass.auth.login_flow.async_decode_external_state(state)
    assert flow_id is not None
    assert hass.auth.login_flow.async_get(flow_id)["step_id"] == "finish"


async def test_oidc_external_step_rejects_direct_posts(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test only the state-validating callback can advance the external step."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    state = await _start_oidc_login(client)
    flow_id = hass.auth.login_flow.async_decode_external_state(state)
    assert flow_id is not None

    resp = await client.post(
        f"/auth/login_flow/{flow_id}",
        json={"client_id": CLIENT_ID, "code": "the-code"},
    )

    assert resp.status == HTTPStatus.BAD_REQUEST
    assert hass.auth.login_flow.async_get(flow_id)["step_id"] == "authorize"


async def test_oidc_finish_requires_the_browser_that_started_the_login(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test browser binding remains in force after the provider callback."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    state = await _start_oidc_login(client)

    resp = await client.get(
        f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}", allow_redirects=False
    )
    flow_id = URL(resp.headers["location"]).query["flow_id"]
    client.session.cookie_jar.clear()

    resp = await client.post(
        f"/auth/login_flow/{flow_id}", json={"client_id": CLIENT_ID}
    )

    assert resp.status == HTTPStatus.BAD_REQUEST
    assert hass.auth.login_flow.async_get(flow_id)["step_id"] == "finish"


async def test_concurrent_oidc_logins_have_independent_browser_tokens(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test starting another login does not invalidate the first one."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    first_state = await _start_oidc_login(client)
    await _start_oidc_login(client)

    resp = await client.get(
        f"{LOGIN_CALLBACK_PATH}?code=the-code&state={first_state}",
        allow_redirects=False,
    )

    assert resp.status == HTTPStatus.FOUND


async def test_oidc_callback_requires_the_browser_that_started_the_login(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test a login cannot be finished in a browser that did not start it."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    state = await _start_oidc_login(client)
    client.session.cookie_jar.clear()

    resp = await client.get(
        f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}", allow_redirects=False
    )

    assert resp.status == 400


async def test_oidc_callback_rejects_a_foreign_browser_token(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test a cookie from another login does not unlock this one."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    state = await _start_oidc_login(client)
    flow_id = hass.auth.login_flow.async_decode_external_state(state)
    assert flow_id is not None

    resp = await client.get(
        f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}",
        cookies={f"hass_login_browser_{flow_id}": "not-the-one"},
        allow_redirects=False,
    )

    assert resp.status == 400


async def test_oidc_callback_requires_state(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test a callback without a state parameter is refused."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)

    resp = await client.get(f"{LOGIN_CALLBACK_PATH}?code=the-code")

    assert resp.status == 400


async def test_oidc_callback_rejects_tampered_state(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test a state parameter that we did not sign is refused."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    state = await _start_oidc_login(client)

    resp = await client.get(f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}x")

    assert resp.status == 400


async def test_oidc_callback_rejects_unknown_flow(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test a correctly signed state for a finished flow is refused."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    state = hass.auth.login_flow.async_encode_external_state("does-not-exist")

    resp = await client.get(f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}")

    assert resp.status == 404


async def test_oidc_callback_rejects_changed_ip(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test the browser cannot move to another address mid login."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)

    result = await hass.auth.login_flow.async_init(
        ("oidc", _OIDC_IDP_ID),
        context={
            "ip_address": ip_address("1.2.3.4"),
            "redirect_uri": CLIENT_REDIRECT_URI,
            "login_callback_url": f"https://ha.example.com{LOGIN_CALLBACK_PATH}",
            "login_callback_private": True,
        },
    )

    state = URL(result["url"]).query["state"]
    resp = await client.get(f"{LOGIN_CALLBACK_PATH}?code=the-code&state={state}")

    assert resp.status == 400


async def test_login_callback_without_an_external_login(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test a state Home Assistant never signed is refused."""
    client = await async_setup_auth(hass, aiohttp_client)

    resp = await client.get(f"{LOGIN_CALLBACK_PATH}?code=the-code&state=whatever")

    assert resp.status == 400


async def test_oidc_provider_hidden_until_registered(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test the root is hidden and only active children are offered."""
    client = await async_setup_auth(hass, aiohttp_client, [{"type": "oidc"}])

    resp = await client.get("/auth/providers")
    assert (await resp.json())["providers"] == []

    await hass.auth.auth_providers[0].async_register_identity_provider(
        _OIDC_IDP_ID,
        domain="openid_connect",
        title="Example ID",
        spec=IdentityProvider(
            client_id="home-assistant",
            protocol=OpenIDConnect(issuer=_OIDC_ISSUER),
        ),
    )

    resp = await client.get("/auth/providers")
    assert (await resp.json())["providers"] == [
        {
            "name": "Example ID",
            "id": _OIDC_IDP_ID,
            "type": "oidc",
            "domain": "openid_connect",
        }
    ]


async def test_dormant_oidc_provider_is_hidden(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test suspended children are hidden from new logins."""
    client = await _setup_oidc(hass, aiohttp_client, aioclient_mock)
    hass.auth.auth_providers[0].async_suspend_identity_provider(_OIDC_IDP_ID)

    resp = await client.get("/auth/providers")

    assert (await resp.json())["providers"] == []


@pytest.mark.parametrize(
    ("payload", "expected_message"),
    [
        (
            {
                "code_challenge_method": "S256",
            },
            "code_challenge required when code_challenge_method is provided",
        ),
        (
            {
                "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            },
            "Transform algorithm not supported",
        ),
        (
            {
                "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                "code_challenge_method": "plain",
            },
            "Transform algorithm not supported",
        ),
        (
            {
                "code_challenge": "short",
                "code_challenge_method": "S256",
            },
            "Message format incorrect",
        ),
        (
            {
                "code_challenge": "a" * 43 + "=",
                "code_challenge_method": "S256",
            },
            "Message format incorrect",
        ),
        (
            {
                "response_type": "token",
            },
            "Response type not supported",
        ),
    ],
    ids=[
        "method_without_challenge",
        "challenge_without_method",
        "unsupported_plain_method",
        "challenge_too_short",
        "challenge_padded",
        "unsupported_response_type",
    ],
)
async def test_login_flow_pkce_validation(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    payload: dict[str, str],
    expected_message: str,
) -> None:
    """Test PKCE parameter validation in login_flow."""
    client = await async_setup_auth(hass, aiohttp_client, setup_api=True)
    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
            **payload,
        },
    )
    assert resp.status == HTTPStatus.BAD_REQUEST
    result = await resp.json()
    assert expected_message in result["message"]


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"client_id": CLIENT_ID + "?" + "x" * 2048}, id="client_id"),
        pytest.param(
            {"redirect_uri": CLIENT_REDIRECT_URI + "?" + "x" * 2048},
            id="redirect_uri",
        ),
    ],
)
async def test_login_flow_url_too_long(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    payload: dict[str, str],
) -> None:
    """Test login flows reject overly long URLs."""
    client = await async_setup_auth(hass, aiohttp_client)
    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
            **payload,
        },
    )
    assert resp.status == HTTPStatus.BAD_REQUEST
    assert not hass.auth.login_flow.async_progress()


@pytest.mark.parametrize(
    "path",
    [
        pytest.param(
            "/.well-known/oauth-authorization-server", id="authorization-server"
        ),
        pytest.param("/.well-known/oauth-protected-resource", id="protected-resource"),
        pytest.param(
            "/.well-known/oauth-protected-resource/api/",
            id="protected-resource-path",
        ),
    ],
)
async def test_well_known_auth_info_allows_cors(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator, path: str
) -> None:
    """Test browser clients can discover authorization server capabilities."""
    client = await async_setup_auth(hass, aiohttp_client, setup_api=True)

    resp = await client.get(
        path,
        headers={"origin": "https://client.example"},
    )

    assert resp.status == HTTPStatus.OK
    assert resp.headers["Access-Control-Allow-Origin"] == "https://client.example"


@pytest.mark.parametrize(
    ("http_config", "headers"),
    [
        pytest.param({}, {"Host": "[2001:db8::1]"}, id="direct"),
        pytest.param(
            {"use_x_forwarded_for": True, "trusted_proxies": ["127.0.0.1"]},
            {
                "X-Forwarded-For": "2001:db8::10",
                "X-Forwarded-Host": "[2001:db8::1]",
                "X-Forwarded-Proto": "http",
            },
            id="trusted-proxy",
        ),
    ],
)
async def test_login_client_id_matches_request_origin(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    http_config: dict[str, Any],
    headers: dict[str, str],
) -> None:
    """Test logging in with a public IP client_id that matches the request origin."""
    assert await async_setup_component(hass, "http", {"http": http_config})
    client = await async_setup_auth(hass, aiohttp_client)
    client_id = "http://[2001:db8::1]/"

    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": client_id,
            "handler": ["insecure_example", None],
            "redirect_uri": "http://[2001:db8::1]/?auth_callback=1",
        },
        headers=headers,
    )
    assert resp.status == HTTPStatus.OK
    step = await resp.json()

    resp = await client.post(
        f"/auth/login_flow/{step['flow_id']}",
        json={
            "client_id": client_id,
            "username": "test-user",
            "password": "test-pass",
        },
        headers=headers,
    )
    assert resp.status == HTTPStatus.OK
    step = await resp.json()
    assert step["type"] == "create_entry"

    resp = await client.post(
        "/auth/token",
        data={
            "client_id": client_id,
            "grant_type": "authorization_code",
            "code": step["result"],
        },
        headers=headers,
    )
    assert resp.status == HTTPStatus.OK
    tokens = await resp.json()
    assert "access_token" in tokens

    resp = await client.post(
        "/auth/token",
        data={
            "client_id": client_id,
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
        },
        headers=headers,
    )
    assert resp.status == HTTPStatus.OK


async def test_login_client_id_does_not_match_request_origin(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test a public IP client_id is rejected when the request origin differs."""
    client = await async_setup_auth(hass, aiohttp_client)

    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": "http://[2001:db8::1]/",
            "handler": ["insecure_example", None],
            "redirect_uri": "http://[2001:db8::1]/?auth_callback=1",
        },
        headers={"Host": "[2001:db8::2]"},
    )
    assert resp.status == HTTPStatus.BAD_REQUEST
    assert (await resp.json())["message"] == "Invalid client id"


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"Origin": "https://ha.example.com"}, "https://ha.example.com"),
        ({}, None),
    ],
    ids=["sent", "absent"],
)
async def test_login_flow_records_the_browser_origin(
    hass: HomeAssistant,
    aiohttp_client: ClientSessionGenerator,
    headers: dict[str, str],
    expected: str | None,
) -> None:
    """Test a provider can tell which page the login was started from."""
    client = await async_setup_auth(hass, aiohttp_client)

    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["insecure_example", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
        headers=headers,
    )

    assert resp.status == HTTPStatus.OK
    flow_id = (await resp.json())["flow_id"]
    assert hass.auth.login_flow.async_get(flow_id)["context"]["origin"] == expected


async def test_webauthn_login_requires_a_registered_passkey(
    hass: HomeAssistant, aiohttp_client: ClientSessionGenerator
) -> None:
    """Test an unknown passkey fails cleanly and a registered passkey can sign in."""
    origin = "https://ha.example.com"
    await async_process_ha_core_config(hass, {"external_url": origin})
    client = await async_setup_auth(hass, aiohttp_client, [{"type": "webauthn"}])
    provider = hass.auth.get_auth_provider("webauthn", None)
    assert isinstance(provider, WebAuthnProvider)
    user = await hass.auth.async_create_user("Alice")
    raw_credential_id = b"credential-1"
    credential_id = bytes_to_base64url(raw_credential_id)

    def passkey(credential_id: str) -> Credentials:
        return provider.async_create_credentials(
            asdict(
                WebAuthnCredential(
                    credential_id=credential_id,
                    rp_id="ha.example.com",
                    credential_public_key=bytes_to_base64url(b"public-key"),
                    sign_count=0,
                )
            )
        )

    # Another passkey, so the login screen offers passkeys at all.
    await hass.auth.async_link_user(user, passkey("credential-other"))
    await provider.async_initialize()
    existing_users = await hass.auth.async_get_users()

    response = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["webauthn", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
        headers={"Origin": origin},
    )
    assert response.status == HTTPStatus.OK
    step = await response.json()
    assert step["type"] == "form"
    flow_url = f"/auth/login_flow/{step['flow_id']}"
    login_input = {
        "client_id": CLIENT_ID,
        "authentication_credential": json.dumps(
            {
                "id": credential_id,
                "rawId": credential_id,
                "type": "public-key",
                "response": {
                    "clientDataJSON": bytes_to_base64url(b"{}"),
                    "authenticatorData": bytes_to_base64url(b"authenticator-data"),
                    "signature": bytes_to_base64url(b"signature"),
                    "userHandle": bytes_to_base64url(user.id.encode()),
                },
            }
        ),
    }

    with patch(
        "homeassistant.auth.providers.webauthn.verify_authentication_response",
        return_value=VerifiedAuthentication(
            credential_id=raw_credential_id,
            new_sign_count=1,
            credential_device_type=CredentialDeviceType.MULTI_DEVICE,
            credential_backed_up=True,
            user_verified=True,
        ),
    ) as verify:
        response = await client.post(flow_url, json=login_input)

        assert response.status == HTTPStatus.OK
        step = await response.json()
        assert step["type"] == "form"
        assert step["errors"] == {"base": "invalid_auth"}
        assert "result" not in step
        verify.assert_not_called()

        credentials = passkey(credential_id)
        await hass.auth.async_link_user(user, credentials)
        response = await client.post(flow_url, json=login_input)

    assert verify.call_count == 1
    assert response.status == HTTPStatus.OK
    step = await response.json()
    assert step["type"] == "create_entry"
    response = await client.post(
        "/auth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": step["result"],
        },
    )
    assert response.status == HTTPStatus.OK
    assert await hass.auth.async_get_users() == existing_users
    assert credentials.data["sign_count"] == 1
