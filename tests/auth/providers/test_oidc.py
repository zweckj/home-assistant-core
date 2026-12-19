"""Test the OpenID Connect auth provider."""

import asyncio
import base64
from dataclasses import dataclass
import hashlib
from ipaddress import ip_address
from typing import Any
from unittest.mock import AsyncMock, Mock, patch

from aiooidc.rp import OidcError, OidcTransientError, RelyingParty, TokenResponse
import pytest
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker
from yarl import URL

from homeassistant import auth
from homeassistant.auth import auth_store
from homeassistant.auth.models import AuthFlowResult
from homeassistant.auth.providers import insecure_example, oidc as oidc_auth
from homeassistant.auth.providers.oidc.const import (
    DEFAULT_SCOPES,
    PROVIDER_TYPE,
    STORAGE_KEY,
    STORAGE_VERSION,
)
from homeassistant.auth.providers.oidc.spec import IdentityProvider, OpenIDConnect
from homeassistant.auth.providers.oidc.store import IdentityProviderRecord, OidcStore
from homeassistant.const import EVENT_HOMEASSISTANT_FINAL_WRITE
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType, UnknownHandler
from homeassistant.util import dt as dt_util

from tests.components.auth.common import SUBJECT, discovery_document, jwk, make_id_token

ISSUER = "https://idp.example.com"
CLIENT_ID = "home-assistant"
REDIRECT_BASE = "https://ha.example.com"
LOGIN_CALLBACK_URL = f"{REDIRECT_BASE}/auth/login_callback"
REDIRECT_URI = f"{REDIRECT_BASE}/auth/login_callback"
IDP_ID = "test-idp"
IDP_DOMAIN = "openid_connect"

DISCOVERY_URL = f"{ISSUER}/.well-known/openid-configuration"
JWKS_URL = f"{ISSUER}/jwks"
TOKEN_URL = f"{ISSUER}/token"


def make_spec(
    *,
    issuer: str = ISSUER,
    client_id: str = CLIENT_ID,
    client_secret: str | None = None,
    scopes: tuple[str, ...] = DEFAULT_SCOPES,
    account_name_claim: str | None = None,
) -> IdentityProvider:
    """Return an OIDC identity provider spec for tests."""
    return IdentityProvider(
        client_id=client_id,
        client_secret=client_secret,
        protocol=OpenIDConnect(
            issuer=issuer, scopes=scopes, account_name_claim=account_name_claim
        ),
    )


@dataclass(slots=True)
class OidcProvider:
    """OIDC root and child used by tests."""

    root: oidc_auth.OidcAuthProvider
    child: oidc_auth.OidcIdentityProvider


@pytest.fixture
def mock_idp(aioclient_mock: AiohttpClientMocker) -> AiohttpClientMocker:
    """Mock the discovery document and key set of the identity provider."""
    aioclient_mock.get(DISCOVERY_URL, json=discovery_document(ISSUER))
    aioclient_mock.get(JWKS_URL, json={"keys": [jwk()]})
    return aioclient_mock


@pytest.fixture
async def manager(
    hass: HomeAssistant,
    hass_storage: dict[str, Any],
    aioclient_mock: AiohttpClientMocker,
) -> auth.AuthManager:
    """Return an auth manager with the OIDC provider enabled.

    Clients keep the session they are built with, so the mock comes first.
    """
    manager = await auth.auth_manager_from_config(hass, [{"type": PROVIDER_TYPE}], [])
    # The provider signs users out through hass.auth, so it has to be the same
    # manager that owns its store.
    hass.auth = manager
    return manager


@pytest.fixture
async def provider(manager: auth.AuthManager) -> OidcProvider:
    """Return a configured OIDC root and child provider."""
    root = manager.auth_providers[0]
    assert isinstance(root, oidc_auth.OidcAuthProvider)
    await root.async_register_identity_provider(
        IDP_ID,
        domain=IDP_DOMAIN,
        title="Example ID",
        spec=make_spec(),
    )
    child = root.async_get_child_provider(IDP_ID)
    assert isinstance(child, oidc_auth.OidcIdentityProvider)
    return OidcProvider(root, child)


def expected_at_hash(access_token: str) -> str:
    """Return the at_hash an RS256 ID token should carry for an access token."""
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest[:16]).decode("ascii").rstrip("=")


async def _start_login(
    manager: auth.AuthManager, *, link_user: bool = False
) -> AuthFlowResult:
    """Start a login at the identity provider and return its external step."""
    return await manager.login_flow.async_init(
        (PROVIDER_TYPE, IDP_ID),
        context={
            "ip_address": ip_address("127.0.0.1"),
            "redirect_uri": "https://ha.example.com/",
            "login_callback_url": LOGIN_CALLBACK_URL,
            "login_callback_private": True,
            "link_user": link_user,
        },
    )


async def _complete_login(
    manager: auth.AuthManager,
    aioclient_mock: AiohttpClientMocker,
    result: AuthFlowResult,
    *,
    token_response: dict[str, Any] | None = None,
    **id_token_claims: Any,
) -> AuthFlowResult:
    """Return to a started login with the identity provider's tokens."""
    if token_response is None:
        token_response = {
            "access_token": "at",
            "token_type": "Bearer",
            "refresh_token": "rt",
            "id_token": make_id_token(
                ISSUER,
                CLIENT_ID,
                nonce=URL(result["url"]).query["nonce"],
                at_hash=expected_at_hash("at"),
                **id_token_claims,
            ),
        }
    aioclient_mock.post(TOKEN_URL, json=token_response)
    result = await manager.login_flow.async_configure(
        result["flow_id"], {"code": "the-code"}
    )
    assert result["type"] is FlowResultType.EXTERNAL_STEP_DONE
    return await manager.login_flow.async_configure(result["flow_id"])


async def test_login_flow(
    hass: HomeAssistant,
    manager: auth.AuthManager,
    provider: OidcProvider,
    mock_idp: AiohttpClientMocker,
) -> None:
    """Test a full login signs a linked identity in to its user."""
    user = await manager.async_create_user("Alice")
    await manager.async_link_user(
        user,
        provider.child.async_create_credentials({"issuer": ISSUER, "subject": SUBJECT}),
    )
    revoke_token = AsyncMock()
    result = await _start_login(manager)

    assert result["type"] is FlowResultType.EXTERNAL_STEP
    query = URL(result["url"]).query
    assert query["client_id"] == CLIENT_ID
    assert query["code_challenge_method"] == "S256"
    assert query["redirect_uri"] == f"{REDIRECT_BASE}/auth/login_callback"

    with patch.object(RelyingParty, "revoke", revoke_token):
        result = await _complete_login(manager, mock_idp, result)
    assert result["type"] is FlowResultType.CREATE_ENTRY

    credentials = result["result"]
    assert not credentials.is_new
    assert await manager.async_get_user_by_credentials(credentials) is user
    # Nothing needs the identity provider later, so its refresh token is dropped.
    revoke_token.assert_awaited_once_with("rt")


async def test_login_flow_refused_when_not_configured(
    manager: auth.AuthManager,
) -> None:
    """Test signing in can't be started while the provider is unconfigured."""
    with pytest.raises(UnknownHandler):
        await manager.login_flow.async_init(
            (PROVIDER_TYPE, None),
            context={
                "ip_address": ip_address("127.0.0.1"),
                "redirect_uri": "https://ha.example.com/",
            },
        )


async def test_login_flow_aborts_when_configuration_changes(
    hass: HomeAssistant,
    manager: auth.AuthManager,
    provider: OidcProvider,
    mock_idp: AiohttpClientMocker,
) -> None:
    """Test a code from the old issuer is never sent to a replacement issuer."""
    result = await _start_login(manager)

    other_issuer = "https://other-idp.example.com"
    await provider.root.async_register_identity_provider(
        IDP_ID,
        domain=IDP_DOMAIN,
        title="Example ID",
        spec=make_spec(issuer=other_issuer, client_id="new-client"),
    )
    mock_idp.get(
        f"{other_issuer}/.well-known/openid-configuration",
        json=discovery_document(other_issuer),
    )
    mock_idp.post(
        f"{other_issuer}/token",
        json={"access_token": "at", "token_type": "Bearer"},
    )

    result = await _complete_login(manager, mock_idp, result)

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "configuration_changed"
    assert not any(
        call[1].host == "other-idp.example.com" for call in mock_idp.mock_calls
    )


async def test_login_flow_does_not_commit_after_configuration_changes(
    hass: HomeAssistant,
    manager: auth.AuthManager,
    provider: OidcProvider,
    mock_idp: AiohttpClientMocker,
) -> None:
    """Test a configuration change wins over an in-flight token exchange."""
    result = await _start_login(manager)

    nonce = URL(result["url"]).query["nonce"]
    result = await manager.login_flow.async_configure(
        result["flow_id"], {"code": "the-code"}
    )
    exchange_started = asyncio.Event()
    release_exchange = asyncio.Event()

    async def exchange_code(**kwargs: str) -> TokenResponse:
        exchange_started.set()
        await release_exchange.wait()
        return TokenResponse(
            access_token="at",
            id_token=make_id_token(ISSUER, CLIENT_ID, nonce=nonce),
            refresh_token="rt",
        )

    old_client = provider.child.async_client()
    with patch.object(old_client, "exchange_code", side_effect=exchange_code):
        finish_task = asyncio.create_task(
            manager.login_flow.async_configure(result["flow_id"])
        )
        await exchange_started.wait()
        await provider.root.async_register_identity_provider(
            IDP_ID,
            domain=IDP_DOMAIN,
            title="Example ID",
            spec=make_spec(
                issuer="https://other-idp.example.com", client_id="new-client"
            ),
        )
        release_exchange.set()
        result = await finish_task

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "configuration_changed"


async def test_login_flow_aborts_on_provider_error(
    hass: HomeAssistant,
    manager: auth.AuthManager,
    provider: OidcProvider,
    mock_idp: AiohttpClientMocker,
) -> None:
    """Test an error from the identity provider does not sign anybody in."""
    result = await _start_login(manager)

    result = await manager.login_flow.async_configure(
        result["flow_id"], {"error": "access_denied"}
    )
    assert result["type"] is FlowResultType.EXTERNAL_STEP_DONE

    result = await manager.login_flow.async_configure(result["flow_id"])
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "authorize_rejected"


async def test_login_flow_revokes_refresh_token_after_abort(
    manager: auth.AuthManager,
    provider: OidcProvider,
    mock_idp: AiohttpClientMocker,
) -> None:
    """Test an unadopted refresh token is revoked when login aborts."""
    result = await _start_login(manager)
    with patch.object(RelyingParty, "revoke") as revoke_token:
        result = await _complete_login(
            manager,
            mock_idp,
            result,
            token_response={
                "access_token": "at",
                "token_type": "Bearer",
                "refresh_token": "unadopted-rt",
                "id_token": make_id_token(ISSUER, CLIENT_ID, nonce="another-login"),
            },
        )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "invalid_id_token"
    revoke_token.assert_awaited_once_with("unadopted-rt")


@pytest.mark.parametrize(
    ("link_user", "result_type", "reason"),
    [
        pytest.param(False, FlowResultType.ABORT, "user_not_allowed", id="sign-in"),
        pytest.param(True, FlowResultType.CREATE_ENTRY, None, id="link"),
    ],
)
@pytest.mark.usefixtures("provider")
async def test_login_flow_with_an_unlinked_identity(
    manager: auth.AuthManager,
    mock_idp: AiohttpClientMocker,
    link_user: bool,
    result_type: FlowResultType,
    reason: str | None,
) -> None:
    """Test an identity that nobody linked can be linked but cannot sign in."""
    result = await _complete_login(
        manager, mock_idp, await _start_login(manager, link_user=link_user)
    )

    assert result["type"] is result_type
    assert result.get("reason") == reason


async def test_login_flow_leaves_mfa_to_the_identity_provider(
    hass: HomeAssistant,
    hass_storage: dict[str, Any],
    mock_idp: AiohttpClientMocker,
) -> None:
    """Test signing in with a linked identity skips Home Assistant MFA."""
    manager = await auth.auth_manager_from_config(
        hass, [{"type": PROVIDER_TYPE}], [{"type": "insecure_example", "data": []}]
    )
    hass.auth = manager
    root = manager.auth_providers[0]
    assert isinstance(root, oidc_auth.OidcAuthProvider)
    await root.async_register_identity_provider(
        IDP_ID, domain=IDP_DOMAIN, title="Example ID", spec=make_spec()
    )
    child = root.async_get_child_provider(IDP_ID)
    assert child is not None
    user = await manager.async_create_user("Alice")
    await manager.async_link_user(
        user, child.async_create_credentials({"issuer": ISSUER, "subject": SUBJECT})
    )
    await manager.async_enable_user_mfa(user, "insecure_example", {"pin": "123456"})

    result = await _complete_login(manager, mock_idp, await _start_login(manager))

    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_login_refreshes_the_account_name(
    manager: auth.AuthManager,
    provider: OidcProvider,
    mock_idp: AiohttpClientMocker,
) -> None:
    """Test the account name follows the identity provider at every sign-in."""
    await provider.root.async_register_identity_provider(
        IDP_ID,
        domain=IDP_DOMAIN,
        title="Example ID",
        spec=make_spec(account_name_claim="email"),
    )
    user = await manager.async_create_user("Alice")
    await manager.async_link_user(
        user,
        provider.child.async_create_credentials(
            {"issuer": ISSUER, "subject": SUBJECT, "account_name": "alice@example.com"}
        ),
    )

    result = await _complete_login(
        manager, mock_idp, await _start_login(manager), email="alice@example.org"
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert user.credentials[0].data["account_name"] == "alice@example.org"


async def test_credentials_are_bound_to_the_issuer(
    manager: auth.AuthManager, provider: OidcProvider
) -> None:
    """Test the same subject at another issuer is a different account."""
    user = await manager.async_create_user("Alice")
    first = await provider.child.async_get_or_create_credentials(
        {"issuer": ISSUER, "subject": SUBJECT}
    )
    await manager.async_link_user(user, first)

    same = await provider.child.async_get_or_create_credentials(
        {"issuer": ISSUER, "subject": SUBJECT}
    )
    other = await provider.child.async_get_or_create_credentials(
        {"issuer": "https://other-idp.example.com", "subject": SUBJECT}
    )

    assert same.id == first.id
    assert other.id != first.id
    assert other.is_new


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        pytest.param(None, False, id="configuration-removed"),
        pytest.param(
            make_spec(issuer="https://other-idp.example.com", client_id=CLIENT_ID),
            False,
            id="issuer-changed",
        ),
        pytest.param(
            make_spec(issuer=f"{ISSUER}/", client_id=CLIENT_ID),
            False,
            id="issuer-trailing-slash-changed",
        ),
        pytest.param(make_spec(), True, id="current-issuer"),
    ],
)
async def test_login_fallback_requires_current_issuer_configuration(
    manager: auth.AuthManager,
    provider: OidcProvider,
    aioclient_mock: AiohttpClientMocker,
    config: IdentityProvider | None,
    expected: bool,
) -> None:
    """Test only credentials usable with the current issuer count as a fallback."""
    user = await manager.async_create_user("Alice")
    credentials = await provider.child.async_get_or_create_credentials(
        {"issuer": ISSUER, "subject": SUBJECT}
    )
    await manager.async_link_user(user, credentials)

    assert manager.async_has_other_login_method(user)

    if config is None:
        provider.root.async_suspend_identity_provider(IDP_ID)
        await provider.root.async_end_identity_provider_sessions(IDP_ID)
    else:
        await provider.root.async_register_identity_provider(
            IDP_ID,
            domain=IDP_DOMAIN,
            title="Example ID",
            spec=config,
        )

    assert manager.async_has_other_login_method(user) is expected
    assert credentials in user.credentials
    assert aioclient_mock.mock_calls == []


async def test_pending_credentials_are_deduplicated(
    provider: OidcProvider,
) -> None:
    """Test concurrent flows cannot create two credentials for one identity."""
    first = await provider.child.async_get_or_create_credentials(
        {"issuer": ISSUER, "subject": SUBJECT}
    )
    second = await provider.child.async_get_or_create_credentials(
        {"issuer": ISSUER, "subject": SUBJECT}
    )

    assert second is first


async def test_deleting_the_config_clears_sessions(
    manager: auth.AuthManager,
    provider: OidcProvider,
) -> None:
    """Test removing the configuration signs every OIDC user out."""
    user = await manager.async_create_user("Alice")
    credentials = provider.child.async_create_credentials({"subject": SUBJECT})
    await manager.async_link_user(user, credentials)
    refresh_token = await manager.async_create_refresh_token(
        user, "https://ha.example.com/", credential=credentials
    )

    provider.root.async_suspend_identity_provider(IDP_ID)
    await provider.root.async_end_identity_provider_sessions(IDP_ID)

    assert not provider.child.active
    assert manager.async_get_refresh_token(refresh_token.id) is None


@pytest.mark.usefixtures("mock_idp")
async def test_reconfiguring_clears_existing_sessions(
    manager: auth.AuthManager,
    provider: OidcProvider,
) -> None:
    """Test provider changes cannot carry sessions across trust boundaries."""
    user = await manager.async_create_user("Alice")
    credentials = provider.child.async_create_credentials({"subject": SUBJECT})
    await manager.async_link_user(user, credentials)
    refresh_token = await manager.async_create_refresh_token(
        user, "https://ha.example.com/", credential=credentials
    )

    await provider.root.async_register_identity_provider(
        IDP_ID,
        domain=IDP_DOMAIN,
        title="Example ID",
        spec=make_spec(issuer="https://other-idp.example.com", client_id="new-client"),
    )

    assert manager.async_get_refresh_token(refresh_token.id) is None


async def test_editing_the_account_name_claim_keeps_existing_sessions(
    manager: auth.AuthManager,
    provider: OidcProvider,
) -> None:
    """Test an edit that only labels identities does not sign everybody out."""
    user = await manager.async_create_user("Alice")
    credentials = provider.child.async_create_credentials({"subject": SUBJECT})
    await manager.async_link_user(user, credentials)
    refresh_token = await manager.async_create_refresh_token(
        user, "https://ha.example.com/", credential=credentials
    )

    await provider.root.async_register_identity_provider(
        IDP_ID,
        domain=IDP_DOMAIN,
        title="Example ID",
        spec=make_spec(account_name_claim="email"),
    )

    assert manager.async_get_refresh_token(refresh_token.id) is not None


@pytest.mark.parametrize(
    "change",
    [
        {"issuer": "https://other-idp.example.com"},
        {"client_id": "other-client"},
        {"client_secret": "rotated"},
        {"scopes": ("openid", "profile")},
    ],
    ids=["issuer", "client-id", "client-secret", "scopes"],
)
@pytest.mark.usefixtures("mock_idp")
async def test_security_relevant_settings_clear_sessions(
    manager: auth.AuthManager,
    provider: OidcProvider,
    change: dict[str, Any],
) -> None:
    """Test sessions do not survive a change to who issued or authorized them."""
    user = await manager.async_create_user("Alice")
    credentials = provider.child.async_create_credentials({"subject": SUBJECT})
    await manager.async_link_user(user, credentials)
    refresh_token = await manager.async_create_refresh_token(
        user, "https://ha.example.com/", credential=credentials
    )

    await provider.root.async_register_identity_provider(
        IDP_ID,
        domain=IDP_DOMAIN,
        title="Example ID",
        spec=make_spec(**change),
    )

    assert manager.async_get_refresh_token(refresh_token.id) is None


@pytest.mark.parametrize(
    ("context", "reason"),
    [
        ({}, "no_url_available"),
        ({"login_callback_error": "unregistered_url"}, "unregistered_url"),
        (
            {"login_callback_url": "http://ha.example.com/auth/login_callback"},
            "insecure_transport",
        ),
    ],
    ids=["no-url", "unregistered-url", "insecure-transport"],
)
@pytest.mark.usefixtures("provider")
async def test_login_needs_a_callback_url(
    manager: auth.AuthManager, context: dict[str, Any], reason: str
) -> None:
    """Test a login aborts without a redirect URI that keeps the tokens private."""
    result = await manager.login_flow.async_init(
        (PROVIDER_TYPE, IDP_ID),
        context={
            "ip_address": ip_address("127.0.0.1"),
            "redirect_uri": "https://ha.example.com/",
            **context,
        },
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == reason


@pytest.mark.parametrize(
    "raw_data",
    [
        [],
        {"records": []},
        {
            "records": {
                IDP_ID: {
                    "idp_id": IDP_ID,
                    "domain": 1,
                    "accounts": "link",
                    "trust_key": "key",
                }
            }
        },
        {
            "records": {
                IDP_ID: {
                    "idp_id": IDP_ID,
                    "domain": IDP_DOMAIN,
                    "accounts": "bad",
                    "trust_key": "key",
                }
            }
        },
        {"sessions": ["not-a-mapping"]},
        {
            "records": {
                IDP_ID: {
                    "idp_id": IDP_ID,
                    "domain": IDP_DOMAIN,
                    "accounts": "link",
                    "trust_key": "key",
                }
            },
            "sessions": {"credential-id": []},
        },
        {
            "records": {
                IDP_ID: {
                    "idp_id": IDP_ID,
                    "domain": IDP_DOMAIN,
                    "accounts": "link",
                    "trust_key": "key",
                }
            },
            "sessions": {
                "credential-id": {
                    "credential_id": "credential-id",
                    "idp_id": IDP_ID,
                    "subject": SUBJECT,
                    "revalidate_after": "tomorrow",
                }
            },
        },
    ],
    ids=[
        "root",
        "records-container",
        "record-field",
        "record-policy",
        "sessions-container",
        "session-container",
        "session-field",
    ],
)
async def test_store_discards_malformed_data(
    hass: HomeAssistant,
    hass_storage: dict[str, Any],
    raw_data: Any,
) -> None:
    """Test malformed persisted data cannot break auth initialization."""
    hass_storage[STORAGE_KEY] = {
        "version": STORAGE_VERSION,
        "minor_version": 1,
        "key": STORAGE_KEY,
        "data": raw_data,
    }
    store = OidcStore(hass)

    await store.async_load()

    if raw_data == [] or not isinstance(raw_data.get("records", {}), dict):
        assert store.records == {}


async def test_store_records_that_records_were_discarded(
    hass: HomeAssistant,
    hass_storage: dict[str, Any],
) -> None:
    """Test losing registry records to corrupt storage is remembered."""
    hass_storage[STORAGE_KEY] = {
        "version": STORAGE_VERSION,
        "minor_version": 1,
        "key": STORAGE_KEY,
        "data": {"records": {IDP_ID: {"idp_id": IDP_ID, "domain": 1}}},
    }
    store = OidcStore(hass)

    await store.async_load()

    assert store.records == {}

    store.async_set_record(
        IdentityProviderRecord(
            idp_id=IDP_ID,
            domain=IDP_DOMAIN,
            trust_key="key",
        )
    )


async def test_store_writes_what_provisioning_reads(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """Test registry records are stored the way the provisioning version reads them."""
    store = OidcStore(hass)
    store.async_set_record(
        IdentityProviderRecord(idp_id=IDP_ID, domain=IDP_DOMAIN, trust_key="key")
    )

    hass.bus.async_fire(EVENT_HOMEASSISTANT_FINAL_WRITE)
    await hass.async_block_till_done()

    assert hass_storage[STORAGE_KEY]["data"] == {
        "records": {
            IDP_ID: {"domain": IDP_DOMAIN, "accounts": "link", "trust_key": "key"}
        }
    }


async def test_store_survives_a_restart(
    hass: HomeAssistant,
    hass_storage: dict[str, Any],
    manager: auth.AuthManager,
    provider: OidcProvider,
) -> None:
    """Test the registry is restored from disk."""
    hass.bus.async_fire(EVENT_HOMEASSISTANT_FINAL_WRITE)
    await hass.async_block_till_done()

    store = auth_store.AuthStore(hass)
    await store.async_load()
    restored = oidc_auth.OidcAuthProvider(
        hass, store, oidc_auth.CONFIG_SCHEMA({"type": PROVIDER_TYPE})
    )
    await restored.async_initialize()

    assert restored.data is not None
    assert IDP_ID in restored.data.records


async def test_dormant_children_after_restart_validate_existing_tokens(
    hass: HomeAssistant,
    manager: auth.AuthManager,
    provider: OidcProvider,
) -> None:
    """Test dormant children keep sessions that were already in use valid."""
    link_root = provider.root
    user = await manager.async_create_user("Alice")
    link_credentials = provider.child.async_create_credentials(
        {"issuer": ISSUER, "subject": SUBJECT}
    )
    await manager.async_link_user(user, link_credentials)
    link_token = await manager.async_create_refresh_token(
        user, "client", credential=link_credentials
    )
    link_token.last_used_at = dt_util.utcnow()
    link_root.async_suspend_identity_provider(IDP_ID)
    child = link_root.async_get_child_provider(IDP_ID)
    assert isinstance(child, oidc_auth.OidcIdentityProvider)
    child.async_validate_refresh_token(link_token)
    assert not child.async_can_start_login({})
    assert not child.async_is_fallback_login(link_credentials)
    with pytest.raises(OidcError):
        child.async_client()


async def test_discover_and_validate_identity_provider_helpers(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test helper validation maps network and discovery failures."""
    aioclient_mock.get("https://bad.example.com/discovery", status=503, json={})
    with pytest.raises(oidc_auth.IdentityProviderError) as err:
        await oidc_auth.async_discover_identity_provider(
            hass, "https://bad.example.com/discovery"
        )
    assert err.value.reason == "cannot_connect"

    aioclient_mock.get("https://malformed.example.com/discovery", json=[])
    with pytest.raises(oidc_auth.IdentityProviderError) as err:
        await oidc_auth.async_discover_identity_provider(
            hass, "https://malformed.example.com/discovery"
        )
    assert err.value.reason == "invalid_discovery"

    with pytest.raises(oidc_auth.IdentityProviderError) as err:
        await oidc_auth.async_validate_identity_provider(
            hass,
            oidc_auth.IdentityProvider(
                client_id="",
                protocol=oidc_auth.OpenIDConnect(issuer=ISSUER),
            ),
        )
    assert err.value.reason == "invalid_client_id"

    aioclient_mock.get(DISCOVERY_URL, json=discovery_document(ISSUER))
    spec = oidc_auth.IdentityProvider(
        client_id=CLIENT_ID, protocol=oidc_auth.OpenIDConnect(issuer=ISSUER)
    )
    assert await oidc_auth.async_validate_identity_provider(hass, spec) == spec


async def test_remove_identity_provider_suspends_and_reports_locked_users(
    hass: HomeAssistant,
    manager: auth.AuthManager,
    provider: OidcProvider,
    mock_idp: AiohttpClientMocker,
) -> None:
    """Test removing an IdP suspends flows, removes credentials and reports users."""
    await manager.async_create_user("Owner")
    locked = await manager.async_create_user("Locked")
    kept = await manager.async_create_user("Kept")
    locked_credentials = provider.child.async_create_credentials(
        {"issuer": ISSUER, "subject": "locked"}
    )
    kept_credentials = provider.child.async_create_credentials(
        {"issuer": ISSUER, "subject": "kept"}
    )
    await manager.async_link_user(locked, locked_credentials)
    await manager.async_link_user(kept, kept_credentials)
    example = insecure_example.ExampleAuthProvider(
        hass, manager._store, {"type": "insecure_example", "users": []}
    )
    manager._providers[(example.type, example.id)] = example
    await manager.async_link_user(
        kept, example.async_create_credentials({"username": "kept"})
    )
    flow = await _start_login(manager)
    removed = await provider.root.async_remove_identity_provider(IDP_ID)
    await hass.async_block_till_done()
    flow = await _complete_login(manager, mock_idp, flow)

    assert flow["type"] is FlowResultType.ABORT
    assert flow["reason"] == "configuration_changed"
    assert removed == [locked]
    assert locked_credentials not in locked.credentials
    assert kept_credentials not in kept.credentials


async def test_remove_identity_provider_keeps_the_last_login_of_the_owner(
    manager: auth.AuthManager, provider: OidcProvider
) -> None:
    """Test the owner's only login stays, as the auth core refuses to remove it."""
    owner = await manager.async_create_user("Owner")
    assert owner.is_owner
    credentials = provider.child.async_create_credentials(
        {"issuer": ISSUER, "subject": "owner"}
    )
    await manager.async_link_user(owner, credentials)

    removed = await provider.root.async_remove_identity_provider(IDP_ID)

    assert removed == [owner]
    assert credentials in owner.credentials
    assert provider.root.async_get_child_provider(IDP_ID) is None


def test_config_schema_rejects_root_provider_id() -> None:
    """Test the root OIDC engine cannot be configured with an ID."""
    with pytest.raises(Exception, match="ID is not allowed"):
        oidc_auth.CONFIG_SCHEMA({"type": PROVIDER_TYPE, "id": "child"})


async def test_async_get_provider_and_root_helpers(
    hass: HomeAssistant, manager: auth.AuthManager
) -> None:
    """Test root provider lookup and simple root helpers."""
    root = oidc_auth.async_get_provider(hass)
    assert isinstance(root, oidc_auth.OidcAuthProvider)
    assert not root.async_can_start_login({})
    root_flow = await root.async_login_flow({})
    result = await root_flow.async_step_init()
    assert result["reason"] == "not_configured"

    with patch.object(hass.auth, "get_auth_provider", return_value=None):
        assert oidc_auth.async_get_provider(hass) is None


async def test_async_get_data_initializes_unloaded_root(hass: HomeAssistant) -> None:
    """Test async_get_data initializes a fresh root provider."""
    store = auth_store.AuthStore(hass)
    await store.async_load()
    root = oidc_auth.OidcAuthProvider(
        hass, store, oidc_auth.CONFIG_SCHEMA({"type": PROVIDER_TYPE})
    )

    data = await root.async_get_data()

    assert root.data is data
    assert not list(root.child_providers)


async def test_child_basic_properties_and_dormant_errors(
    provider: OidcProvider,
) -> None:
    """Test child properties and dormant accessors."""
    assert provider.child.name == "Example ID"
    assert provider.child.domain == IDP_DOMAIN

    record = IdentityProviderRecord(
        idp_id="dormant",
        domain="example",
        trust_key="key",
    )
    dormant = oidc_auth.OidcIdentityProvider(provider.root, record)
    assert dormant.name == oidc_auth.OidcIdentityProvider.DEFAULT_TITLE
    assert dormant.domain == "example"
    with pytest.raises(OidcError, match="dormant"):
        _ = dormant.spec
    with pytest.raises(OidcError, match="dormant"):
        dormant.async_client()


async def test_link_provider_rejects_user_meta(
    manager: auth.AuthManager,
) -> None:
    """Test identity providers cannot create users."""
    root = manager.auth_providers[0]
    assert isinstance(root, oidc_auth.OidcAuthProvider)
    await root.async_register_identity_provider(
        "link-idp",
        domain=IDP_DOMAIN,
        title="Link IDP",
        spec=IdentityProvider(
            client_id=CLIENT_ID,
            protocol=OpenIDConnect(issuer=ISSUER),
        ),
    )
    child = root.async_get_child_provider("link-idp")
    assert isinstance(child, oidc_auth.OidcIdentityProvider)
    credentials = child.async_create_credentials({"issuer": ISSUER, "subject": SUBJECT})

    with pytest.raises(auth.InvalidAuthError, match="may only link"):
        await child.async_user_meta_for_credentials(credentials)


async def test_register_wraps_runtime_client_error(manager: auth.AuthManager) -> None:
    """Test runtime client construction failures become invalid_spec."""
    root = manager.auth_providers[0]
    assert isinstance(root, oidc_auth.OidcAuthProvider)

    with (
        patch(
            "homeassistant.auth.providers.oidc.RelyingParty",
            Mock(side_effect=OidcError("bad issuer")),
        ),
        pytest.raises(oidc_auth.IdentityProviderError) as err,
    ):
        await root.async_register_identity_provider(
            "bad-client",
            domain=IDP_DOMAIN,
            title="Bad client",
            spec=IdentityProvider(
                client_id=CLIENT_ID,
                protocol=OpenIDConnect(issuer=ISSUER),
            ),
        )

    assert err.value.reason == "invalid_spec"


async def test_discover_helper_maps_transient_error(hass: HomeAssistant) -> None:
    """Test discovery helper maps transient failures."""
    with (
        patch.object(
            oidc_auth,
            "discover",
            AsyncMock(side_effect=OidcTransientError("timeout")),
        ),
        pytest.raises(oidc_auth.IdentityProviderError) as err,
    ):
        await oidc_auth.async_discover_identity_provider(hass, DISCOVERY_URL)

    assert err.value.reason == "cannot_connect"


async def test_child_flow_start_abort_branches(provider: OidcProvider) -> None:
    """Test child login start abort branches."""
    flow = oidc_auth.OidcLoginFlow(provider.child)
    provider.root.async_suspend_identity_provider(IDP_ID)
    result = await flow.async_step_init()
    assert result["reason"] == "not_configured"

    await provider.root.async_register_identity_provider(
        IDP_ID,
        domain=IDP_DOMAIN,
        title="Example ID",
        spec=make_spec(),
    )
    flow = oidc_auth.OidcLoginFlow(provider.child)
    flow.context = {}
    result = await flow.async_step_init()
    assert result["reason"] == "no_url_available"


async def test_child_flow_provider_unavailable(
    provider: OidcProvider,
) -> None:
    """Test unavailable provider aborts the authorize step."""
    client = provider.child.async_client()
    flow = oidc_auth.OidcLoginFlow(provider.child)
    flow.context = {
        "login_callback_url": LOGIN_CALLBACK_URL,
        "login_callback_private": True,
    }
    with patch.object(client, "metadata", AsyncMock(side_effect=OidcError("down"))):
        result = await flow.async_step_init()

    assert result["reason"] == "provider_unavailable"


@pytest.mark.parametrize(
    ("exchange_result", "verify_result", "reason"),
    [
        pytest.param(
            OidcError("token failed"), None, "token_request_failed", id="token"
        ),
        pytest.param(
            TokenResponse(access_token="at", refresh_token="rt", id_token="id"),
            OidcError("bad id"),
            "invalid_id_token",
            id="id-token",
        ),
    ],
)
async def test_finish_oidc_abort_branches(
    provider: OidcProvider,
    exchange_result: TokenResponse | OidcError,
    verify_result: dict[str, Any] | OidcError | None,
    reason: str,
) -> None:
    """Test OIDC finish abort branches."""
    flow = oidc_auth.OidcLoginFlow(provider.child)
    flow._code = "code"
    flow._attempt = oidc_auth._Attempt(
        redirect_uri=REDIRECT_URI,
        generation=provider.child.generation,
        client=(client := AsyncMock()),
        protocol=provider.child.spec.protocol,
    )
    if isinstance(exchange_result, OidcError):
        client.exchange_code.side_effect = exchange_result
    else:
        client.exchange_code.return_value = exchange_result
    if isinstance(verify_result, OidcError):
        client.verify_id_token.side_effect = verify_result
    else:
        client.verify_id_token.return_value = verify_result

    result = await flow.async_step_finish()

    assert result["reason"] == reason


async def test_finish_refuses_a_response_from_another_issuer(
    provider: OidcProvider,
) -> None:
    """Test the code is not sent anywhere when another issuer sent it back."""
    flow = oidc_auth.OidcLoginFlow(provider.child)
    flow._attempt = oidc_auth._Attempt(
        redirect_uri=REDIRECT_URI,
        generation=provider.child.generation,
        client=(client := AsyncMock()),
        protocol=provider.child.spec.protocol,
    )
    client.verify_authorization_response_issuer.side_effect = OidcError("other issuer")
    await flow.async_step_authorize(
        {"code": "code", "iss": "https://other-idp.example.com"}
    )

    result = await flow.async_step_finish()

    assert result["reason"] == "authorize_failed"
    client.verify_authorization_response_issuer.assert_awaited_once_with(
        "https://other-idp.example.com"
    )
    client.exchange_code.assert_not_called()


async def test_root_remaining_lifecycle_branches(
    hass: HomeAssistant,
    manager: auth.AuthManager,
    provider: OidcProvider,
) -> None:
    """Test remaining root lifecycle branches."""
    store = auth_store.AuthStore(hass)
    await store.async_load()
    fresh = oidc_auth.OidcAuthProvider(
        hass, store, oidc_auth.CONFIG_SCHEMA({"type": PROVIDER_TYPE})
    )
    assert not list(fresh.child_providers)

    await provider.root.async_initialize()
    await provider.root.async_initialize()

    with pytest.raises(oidc_auth.IdentityProviderError, match="invalid_idp"):
        await provider.root.async_register_identity_provider(
            "",
            domain=IDP_DOMAIN,
            title="Invalid",
            spec=IdentityProvider(
                client_id=CLIENT_ID,
                protocol=OpenIDConnect(issuer=ISSUER),
            ),
        )

    await manager.async_create_user("Bob")
    await provider.root.async_remove_identity_provider(IDP_ID)


async def test_finish_without_authorization_code(provider: OidcProvider) -> None:
    """Test finish aborts when the callback has no code."""
    flow = oidc_auth.OidcLoginFlow(provider.child)

    result = await flow.async_step_finish()

    assert result["reason"] == "authorize_failed"


async def test_link_first_refresh_token_use_rejected_while_suspended(
    manager: auth.AuthManager,
    provider: OidcProvider,
) -> None:
    """Test a LINK code cannot start a session after suspension."""
    user = await manager.async_create_user("Alice")
    credentials = provider.child.async_create_credentials(
        {"issuer": ISSUER, "subject": SUBJECT}
    )
    await manager.async_link_user(user, credentials)
    refresh_token = await manager.async_create_refresh_token(
        user, "client", credential=credentials
    )
    provider.root.async_suspend_identity_provider(IDP_ID)

    with pytest.raises(auth.InvalidAuthError):
        provider.child.async_validate_refresh_token(refresh_token)


async def test_link_used_refresh_token_accepted_while_suspended(
    manager: auth.AuthManager,
    provider: OidcProvider,
) -> None:
    """Test a used LINK refresh token remains valid after suspension."""
    user = await manager.async_create_user("Alice")
    credentials = provider.child.async_create_credentials(
        {"issuer": ISSUER, "subject": SUBJECT}
    )
    await manager.async_link_user(user, credentials)
    refresh_token = await manager.async_create_refresh_token(
        user, "client", credential=credentials
    )
    refresh_token.last_used_at = dt_util.utcnow()
    provider.root.async_suspend_identity_provider(IDP_ID)

    provider.child.async_validate_refresh_token(refresh_token)


async def test_active_child_accepts_first_refresh_token_use(
    manager: auth.AuthManager,
    provider: OidcProvider,
) -> None:
    """Test an active child accepts the first refresh token use."""
    user = await manager.async_create_user("Alice")
    credentials = provider.child.async_create_credentials(
        {"issuer": ISSUER, "subject": SUBJECT}
    )
    await manager.async_link_user(user, credentials)
    refresh_token = await manager.async_create_refresh_token(
        user, "client", credential=credentials
    )

    provider.child.async_validate_refresh_token(refresh_token)
