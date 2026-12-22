"""Test the WebAuthn auth provider."""

from dataclasses import asdict
from datetime import timedelta
from ipaddress import ip_address
import json
from typing import Any
from unittest.mock import patch

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from freezegun.api import FrozenDateTimeFactory
import pytest
from pytest_homeassistant.common import CLIENT_ID
from webauthn.helpers.bytes_to_base64url import bytes_to_base64url

from homeassistant.auth import LastLoginMethodError
from homeassistant.auth.models import AuthFlowContext, AuthFlowResult, Credentials, User
from homeassistant.auth.providers import StepUpUnavailableError, webauthn
from homeassistant.core import HomeAssistant
from homeassistant.core_config import async_process_ha_core_config
from homeassistant.data_entry_flow import FlowResultType

from .webauthn_authenticator import SoftwareAuthenticator

ORIGIN = "https://ha.example.com"
CONTEXT = AuthFlowContext(ip_address=ip_address("192.168.1.10"))

# Alice isn't the owner, who can't remove their last login.
pytestmark = pytest.mark.usefixtures("hass_owner_user")
STEP_UP_CONTEXT = AuthFlowContext(ip_address=ip_address("192.168.1.10"), origin=ORIGIN)
CEREMONY_TIMEOUT = timedelta(milliseconds=webauthn.CEREMONY_TIMEOUT_MS + 1000)
# An EC2 key whose point is not on P-256.
OFF_CURVE_KEY = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: bytes(32), -3: bytes(32)})


@pytest.fixture
async def provider(hass: HomeAssistant) -> webauthn.WebAuthnProvider:
    """Return an initialized WebAuthn provider registered with the auth manager."""
    prv = webauthn.WebAuthnProvider(
        hass, hass.auth._store, webauthn.CONFIG_SCHEMA({"type": "webauthn"})
    )
    await prv.async_initialize()
    hass.auth._providers[(prv.type, prv.id)] = prv
    return prv


async def _add_passkey(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    user: User,
    credential_id: str,
    rp_id: str = "ha.example.com",
    public_key: bytes = b"public-key",
) -> Credentials:
    """Link a passkey to the user without running a ceremony."""
    credentials = provider.async_create_credentials(
        asdict(
            webauthn.WebAuthnCredential(
                credential_id=credential_id,
                rp_id=rp_id,
                credential_public_key=bytes_to_base64url(public_key),
                sign_count=0,
            )
        )
    )
    await hass.auth.async_link_user(user, credentials)
    # Like a restart, so the provider learns the passkey from the auth store.
    await provider.async_initialize()
    return credentials


async def _register(
    provider: webauthn.WebAuthnProvider,
    user: User,
    authenticator: SoftwareAuthenticator,
    origin: str = ORIGIN,
) -> Credentials:
    """Register the authenticator's passkey through a real ceremony."""
    options = await provider.async_start_registration(user, origin)
    await provider.async_verify_registration(
        user, authenticator.create(options, origin), origin
    )
    [credentials] = [
        credentials
        for credentials in user.credentials
        if credentials.data["credential_id"] == authenticator.id
    ]
    return credentials


@pytest.fixture
async def served_origin(hass: HomeAssistant) -> None:
    """Make ORIGIN a URL of this instance."""
    await async_process_ha_core_config(hass, {"external_url": ORIGIN})


def _credential_ids(provider: webauthn.WebAuthnProvider, user: User) -> list[str]:
    """Return the credential IDs of the user's passkeys."""
    return [meta.credential_id for meta in provider.async_list_credentials(user)]


async def _linked_user(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider, *credential_ids: str
) -> tuple[User, list[Credentials]]:
    """Return a user with passkeys and the credentials backing each of them."""
    user = await hass.auth.async_create_user("Alice")
    return user, [
        await _add_passkey(hass, provider, user, credential_id)
        for credential_id in credential_ids
    ]


async def test_provider_is_hidden_while_no_passkey_exists(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test the login screen does not offer a passkey nobody has."""
    assert provider.async_can_start_login(CONTEXT) is False

    _, [credentials] = await _linked_user(hass, provider, "credential-1")
    assert provider.async_can_start_login(CONTEXT) is True

    await hass.auth.async_remove_credentials(credentials)
    assert provider.async_can_start_login(CONTEXT) is False


async def test_removing_credentials_revokes_only_passkey_sessions(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test unlinking takes the passkey sessions and the stored key with it."""
    user, [credentials] = await _linked_user(hass, provider, "credential-1")
    passkey_token = await hass.auth.async_create_refresh_token(
        user, CLIENT_ID, credential=credentials
    )
    unrelated = await hass.auth.async_create_refresh_token(
        user, "https://other.example.com/"
    )

    await hass.auth.async_remove_credentials(credentials)

    assert hass.auth.async_get_refresh_token(passkey_token.id) is None
    assert hass.auth.async_get_refresh_token(unrelated.id) is unrelated
    assert _credential_ids(provider, user) == []


async def test_deleting_a_passkey_revokes_only_its_sessions(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test the sessions of the other passkeys stay when one passkey goes."""
    user, [deleted, kept] = await _linked_user(
        hass, provider, "credential-1", "credential-2"
    )
    deleted_token = await hass.auth.async_create_refresh_token(
        user, CLIENT_ID, credential=deleted
    )
    kept_token = await hass.auth.async_create_refresh_token(
        user, "https://other.example.com/", credential=kept
    )

    await provider.async_delete_credential(user, "credential-1")

    assert hass.auth.async_get_refresh_token(deleted_token.id) is None
    assert hass.auth.async_get_refresh_token(kept_token.id) is kept_token
    assert user.credentials == [kept]
    assert _credential_ids(provider, user) == ["credential-2"]


async def test_deleting_an_unknown_passkey(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test only a passkey of the user can be deleted."""
    user, _ = await _linked_user(hass, provider, "credential-1")
    other, _ = await _linked_user(hass, provider, "credential-2")

    with pytest.raises(webauthn.CredentialNotFoundError):
        await provider.async_delete_credential(user, "credential-2")

    assert _credential_ids(provider, other) == ["credential-2"]


@pytest.mark.usefixtures("served_origin")
async def test_verify_authentication_updates_the_passkey(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Test a verified assertion returns the passkey and stores its sign count."""
    user = await hass.auth.async_create_user("Alice")
    authenticator = SoftwareAuthenticator()
    credentials = await _register(provider, user, authenticator)
    freezer.tick(timedelta(seconds=5))
    pending, options = provider.async_start_authentication(ORIGIN)

    result = await provider.async_verify_authentication(
        authenticator.get(options, ORIGIN, user.id), pending.challenge, ORIGIN
    )

    assert result is credentials
    assert credentials.data["sign_count"] == 1
    assert credentials.data["last_used_at"] > credentials.data["created_at"]


@pytest.mark.usefixtures("served_origin")
@pytest.mark.parametrize(
    ("stored_key", "signing_key"),
    [
        pytest.param(
            SoftwareAuthenticator().public_key,
            ec.derive_private_key(42, ec.SECP256R1()),
            id="signature",
        ),
        pytest.param(
            OFF_CURVE_KEY,
            SoftwareAuthenticator().private_key,
            id="unusable-stored-key",
        ),
    ],
)
async def test_verify_authentication_rejects_a_failed_assertion(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    stored_key: bytes,
    signing_key: ec.EllipticCurvePrivateKey,
) -> None:
    """Test a rejected assertion leaves the passkey's sign count alone."""
    user = await hass.auth.async_create_user("Alice")
    authenticator = SoftwareAuthenticator(private_key=signing_key)
    credentials = await _add_passkey(
        hass, provider, user, authenticator.id, public_key=stored_key
    )
    pending, options = provider.async_start_authentication(ORIGIN)

    with pytest.raises(webauthn.InvalidAuthError, match="Authentication failed"):
        await provider.async_verify_authentication(
            authenticator.get(options, ORIGIN, user.id), pending.challenge, ORIGIN
        )

    assert credentials.data["sign_count"] == 0


@pytest.mark.usefixtures("served_origin")
async def test_verify_authentication_refuses_a_malformed_user_handle(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a user handle that isn't base64url fails like any bad credential."""
    credential = {
        "id": "Y3JlZGVudGlhbC0x",
        "rawId": "Y3JlZGVudGlhbC0x",
        "type": "public-key",
        "response": {
            "clientDataJSON": "e30",
            "authenticatorData": "AAAA",
            "signature": "AAAA",
            "userHandle": "A",
        },
    }

    with pytest.raises(webauthn.InvalidAuthError, match="Malformed credential"):
        await provider.async_verify_authentication(credential, b"challenge", ORIGIN)


@pytest.mark.usefixtures("served_origin")
async def test_registration_forgets_the_passkey_when_linking_fails(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a passkey that could not be linked can be registered again."""
    user = await hass.auth.async_create_user("Alice")
    authenticator = SoftwareAuthenticator()
    options = await provider.async_start_registration(user, ORIGIN)

    with (
        patch.object(hass.auth, "async_link_user", side_effect=ValueError),
        pytest.raises(ValueError),
    ):
        await provider.async_verify_registration(
            user, authenticator.create(options, ORIGIN), ORIGIN
        )

    assert provider.async_can_start_login(CONTEXT) is False
    await _register(provider, user, authenticator)
    assert provider.async_can_start_login(CONTEXT) is True


@pytest.mark.usefixtures("served_origin")
@pytest.mark.parametrize(
    ("user_handle", "passkey"),
    [
        pytest.param("alice", "bob", id="another-users-passkey"),
        pytest.param("alice", "unregistered", id="unknown-passkey"),
        pytest.param("unknown-user", "alice", id="unknown-user"),
    ],
)
async def test_verify_authentication_needs_the_users_own_passkey(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    user_handle: str,
    passkey: str,
) -> None:
    """Test the user handle and the credential ID have to name the same passkey."""
    alice = await hass.auth.async_create_user("Alice")
    bob = await hass.auth.async_create_user("Bob")
    authenticators = {
        name: SoftwareAuthenticator(credential_id=name.encode())
        for name in ("alice", "bob", "unregistered")
    }
    await _register(provider, alice, authenticators["alice"])
    await _register(provider, bob, authenticators["bob"])
    user_handles = {"alice": alice.id, "unknown-user": "unknown-user"}
    pending, options = provider.async_start_authentication(ORIGIN)

    with pytest.raises(webauthn.InvalidAuthError, match="No registered credentials"):
        await provider.async_verify_authentication(
            authenticators[passkey].get(options, ORIGIN, user_handles[user_handle]),
            pending.challenge,
            ORIGIN,
        )


async def test_last_passkey_guard_ignores_passkeys_for_unserved_relying_parties(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a passkey for a relying party HA no longer serves is no fallback."""
    await async_process_ha_core_config(hass, {"external_url": ORIGIN})
    user, _ = await _linked_user(hass, provider, "live-key")
    await _add_passkey(hass, provider, user, "stale-key", rp_id="old.example.com")

    with pytest.raises(LastLoginMethodError):
        await provider.async_delete_credential(user, "live-key")

    await provider.async_delete_credential(user, "stale-key")

    assert _credential_ids(provider, user) == ["live-key"]


@pytest.mark.parametrize(
    ("rp_id", "expected"),
    [
        pytest.param("ha.example.com", True, id="served"),
        pytest.param("old.example.com", False, id="unserved"),
    ],
)
async def test_fallback_login_needs_a_usable_passkey(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    rp_id: str,
    expected: bool,
) -> None:
    """Test only a passkey for a served relying party keeps the account open."""
    await async_process_ha_core_config(hass, {"external_url": ORIGIN})
    user = await hass.auth.async_create_user("Alice")
    credentials = await _add_passkey(hass, provider, user, "credential-1", rp_id)

    assert provider.async_is_fallback_login(credentials) is expected
    assert hass.auth.async_has_other_login_method(user) is expected


@pytest.mark.parametrize("context", [None, CONTEXT])
async def test_start_step_up_needs_an_origin(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    context: AuthFlowContext | None,
) -> None:
    """Test a passkey ceremony cannot start without an origin to run it for."""
    user, _ = await _linked_user(hass, provider, "credential-1")

    with pytest.raises(StepUpUnavailableError):
        await provider.async_start_step_up(user, context)


@pytest.mark.usefixtures("served_origin")
async def test_start_step_up_offers_the_users_passkeys(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test starting a step up scopes the ceremony to the user's own passkeys."""
    user, _ = await _linked_user(hass, provider, "credential-1", "credential-2")
    await _linked_user(hass, provider, "credential-3")
    # Made on another host, so it cannot sign this ceremony.
    await _add_passkey(hass, provider, user, "credential-4", rp_id="old.example.com")

    options = await provider.async_start_step_up(user, STEP_UP_CONTEXT)

    assert options["allowCredentials"] == [
        {"id": "credential-1", "type": "public-key"},
        {"id": "credential-2", "type": "public-key"},
    ]


@pytest.mark.usefixtures("served_origin")
async def test_start_step_up_needs_a_passkey_for_this_host(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a step up is unavailable where the user has no passkey."""
    user = await hass.auth.async_create_user("Alice")
    await _add_passkey(hass, provider, user, "credential-1", rp_id="old.example.com")

    with pytest.raises(StepUpUnavailableError, match="No passkey"):
        await provider.async_start_step_up(user, STEP_UP_CONTEXT)


@pytest.mark.usefixtures("served_origin")
@pytest.mark.parametrize(
    "user_handle",
    [
        pytest.param({}, id="omitted"),
        pytest.param({"userHandle": None}, id="null"),
    ],
)
async def test_step_up_accepts_an_assertion_without_user_handle(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    user_handle: dict[str, None],
) -> None:
    """Test a step up does not need the user handle, as the user is known."""
    user = await hass.auth.async_create_user("Alice")
    authenticator = SoftwareAuthenticator()
    credentials = await _register(provider, user, authenticator)
    options = await provider.async_start_step_up(user, STEP_UP_CONTEXT)
    assertion = authenticator.get(options, ORIGIN, user.id)
    del assertion["response"]["userHandle"]
    assertion["response"] |= user_handle

    await provider.async_verify_step_up(
        user, {webauthn.CONF_AUTHENTICATION_CREDENTIAL: assertion}, STEP_UP_CONTEXT
    )

    assert credentials.data["sign_count"] == 1


async def test_a_user_registers_a_passkey_on_every_domain(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a registration only excludes the passkeys of the same domain."""
    other_origin = "https://home.example.org"
    await async_process_ha_core_config(
        hass, {"external_url": ORIGIN, "internal_url": other_origin}
    )
    user = await hass.auth.async_create_user("Alice")
    first = SoftwareAuthenticator(credential_id=b"first")
    second = SoftwareAuthenticator(credential_id=b"second")
    await _register(provider, user, first)

    options = await provider.async_start_registration(user, other_origin)
    assert options["excludeCredentials"] == []
    credentials = await _register(provider, user, second, other_origin)

    assert credentials.data["rp_id"] == "home.example.org"
    options = await provider.async_start_registration(user, ORIGIN)
    assert options["excludeCredentials"] == [{"id": first.id, "type": "public-key"}]


async def test_every_cloud_domain_is_served(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a passkey of the instance domain still counts next to a custom domain."""
    user = await hass.auth.async_create_user("Alice")
    instance = await _add_passkey(
        hass, provider, user, "instance", rp_id="abc.ui.nabu.casa"
    )
    custom = await _add_passkey(hass, provider, user, "custom", rp_id="ha.custom.org")

    with patch(
        "homeassistant.helpers.network._get_cloud_urls",
        return_value=["https://ha.custom.org", "https://abc.ui.nabu.casa"],
    ):
        assert provider.async_is_fallback_login(instance) is True
        assert provider.async_is_fallback_login(custom) is True


async def test_internationalized_host_is_its_ascii_relying_party(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test the relying party ID is the punycode browsers hash."""
    await async_process_ha_core_config(
        hass, {"external_url": "https://xn--bcher-kva.example"}
    )
    user = await hass.auth.async_create_user("Alice")

    options = await provider.async_start_registration(
        user, "https://xn--bcher-kva.example"
    )

    assert options["rp"]["id"] == "xn--bcher-kva.example"


@pytest.mark.parametrize("context", [None, CONTEXT])
async def test_verify_step_up_needs_an_origin(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    context: AuthFlowContext | None,
) -> None:
    """Test a passkey proof is rejected when there is no origin to check it."""
    user, _ = await _linked_user(hass, provider, "credential-1")

    with pytest.raises(webauthn.InvalidStepUpError):
        await provider.async_verify_step_up(
            user, {webauthn.CONF_AUTHENTICATION_CREDENTIAL: "assertion"}, context
        )


@pytest.mark.usefixtures("served_origin")
async def test_verify_step_up_rejects_a_missing_challenge(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a proof is rejected when the user never started a step up."""
    user, _ = await _linked_user(hass, provider, "credential-1")

    with pytest.raises(webauthn.InvalidStepUpError):
        await provider.async_verify_step_up(
            user,
            {webauthn.CONF_AUTHENTICATION_CREDENTIAL: "assertion"},
            STEP_UP_CONTEXT,
        )


async def _start_step_up(
    provider: webauthn.WebAuthnProvider,
    user: User,
    authenticator: SoftwareAuthenticator,
) -> dict[str, Any]:
    """Start a step up and return the step up data the authenticator answers with."""
    options = await provider.async_start_step_up(user, STEP_UP_CONTEXT)
    return {
        webauthn.CONF_AUTHENTICATION_CREDENTIAL: authenticator.get(
            options, ORIGIN, user.id
        )
    }


@pytest.mark.usefixtures("served_origin")
async def test_verify_step_up_rejects_an_expired_challenge(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Test a valid proof is rejected once the challenge has timed out."""
    user = await hass.auth.async_create_user("Alice")
    authenticator = SoftwareAuthenticator()
    credentials = await _register(provider, user, authenticator)
    data = await _start_step_up(provider, user, authenticator)
    freezer.tick(CEREMONY_TIMEOUT)

    with pytest.raises(webauthn.InvalidStepUpError, match="No pending step up"):
        await provider.async_verify_step_up(user, data, STEP_UP_CONTEXT)

    assert credentials.data["sign_count"] == 0


@pytest.mark.usefixtures("served_origin")
async def test_step_up_succeeds_with_the_users_passkey(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a valid passkey proof from the user passes, and only once."""
    user = await hass.auth.async_create_user("Alice")
    authenticator = SoftwareAuthenticator()
    credentials = await _register(provider, user, authenticator)
    data = await _start_step_up(provider, user, authenticator)

    await provider.async_verify_step_up(user, data, STEP_UP_CONTEXT)

    assert credentials.data["sign_count"] == 1
    with pytest.raises(webauthn.InvalidStepUpError, match="No pending step up"):
        await provider.async_verify_step_up(user, data, STEP_UP_CONTEXT)


@pytest.mark.usefixtures("served_origin")
async def test_step_up_rejects_a_passkey_from_another_user(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a proof made with someone else's passkey does not count."""
    alice = await hass.auth.async_create_user("Alice")
    bob = await hass.auth.async_create_user("Bob")
    await _register(provider, alice, SoftwareAuthenticator(credential_id=b"alice"))
    bobs = SoftwareAuthenticator(credential_id=b"bob")
    await _register(provider, bob, bobs)
    options = await provider.async_start_step_up(alice, STEP_UP_CONTEXT)

    with pytest.raises(webauthn.InvalidStepUpError, match="Passkey step up failed"):
        await provider.async_verify_step_up(
            alice,
            {
                webauthn.CONF_AUTHENTICATION_CREDENTIAL: bobs.get(
                    options, ORIGIN, bob.id
                )
            },
            STEP_UP_CONTEXT,
        )


@pytest.mark.usefixtures("served_origin")
async def test_step_up_rejects_a_user_handle_naming_another_user(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test the user's own passkey does not count when it names someone else."""
    alice = await hass.auth.async_create_user("Alice")
    bob = await hass.auth.async_create_user("Bob")
    authenticator = SoftwareAuthenticator()
    credentials = await _register(provider, alice, authenticator)
    options = await provider.async_start_step_up(alice, STEP_UP_CONTEXT)

    with pytest.raises(webauthn.InvalidStepUpError, match="Passkey step up failed"):
        await provider.async_verify_step_up(
            alice,
            {
                webauthn.CONF_AUTHENTICATION_CREDENTIAL: authenticator.get(
                    options, ORIGIN, bob.id
                )
            },
            STEP_UP_CONTEXT,
        )

    assert credentials.data["sign_count"] == 0


@pytest.mark.usefixtures("served_origin")
async def test_verify_step_up_wraps_a_failed_assertion(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a passkey assertion for another challenge surfaces as a step up failure."""
    user = await hass.auth.async_create_user("Alice")
    authenticator = SoftwareAuthenticator()
    await _register(provider, user, authenticator)
    options = await provider.async_start_step_up(user, STEP_UP_CONTEXT)
    other_challenge = {**options, "challenge": bytes_to_base64url(b"other")}

    with pytest.raises(webauthn.InvalidStepUpError, match="Passkey step up failed"):
        await provider.async_verify_step_up(
            user,
            {
                webauthn.CONF_AUTHENTICATION_CREDENTIAL: authenticator.get(
                    other_challenge, ORIGIN, user.id
                )
            },
            STEP_UP_CONTEXT,
        )


@pytest.mark.parametrize(
    ("context", "reason"),
    [
        (CONTEXT, "invalid_origin"),
        (
            AuthFlowContext(ip_address=ip_address("192.168.1.10"), origin=None),
            "invalid_origin",
        ),
        (
            AuthFlowContext(
                ip_address=ip_address("192.168.1.10"), origin="http://ha.example.com"
            ),
            "invalid_origin",
        ),
    ],
    ids=["absent", "empty", "not usable for webauthn"],
)
async def test_login_flow_needs_an_origin_to_run_a_ceremony_for(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    context: AuthFlowContext,
    reason: str,
) -> None:
    """Test a passkey login is not offered without an origin to bind it to."""
    await _linked_user(hass, provider, "credential-1")

    result = await hass.auth.login_flow.async_init(
        (provider.type, provider.id), context=context
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == reason


def _assertion(
    result: AuthFlowResult, authenticator: SoftwareAuthenticator, user: User
) -> dict[str, str]:
    """Return the login form input the authenticator answers the shown form with."""
    options = json.loads(result["description_placeholders"]["webauthn_options"])
    return {
        webauthn.CONF_AUTHENTICATION_CREDENTIAL: json.dumps(
            authenticator.get(options, ORIGIN, user.id)
        )
    }


@pytest.mark.usefixtures("served_origin")
async def test_login_flow_signs_in_against_the_browser_origin(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test the passkey login runs for the browser origin and signs in with that key.

    Each passkey has its own credentials, so the session is tied to the one used.
    """
    user = await hass.auth.async_create_user("Alice")
    await _register(provider, user, SoftwareAuthenticator(credential_id=b"laptop"))
    phone = SoftwareAuthenticator(credential_id=b"phone")
    credentials = await _register(provider, user, phone)

    result = await hass.auth.login_flow.async_init(
        (provider.type, provider.id), context=STEP_UP_CONTEXT
    )
    assert result["type"] is FlowResultType.FORM
    result = await hass.auth.login_flow.async_configure(
        result["flow_id"], _assertion(result, phone, user)
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["result"] is credentials
    assert credentials.data["sign_count"] == 1


@pytest.mark.usefixtures("served_origin")
async def test_login_flow_rejects_a_failed_assertion(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a refused passkey login offers a new challenge to sign in with."""
    user = await hass.auth.async_create_user("Alice")
    authenticator = SoftwareAuthenticator()
    credentials = await _register(provider, user, authenticator)
    impostor = SoftwareAuthenticator(
        private_key=ec.derive_private_key(42, ec.SECP256R1())
    )
    result = await hass.auth.login_flow.async_init(
        (provider.type, provider.id), context=STEP_UP_CONTEXT
    )

    result = await hass.auth.login_flow.async_configure(
        result["flow_id"], _assertion(result, impostor, user)
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "invalid_auth"}
    result = await hass.auth.login_flow.async_configure(
        result["flow_id"], _assertion(result, authenticator, user)
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["result"] is credentials


@pytest.mark.usefixtures("served_origin")
async def test_login_flow_rejects_an_expired_challenge(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Test a passkey login is refused once its challenge has timed out."""
    user = await hass.auth.async_create_user("Alice")
    authenticator = SoftwareAuthenticator()
    credentials = await _register(provider, user, authenticator)
    result = await hass.auth.login_flow.async_init(
        (provider.type, provider.id), context=STEP_UP_CONTEXT
    )
    freezer.tick(CEREMONY_TIMEOUT)

    result = await hass.auth.login_flow.async_configure(
        result["flow_id"], _assertion(result, authenticator, user)
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "invalid_auth"}
    assert credentials.data["sign_count"] == 0
