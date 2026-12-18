"""Test the WebAuthn auth provider."""

from dataclasses import asdict
from ipaddress import ip_address
import time
from unittest.mock import ANY, Mock, patch

import pytest
from pytest_homeassistant.common import CLIENT_ID
from webauthn.helpers.bytes_to_base64url import bytes_to_base64url
from webauthn.helpers.exceptions import InvalidAuthenticationResponse

from homeassistant.auth.models import AuthFlowContext, Credentials, User
from homeassistant.auth.providers import webauthn
from homeassistant.core import HomeAssistant
from homeassistant.core_config import async_process_ha_core_config
from homeassistant.data_entry_flow import FlowResultType

ORIGIN = "https://ha.example.com"
CONTEXT = AuthFlowContext(ip_address=ip_address("192.168.1.10"))
STEP_UP_CONTEXT = AuthFlowContext(ip_address=ip_address("192.168.1.10"), origin=ORIGIN)
RELYING_PARTY = webauthn._RelyingParty("ha.example.com", ORIGIN)


@pytest.fixture
async def provider(hass: HomeAssistant) -> webauthn.WebAuthnProvider:
    """Return an initialized WebAuthn provider registered with the auth manager."""
    prv = webauthn.WebAuthnProvider(hass, hass.auth._store, {"type": "webauthn"})
    await prv.async_initialize()
    hass.auth._providers[(prv.type, prv.id)] = prv
    return prv


async def _add_passkey(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    user: User,
    credential_id: str,
    rp_id: str = "ha.example.com",
) -> Credentials:
    """Link a passkey to the user without running a ceremony."""
    credentials = provider.async_create_credentials(
        asdict(
            webauthn.WebAuthnCredential(
                credential_id=credential_id,
                rp_id=rp_id,
                credential_public_key=bytes_to_base64url(b"public-key"),
                sign_count=0,
            )
        )
    )
    await hass.auth.async_link_user(user, credentials)
    # Like a restart, so the provider learns the passkey from the auth store.
    await provider.async_initialize()
    return credentials


def _credential_ids(provider: webauthn.WebAuthnProvider, user: User) -> list[str]:
    """Return the credential IDs of the user's passkeys."""
    return [meta.credential_id for meta in provider.async_list_credentials_meta(user)]


async def _linked_user(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider, *credential_ids: str
) -> tuple[User, list[Credentials]]:
    """Return a user with passkeys and the credentials backing each of them."""
    user = await hass.auth.async_create_user("Alice")
    return user, [
        await _add_passkey(hass, provider, user, credential_id)
        for credential_id in credential_ids
    ]


def test_a_user_can_have_several_passkeys(
    provider: webauthn.WebAuthnProvider,
) -> None:
    """Test the auth core may link a credential for every passkey of a user."""
    assert provider.support_multiple_credentials is True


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


@pytest.mark.parametrize("origin", [None, ORIGIN])
def test_restore_keys_are_held_back(hass: HomeAssistant, origin: str | None) -> None:
    """Test no ceremony runs for the shared restore relying party yet."""
    with pytest.raises(webauthn.InvalidAuthError):
        webauthn._async_relying_party(hass, origin, restore=True)


def test_restore_relying_party_is_shared_once_enabled(hass: HomeAssistant) -> None:
    """Test restore keys use the companion app relying party, not the origin."""
    with patch(f"{webauthn.__name__}.RESTORE_KEYS_ENABLED", True):
        relying_party = webauthn._async_relying_party(hass, None, restore=True)

    assert relying_party == webauthn._RelyingParty(
        webauthn.RESTORE_RP_ID, webauthn.RESTORE_ORIGINS
    )


async def test_login_flow_refuses_a_restore_ceremony(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a restore key cannot sign in while restore keys are held back."""
    await _linked_user(hass, provider, "credential-1")

    result = await hass.auth.login_flow.async_init(
        (provider.type, provider.id),
        context=AuthFlowContext(ip_address=ip_address("192.168.1.10"), restore=True),
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "invalid_origin"


async def test_last_passkey_guard_ignores_restore_keys(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a restore key does not count as a way to sign in."""
    await async_process_ha_core_config(hass, {"external_url": ORIGIN})
    user, [credentials] = await _linked_user(hass, provider, "live-key")
    await _add_passkey(hass, provider, user, "restore-key", webauthn.RESTORE_RP_ID)

    with pytest.raises(webauthn.LastLoginMethodError):
        await provider.async_delete_credential(user, "live-key")

    await provider.async_delete_credential(user, "restore-key")
    assert user.credentials == [credentials]
    assert provider.async_can_login_with_credentials(credentials) is True


async def test_deleting_a_passkey_revokes_its_pending_logins(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a code minted before the deletion cannot be redeemed afterwards."""
    user, [credentials, _] = await _linked_user(
        hass, provider, "credential-1", "credential-2"
    )
    revoked: list[Credentials] = []
    hass.auth.async_add_credentials_revoked_listener(revoked.append)

    await provider.async_delete_credential(user, "credential-1")

    assert revoked == [credentials]


async def test_verify_authentication_updates_the_passkey(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a verified assertion returns the passkey and stores its sign count."""
    user, [credentials] = await _linked_user(hass, provider, "credential-1")
    parsed = Mock(id="credential-1", response=Mock(user_handle=user.id.encode()))

    with (
        patch(f"{webauthn.__name__}._async_relying_party", return_value=RELYING_PARTY),
        patch(
            f"{webauthn.__name__}.parse_authentication_credential_json",
            return_value=parsed,
        ),
        patch(
            f"{webauthn.__name__}.verify_authentication_response",
            return_value=Mock(new_sign_count=7),
        ) as verify,
    ):
        result = await provider.async_verify_authentication(
            "assertion", b"challenge", ORIGIN
        )

    assert result is credentials
    assert verify.call_args.kwargs["credential_public_key"] == b"public-key"
    assert credentials.data["sign_count"] == 7
    assert credentials.data["last_used_at"] >= credentials.data["created_at"]


async def test_verify_authentication_rejects_a_failed_assertion(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a rejected assertion leaves the passkey's sign count alone."""
    user, [credentials] = await _linked_user(hass, provider, "credential-1")
    parsed = Mock(id="credential-1", response=Mock(user_handle=user.id.encode()))

    with (
        patch(f"{webauthn.__name__}._async_relying_party", return_value=RELYING_PARTY),
        patch(
            f"{webauthn.__name__}.parse_authentication_credential_json",
            return_value=parsed,
        ),
        patch(
            f"{webauthn.__name__}.verify_authentication_response",
            side_effect=InvalidAuthenticationResponse("bad signature"),
        ),
        pytest.raises(webauthn.InvalidAuthError),
    ):
        await provider.async_verify_authentication("assertion", b"challenge", ORIGIN)

    assert credentials.data["sign_count"] == 0


async def test_registration_forgets_the_passkey_when_linking_fails(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a passkey that could not be linked can be registered again."""
    user = await hass.auth.async_create_user("Alice")
    provider._pending_registration_challenges[user.id] = (
        b"challenge",
        time.time() + 60,
    )

    with (
        patch(f"{webauthn.__name__}._async_relying_party", return_value=RELYING_PARTY),
        patch(
            f"{webauthn.__name__}.verify_registration_response",
            return_value=Mock(
                credential_id=b"credential-1",
                credential_public_key=b"public-key",
                sign_count=0,
            ),
        ),
        patch.object(hass.auth, "async_link_user", side_effect=ValueError),
        pytest.raises(ValueError),
    ):
        await provider.async_verify_registration(user, {}, ORIGIN)

    assert provider.async_can_start_login(CONTEXT) is False


@pytest.mark.parametrize(
    ("user_handle", "credential_id"),
    [
        pytest.param("owner", "credential-2", id="another-users-passkey"),
        pytest.param("owner", "unknown", id="unknown-passkey"),
        pytest.param("unknown-user", "credential-1", id="unknown-user"),
    ],
)
async def test_verify_authentication_needs_the_users_own_passkey(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    user_handle: str,
    credential_id: str,
) -> None:
    """Test the user handle and the credential ID have to name the same passkey."""
    user, _ = await _linked_user(hass, provider, "credential-1")
    await _linked_user(hass, provider, "credential-2")
    handle = user.id if user_handle == "owner" else user_handle
    parsed = Mock(id=credential_id, response=Mock(user_handle=handle.encode()))

    with (
        patch(f"{webauthn.__name__}._async_relying_party", return_value=RELYING_PARTY),
        patch(
            f"{webauthn.__name__}.parse_authentication_credential_json",
            return_value=parsed,
        ),
        patch(f"{webauthn.__name__}.verify_authentication_response") as verify,
        pytest.raises(webauthn.InvalidAuthError),
    ):
        await provider.async_verify_authentication("assertion", b"challenge", ORIGIN)

    verify.assert_not_called()


async def test_last_passkey_guard_ignores_passkeys_for_unserved_relying_parties(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a passkey for a relying party HA no longer serves is no fallback."""
    await async_process_ha_core_config(hass, {"external_url": ORIGIN})
    user, _ = await _linked_user(hass, provider, "live-key")
    await _add_passkey(hass, provider, user, "stale-key", rp_id="old.example.com")

    with pytest.raises(webauthn.LastLoginMethodError):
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
async def test_can_login_with_credentials_needs_a_usable_passkey(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    rp_id: str,
    expected: bool,
) -> None:
    """Test only a passkey for a served relying party keeps the account open."""
    await async_process_ha_core_config(hass, {"external_url": ORIGIN})
    user = await hass.auth.async_create_user("Alice")
    credentials = await _add_passkey(hass, provider, user, "credential-1", rp_id)

    assert provider.async_can_login_with_credentials(credentials) is expected
    assert hass.auth.async_has_other_login_method(user) is expected


@pytest.mark.parametrize("context", [None, CONTEXT])
async def test_start_step_up_needs_an_origin(
    hass: HomeAssistant,
    provider: webauthn.WebAuthnProvider,
    context: AuthFlowContext | None,
) -> None:
    """Test a passkey ceremony cannot start without an origin to run it for."""
    user, _ = await _linked_user(hass, provider, "credential-1")

    with pytest.raises(webauthn.InvalidAuthError):
        await provider.async_start_step_up(user, context)


async def test_start_step_up_offers_the_users_passkeys(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test starting a step up scopes the ceremony to the user's own passkeys."""
    user, _ = await _linked_user(hass, provider, "credential-1", "credential-2")

    with patch(f"{webauthn.__name__}._async_relying_party", return_value=RELYING_PARTY):
        options = await provider.async_start_step_up(user, STEP_UP_CONTEXT)

    assert len(options["allowCredentials"]) == 2
    assert user.id in provider._pending_step_up_challenges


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


async def test_verify_step_up_rejects_an_expired_challenge(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a proof is rejected, and cleared, once the challenge has timed out."""
    user, _ = await _linked_user(hass, provider, "credential-1")
    provider._pending_step_up_challenges[user.id] = (b"challenge", time.time() - 1)

    with (
        patch.object(provider, "async_verify_authentication") as verify,
        pytest.raises(webauthn.InvalidStepUpError),
    ):
        await provider.async_verify_step_up(
            user,
            {webauthn.CONF_AUTHENTICATION_CREDENTIAL: "assertion"},
            STEP_UP_CONTEXT,
        )

    verify.assert_not_awaited()
    assert user.id not in provider._pending_step_up_challenges


async def test_step_up_succeeds_with_the_users_passkey(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a valid passkey proof from the user clears the step up challenge."""
    user, [credentials] = await _linked_user(hass, provider, "credential-1")
    provider._pending_step_up_challenges[user.id] = (b"challenge", time.time() + 60)

    with patch.object(
        provider, "async_verify_authentication", return_value=credentials
    ) as verify:
        await provider.async_verify_step_up(
            user,
            {webauthn.CONF_AUTHENTICATION_CREDENTIAL: "assertion"},
            STEP_UP_CONTEXT,
        )

    verify.assert_awaited_once_with("assertion", b"challenge", ORIGIN, False)
    assert user.id not in provider._pending_step_up_challenges


async def test_step_up_rejects_a_passkey_from_another_user(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a proof made with someone else's passkey does not count."""
    user, _ = await _linked_user(hass, provider, "credential-1")
    _, [others] = await _linked_user(hass, provider, "credential-2")
    provider._pending_step_up_challenges[user.id] = (b"challenge", time.time() + 60)

    with (
        patch.object(provider, "async_verify_authentication", return_value=others),
        pytest.raises(webauthn.InvalidStepUpError),
    ):
        await provider.async_verify_step_up(
            user,
            {webauthn.CONF_AUTHENTICATION_CREDENTIAL: "assertion"},
            STEP_UP_CONTEXT,
        )


async def test_verify_step_up_wraps_a_failed_assertion(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a rejected passkey assertion surfaces as a step up failure."""
    user, _ = await _linked_user(hass, provider, "credential-1")
    provider._pending_step_up_challenges[user.id] = (b"challenge", time.time() + 60)

    with (
        patch.object(
            provider,
            "async_verify_authentication",
            side_effect=webauthn.InvalidAuthError("nope"),
        ),
        pytest.raises(webauthn.InvalidStepUpError),
    ):
        await provider.async_verify_step_up(
            user,
            {webauthn.CONF_AUTHENTICATION_CREDENTIAL: "assertion"},
            STEP_UP_CONTEXT,
        )


@pytest.mark.parametrize(
    ("context", "reason"),
    [
        (CONTEXT, "missing_origin"),
        (
            AuthFlowContext(ip_address=ip_address("192.168.1.10"), origin=None),
            "missing_origin",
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


async def test_login_flow_signs_in_against_the_browser_origin(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test the passkey login runs for the browser origin and signs in with that key.

    Each passkey has its own credentials, so the session is tied to the one used.
    """
    _, [_, credentials] = await _linked_user(
        hass, provider, "credential-1", "credential-2"
    )

    with patch(
        f"{webauthn.__name__}._async_relying_party", return_value=RELYING_PARTY
    ) as relying_party:
        result = await hass.auth.login_flow.async_init(
            (provider.type, provider.id), context=STEP_UP_CONTEXT
        )
        assert result["type"] is FlowResultType.FORM
        assert result["description_placeholders"]["webauthn_options"]

        with patch.object(
            provider, "async_verify_authentication", return_value=credentials
        ) as verify:
            result = await hass.auth.login_flow.async_configure(
                result["flow_id"],
                {webauthn.CONF_AUTHENTICATION_CREDENTIAL: "assertion"},
            )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["result"] is credentials
    verify.assert_awaited_once_with("assertion", ANY, ORIGIN, False)
    assert relying_party.call_args.args[1] == ORIGIN


async def test_login_flow_rejects_an_expired_challenge(
    hass: HomeAssistant, provider: webauthn.WebAuthnProvider
) -> None:
    """Test a passkey login is refused once its challenge has timed out."""
    _, [credentials] = await _linked_user(hass, provider, "credential-1")

    with patch(f"{webauthn.__name__}._async_relying_party", return_value=RELYING_PARTY):
        result = await hass.auth.login_flow.async_init(
            (provider.type, provider.id), context=STEP_UP_CONTEXT
        )
        flow = hass.auth.login_flow._progress[result["flow_id"]]
        flow._challenge_expires_at = time.time() - 1

        with patch.object(
            provider, "async_verify_authentication", return_value=credentials
        ) as verify:
            result = await hass.auth.login_flow.async_configure(
                result["flow_id"],
                {webauthn.CONF_AUTHENTICATION_CREDENTIAL: "assertion"},
            )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "invalid_auth"}
    verify.assert_not_awaited()
