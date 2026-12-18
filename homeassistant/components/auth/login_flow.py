"""HTTP views handle login flow.

# GET /auth/providers

Return a list of auth providers. Example:

[
    {
        "name": "Local",
        "id": null,
        "type": "local_provider",
    }
]


# POST /auth/login_flow

Create a login flow. Will return the first step of the flow.

Pass in parameter 'client_id' and 'redirect_url' validate by indieauth.

Pass in parameter 'handler' to specify the auth provider to use. Auth providers
are identified by type and id.

Pass in parameter 'type' to say what the resulting authorization code is for.
The default is 'authorize', which mints a code for POST /auth/token to exchange
for tokens. Use 'link_user' to attach the credentials to the user who is already
signed in; starting that flow requires the user's bearer token, the code is only
redeemable by that user at POST /auth/link_user, and a provider may allow the
login purely so it can be linked even when it would refuse to create a new user.

Pass in optional parameters 'code_challenge' and 'code_challenge_method' for
PKCE (RFC 7636). The only supported method is 'S256'.

{
    "client_id": "https://hassbian.local:8123/",
    "handler": ["local_provider", null],
    "redirect_url": "https://hassbian.local:8123/",
    "type': "authorize",
    "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    "code_challenge_method": "S256"
}

Return value will be a step in a data entry flow. See the docs for data entry
flow for details.

{
    "data_schema": [
        {"name": "username", "type": "string"},
        {"name": "password", "type": "string"}
    ],
    "errors": {},
    "flow_id": "8f7e42faab604bcab7ac43c44ca34d58",
    "handler": ["insecure_example", null],
    "step_id": "init",
    "type": "form"
}


# POST /auth/login_flow/{flow_id}

Progress the flow. Most flows will be 1 page, but could optionally add extra
login challenges, like TFA. Once the flow has finished, the returned step will
have type FlowResultType.CREATE_ENTRY and "result" key will contain
an authorization code.

{
    "flow_id": "8f7e42faab604bcab7ac43c44ca34d58",
    "handler": ["insecure_example", null],
    "result": "411ee2f916e648d691e937ae9344681e",
    "title": "Example",
    "type": "create_entry",
    "version": 1
}
"""

import hmac
from http import HTTPStatus
from ipaddress import ip_address
import secrets
from typing import TYPE_CHECKING, Any

from aiohttp import hdrs, web
import probatio
from yarl import URL

from homeassistant import data_entry_flow
from homeassistant.auth import AuthManagerFlowManager
from homeassistant.auth.const import LOGIN_STATE_EXPIRATION
from homeassistant.auth.models import AuthFlowContext, AuthFlowResult, User
from homeassistant.auth.providers.oidc.const import PROVIDER_TYPE as OIDC_PROVIDER_TYPE
from homeassistant.components import onboarding
from homeassistant.components.http import (
    KEY_AUTHENTICATED,
    KEY_HASS,
    KEY_HASS_REFRESH_TOKEN_ID,
    KEY_HASS_USER,
    HomeAssistantView,
)
from homeassistant.components.http.auth_util import async_user_not_allowed_do_auth
from homeassistant.components.http.ban import (
    log_invalid_auth,
    process_success_login,
    process_wrong_login,
)
from homeassistant.components.http.const import MAX_UNAUTHENTICATED_BODY_SIZE
from homeassistant.components.http.data_validator import RequestDataValidator
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.network import (
    NoURLAvailableError,
    get_url,
    is_cloud_connection,
)
from homeassistant.util.network import is_local

from . import indieauth
from .identity_providers import (
    LOGIN_CALLBACK_PATH,
    LoginCallbackError,
    async_get_login_callback,
)

if TYPE_CHECKING:
    from . import StoreResultType

MAX_URL_LENGTH = 2048

BROWSER_TOKEN_COOKIE_PREFIX = "hass_login_browser_"
AUTH_COOKIE_PATH = "/auth"


def _browser_token_cookie(request: web.Request, flow_id: str) -> tuple[str, str]:
    """Return the name and path of the browser-token cookie of a login flow."""
    # Only this host can set a __Host- cookie, and only over HTTPS, so a
    # sibling domain can't plant one for a flow of its own.
    if request.secure:
        return f"__Host-{BROWSER_TOKEN_COOKIE_PREFIX}{flow_id}", "/"
    return f"{BROWSER_TOKEN_COOKIE_PREFIX}{flow_id}", AUTH_COOKIE_PATH


def _set_browser_token(
    request: web.Request, response: web.StreamResponse, flow_id: str, token: str
) -> None:
    """Tie the browser to a flow that leaves it for an external step."""
    name, path = _browser_token_cookie(request, flow_id)
    response.set_cookie(
        name,
        token,
        max_age=LOGIN_STATE_EXPIRATION,
        httponly=True,
        secure=request.secure,
        # Strict would drop the cookie on the top level navigation back.
        samesite="Lax",
        path=path,
    )


def _has_browser_token(request: web.Request, flow: AuthFlowResult) -> bool:
    """Return if the request comes from the browser that started the flow."""
    expected = flow["context"].get("browser_token")
    presented = request.cookies.get(_browser_token_cookie(request, flow["flow_id"])[0])
    return (
        expected is not None
        and presented is not None
        and hmac.compare_digest(expected, presented)
    )


@callback
def async_setup(hass: HomeAssistant, store_result: StoreResultType) -> None:
    """Component to allow users to login."""
    hass.http.register_view(WellKnownOAuthInfoView)
    hass.http.register_view(WellKnownProtectedResourceView)
    hass.http.register_view(AuthProvidersView)
    hass.http.register_view(LoginFlowIndexView(hass.auth.login_flow, store_result))
    hass.http.register_view(LoginFlowResourceView(hass.auth.login_flow, store_result))
    hass.http.register_view(LoginFlowCallbackView(hass.auth.login_flow))


class WellKnownOAuthInfoView(HomeAssistantView):
    """View to host the OAuth2 information."""

    requires_auth = False
    cors_allowed = True
    url = "/.well-known/oauth-authorization-server"
    name = "well-known/oauth-authorization-server"

    async def get(self, request: web.Request) -> web.Response:
        """Return the well known OAuth2 authorization info."""
        hass = request.app[KEY_HASS]
        # Some applications require absolute urls, so we prefer using the
        # current requests url if possible, with fallback to a relative url.
        try:
            url_prefix = get_url(hass, require_current_request=True)
        except NoURLAvailableError:
            url_prefix = ""

        metadata = {
            "authorization_endpoint": f"{url_prefix}/auth/authorize",
            "token_endpoint": f"{url_prefix}/auth/token",
            "revocation_endpoint": f"{url_prefix}/auth/revoke",
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none"],
            "revocation_endpoint_auth_methods_supported": ["none"],
            # Home Assistant accepts URL-based client_ids via IndieAuth without
            # prior registration, and discovers allowed redirect URIs from link
            # tags or a Client ID Metadata Document served at the client_id URL.
            # This flag advertises that support
            # (draft-ietf-oauth-client-id-metadata-document).
            "client_id_metadata_document_supported": True,
            "code_challenge_methods_supported": ["S256"],
            "response_types_supported": ["code"],
            "service_documentation": (
                "https://contributors.home-assistant.io/core/internals/auth-api/"
            ),
        }

        # Add issuer only when we have a valid base URL (RFC 8414 compliance)
        if url_prefix:
            metadata["issuer"] = url_prefix

        return self.json(metadata)


class WellKnownProtectedResourceView(HomeAssistantView):
    """View to host the OAuth2 Protected Resource Metadata per RFC9728."""

    requires_auth = False
    cors_allowed = True
    url = "/.well-known/oauth-protected-resource"
    extra_urls = ["/.well-known/oauth-protected-resource/{resource_path:.+}"]
    name = "well-known/oauth-protected-resource"

    async def get(
        self, request: web.Request, resource_path: str | None = None
    ) -> web.Response:
        """Return the protected resource metadata."""
        hass = request.app[KEY_HASS]
        try:
            url_prefix = get_url(hass, require_current_request=True)
        except NoURLAvailableError:
            return self.json_message("No URL available", HTTPStatus.NOT_FOUND)

        raw_suffix = (
            request.rel_url.raw_path.removeprefix(self.url)
            if resource_path is not None
            else ""
        )
        if raw_suffix and not await hass.http.async_path_requires_auth(
            request, raw_suffix
        ):
            return self.json_message("Resource not found", HTTPStatus.NOT_FOUND)

        return self.json(
            {
                "resource": f"{url_prefix}{raw_suffix}",
                "authorization_servers": [url_prefix],
                "resource_documentation": (
                    "https://contributors.home-assistant.io/core/internals/auth-api/"
                ),
            }
        )


class AuthProvidersView(HomeAssistantView):
    """View to get available auth providers."""

    url = "/auth/providers"
    name = "api:auth:providers"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        """Get available auth providers."""
        hass = request.app[KEY_HASS]
        if not onboarding.async_is_user_onboarded(hass):
            return self.json_message(
                message="Onboarding not finished",
                status_code=HTTPStatus.BAD_REQUEST,
                message_code="onboarding_required",
            )

        try:
            remote_address = ip_address(request.remote)  # type: ignore[arg-type]
        except ValueError:
            return self.json_message(
                message="Invalid remote IP",
                status_code=HTTPStatus.BAD_REQUEST,
                message_code="invalid_remote_ip",
            )

        cloud_connection = is_cloud_connection(hass)
        context = AuthFlowContext(ip_address=remote_address)

        providers = [
            {
                "name": provider.name,
                "id": provider.id,
                "type": provider.type,
            }
            | ({"domain": domain} if (domain := provider.domain) is not None else {})
            for provider in hass.auth.auth_providers
            if provider.async_can_start_login(context)
        ]

        preselect_remember_me = not cloud_connection and is_local(remote_address)

        return self.json(
            {
                "providers": providers,
                "preselect_remember_me": preselect_remember_me,
            }
        )


def _prepare_result_json(result: AuthFlowResult) -> dict[str, Any]:
    """Convert result to JSON serializable dict."""
    if result["type"] is data_entry_flow.FlowResultType.CREATE_ENTRY:
        return {
            key: val for key, val in result.items() if key not in ("result", "data")
        }

    if result["type"] is not data_entry_flow.FlowResultType.FORM:
        return result  # type: ignore[return-value]

    data = dict(result)
    if (schema := result["data_schema"]) is None:
        data["data_schema"] = []
    else:
        data["data_schema"] = probatio.to_field_list(schema)

    return data


class LoginFlowBaseView(HomeAssistantView):
    """Base class for the login views."""

    requires_auth = False
    max_body_size = MAX_UNAUTHENTICATED_BODY_SIZE

    def __init__(
        self,
        flow_mgr: AuthManagerFlowManager,
        store_result: StoreResultType,
    ) -> None:
        """Initialize the flow manager index view."""
        self._flow_mgr = flow_mgr
        self._store_result = store_result

    async def _async_flow_result_to_response(
        self,
        request: web.Request,
        client_id: str,
        result: AuthFlowResult,
    ) -> web.Response:
        """Convert the flow result to a response."""
        if result["type"] is not data_entry_flow.FlowResultType.CREATE_ENTRY:
            # @log_invalid_auth does not work here since it returns HTTP 200.
            # We need to manually log failed login attempts.
            if (
                result["type"] is data_entry_flow.FlowResultType.FORM
                and (errors := result.get("errors"))
                and errors.get("base")
                in (
                    "invalid_auth",
                    "invalid_code",
                )
            ):
                await process_wrong_login(request)
            return self.json(_prepare_result_json(result))

        hass = request.app[KEY_HASS]

        context = result["context"]
        if not await indieauth.verify_redirect_uri(
            hass,
            client_id,
            context["redirect_uri"],
            allow_loopback_port_change=bool(context.get("code_challenge"))
            and context.get("code_challenge_method") == "S256",
            request_scheme=request.scheme,
            request_netloc=request.host,
        ):
            return self.json_message("Invalid redirect URI", HTTPStatus.FORBIDDEN)

        result.pop("data")
        context = result.pop("context")
        link_user = context.get("link_user", False)

        result_obj = result.pop("result")

        # Result can be None if credential was never linked to a user before.
        user = await hass.auth.async_get_user_by_credentials(result_obj)

        if user is not None and (
            user_access_error := async_user_not_allowed_do_auth(hass, user)
        ):
            return self.json_message(
                f"Login blocked: {user_access_error}", HTTPStatus.FORBIDDEN
            )

        # Attaching an identity is not a sign in, so it must not clear the
        # failed login counter for the address.
        if not link_user:
            process_success_login(request)
        # We overwrite the Credentials object with the string code to retrieve it.
        result["result"] = self._store_result(
            client_id,
            result_obj,
            "link_user" if link_user else "authorize",
            code_challenge=context.get("code_challenge"),
            code_challenge_method=context.get("code_challenge_method"),
            link_user_id=context.get("link_user_id"),
        )  # type: ignore[typeddict-item]

        return self.json(result)


class LoginFlowIndexView(LoginFlowBaseView):
    """View to create a login flow."""

    url = "/auth/login_flow"
    name = "api:auth:login_flow"

    async def get(self, request: web.Request) -> web.Response:
        """Do not allow index of flows in progress."""
        return web.Response(status=HTTPStatus.METHOD_NOT_ALLOWED)

    @RequestDataValidator(
        probatio.Schema(
            {
                probatio.Required("client_id"): probatio.All(
                    str, probatio.Length(max=MAX_URL_LENGTH)
                ),
                probatio.Required("handler"): probatio.All(
                    [probatio.Any(str, None)],
                    probatio.Length(2, 2),
                    probatio.Coerce(tuple),
                ),
                probatio.Required("redirect_uri"): probatio.All(
                    str, probatio.Length(max=MAX_URL_LENGTH)
                ),
                # S256 challenges are always 43 unpadded base64url characters.
                probatio.Optional("code_challenge"): probatio.Match(
                    r"^[A-Za-z0-9_-]{43}\Z"
                ),
                probatio.Optional("code_challenge_method"): str,
                probatio.Optional("response_type"): str,
                probatio.Optional("type", default="authorize"): str,
            }
        )
    )
    @log_invalid_auth
    async def post(self, request: web.Request, data: dict[str, Any]) -> web.Response:
        """Create a new login flow."""
        client_id: str = data["client_id"]
        redirect_uri: str = data["redirect_uri"]

        if not indieauth.verify_client_id(
            client_id, request_scheme=request.scheme, request_netloc=request.host
        ):
            return self.json_message("Invalid client id", HTTPStatus.BAD_REQUEST)

        if data.get("response_type", "code") != "code":
            return self.json_message(
                "Response type not supported", HTTPStatus.BAD_REQUEST
            )

        code_challenge = data.get("code_challenge")
        code_challenge_method = data.get("code_challenge_method")
        if code_challenge_method is not None and not code_challenge:
            return self.json_message(
                "code_challenge required when code_challenge_method is provided",
                HTTPStatus.BAD_REQUEST,
            )
        # RFC 7636 4.3: the method defaults to "plain", which is not supported.
        if code_challenge is not None and code_challenge_method != "S256":
            return self.json_message(
                "Transform algorithm not supported", HTTPStatus.BAD_REQUEST
            )

        handler: tuple[str, str] = tuple(data["handler"])
        link_user = data["type"] == "link_user"

        flow_context = AuthFlowContext(
            ip_address=ip_address(request.remote),  # type: ignore[arg-type]
            client_id=client_id,
            redirect_uri=redirect_uri,
            link_user=link_user,
            origin=request.headers.get(hdrs.ORIGIN),
        )
        if link_user:
            # The http middleware only authenticates active users.
            if not request[KEY_AUTHENTICATED]:
                return self.json_message(
                    "Authentication required", HTTPStatus.UNAUTHORIZED
                )
            user: User = request[KEY_HASS_USER]
            if user.system_generated:
                return self.json_message(
                    "System users cannot link credentials", HTTPStatus.FORBIDDEN
                )
            # A new identity is a lasting way in, so a bare session is not enough.
            if not request.app[KEY_HASS].auth.async_has_step_up(
                request.get(KEY_HASS_REFRESH_TOKEN_ID)
            ):
                return self.json_message("Step up required", HTTPStatus.FORBIDDEN)
            flow_context["link_user_id"] = user.id
        if code_challenge and code_challenge_method:
            flow_context["code_challenge"] = code_challenge
            flow_context["code_challenge_method"] = code_challenge_method
        if handler[0] == OIDC_PROVIDER_TYPE:
            try:
                login_callback = async_get_login_callback(request.app[KEY_HASS])
            except LoginCallbackError as err:
                flow_context["login_callback_error"] = err.reason
            else:
                flow_context["login_callback_url"] = login_callback.url
                flow_context["login_callback_private"] = login_callback.private

        try:
            result = await self._flow_mgr.async_init(
                handler,
                context=flow_context,
            )
        except data_entry_flow.UnknownHandler:
            return self.json_message("Invalid handler specified", HTTPStatus.NOT_FOUND)
        except data_entry_flow.UnknownStep:
            return self.json_message(
                "Handler does not support init", HTTPStatus.BAD_REQUEST
            )

        response = await self._async_flow_result_to_response(request, client_id, result)

        if result["type"] is data_entry_flow.FlowResultType.EXTERNAL_STEP:
            # Set after the first step ran, so that step cannot read it.
            flow_context["browser_token"] = secrets.token_urlsafe(32)
            _set_browser_token(
                request, response, result["flow_id"], flow_context["browser_token"]
            )

        return response


class LoginFlowResourceView(LoginFlowBaseView):
    """View to interact with the flow manager."""

    url = "/auth/login_flow/{flow_id}"
    name = "api:auth:login_flow:resource"

    def __init__(
        self,
        flow_mgr: AuthManagerFlowManager,
        store_result: StoreResultType,
    ) -> None:
        """Initialize the login flow resource view."""
        super().__init__(flow_mgr, store_result)
        self._flows_in_progress: set[str] = set()

    async def get(self, request: web.Request) -> web.Response:
        """Do not allow getting status of a flow in progress."""
        return self.json_message("Invalid flow specified", HTTPStatus.NOT_FOUND)

    async def post(self, request: web.Request, flow_id: str) -> web.Response:
        """Handle progressing a login flow request."""
        # Checked before the lookup, as a finished flow is gone while its
        # response is still being built.
        if flow_id in self._flows_in_progress:
            return self.json_message(
                "Flow request already in progress", HTTPStatus.CONFLICT
            )
        self._flows_in_progress.add(flow_id)
        try:
            # Also covers log_invalid_auth, so the next attempt waits until a
            # failed login has been counted.
            return await self._async_post(request, flow_id=flow_id)
        finally:
            self._flows_in_progress.remove(flow_id)

    @RequestDataValidator(
        probatio.Schema(
            {probatio.Required("client_id"): str},
            extra=probatio.ALLOW_EXTRA,
        )
    )
    @log_invalid_auth
    async def _async_post(
        self, request: web.Request, data: dict[str, Any], flow_id: str
    ) -> web.Response:
        """Progress the login flow."""
        client_id: str = data.pop("client_id")

        if not indieauth.verify_client_id(
            client_id, request_scheme=request.scheme, request_netloc=request.host
        ):
            return self.json_message("Invalid client id", HTTPStatus.BAD_REQUEST)

        try:
            # do not allow change ip during login flow
            flow = self._flow_mgr.async_get(flow_id)
            if flow["context"]["ip_address"] != ip_address(request.remote):  # type: ignore[arg-type]
                return self.json_message("IP address changed", HTTPStatus.BAD_REQUEST)
            if flow["context"].get("client_id") != client_id:
                return self.json_message("Client ID changed", HTTPStatus.BAD_REQUEST)
            if "browser_token" in flow["context"]:
                if self._flow_mgr.async_is_awaiting_external_callback(flow_id):
                    return self.json_message(
                        "External callback required", HTTPStatus.BAD_REQUEST
                    )
                if not _has_browser_token(request, flow):
                    return self.json_message(
                        "Login was not started in this browser",
                        HTTPStatus.BAD_REQUEST,
                    )
            result = await self._flow_mgr.async_configure(flow_id, data)
        except data_entry_flow.UnknownFlow:
            return self.json_message("Invalid flow specified", HTTPStatus.NOT_FOUND)
        except probatio.Invalid:
            return self.json_message("User input malformed", HTTPStatus.BAD_REQUEST)

        response = await self._async_flow_result_to_response(request, client_id, result)
        if result["type"] in (
            data_entry_flow.FlowResultType.ABORT,
            data_entry_flow.FlowResultType.CREATE_ENTRY,
        ):
            name, path = _browser_token_cookie(request, flow_id)
            response.del_cookie(name, path=path, secure=request.secure)
        return response

    async def delete(self, request: web.Request, flow_id: str) -> web.Response:
        """Cancel a flow in progress."""
        try:
            self._flow_mgr.async_abort(flow_id)
        except data_entry_flow.UnknownFlow:
            return self.json_message("Invalid flow specified", HTTPStatus.NOT_FOUND)

        response = self.json_message("Flow aborted")
        name, path = _browser_token_cookie(request, flow_id)
        response.del_cookie(name, path=path, secure=request.secure)
        return response


class LoginFlowCallbackView(HomeAssistantView):
    """Receive the redirect back from an external step of a login flow."""

    url = LOGIN_CALLBACK_PATH
    name = "api:auth:login_flow:callback"
    requires_auth = False

    def __init__(self, flow_mgr: AuthManagerFlowManager) -> None:
        """Initialize the callback view."""
        self._flow_mgr = flow_mgr

    async def get(self, request: web.Request) -> web.Response:
        """Resume the login flow the external party was started for."""
        hass = request.app[KEY_HASS]

        if (state := request.query.get("state")) is None:
            return self.json_message("Missing state parameter", HTTPStatus.BAD_REQUEST)

        if (flow_id := self._flow_mgr.async_decode_external_state(state)) is None:
            return self.json_message("Invalid state parameter", HTTPStatus.BAD_REQUEST)

        try:
            flow = self._flow_mgr.async_get(flow_id)
        except data_entry_flow.UnknownFlow:
            return self.json_message("Invalid flow specified", HTTPStatus.NOT_FOUND)

        if not self._flow_mgr.async_is_awaiting_external_callback(flow_id):
            return self.json_message("Invalid flow specified", HTTPStatus.NOT_FOUND)

        try:
            remote_address = ip_address(request.remote)  # type: ignore[arg-type]
        except ValueError:
            return self.json_message("Invalid remote IP", HTTPStatus.BAD_REQUEST)

        # do not allow change ip during login flow
        if flow["context"]["ip_address"] != remote_address:
            return self.json_message("IP address changed", HTTPStatus.BAD_REQUEST)

        # The signed state only proves the flow exists, not who started it.
        if not _has_browser_token(request, flow):
            return self.json_message(
                "Login was not started in this browser", HTTPStatus.BAD_REQUEST
            )

        context = flow["context"]
        if not await indieauth.verify_redirect_uri(
            hass,
            context["client_id"],
            context["redirect_uri"],
            allow_loopback_port_change=bool(context.get("code_challenge"))
            and context.get("code_challenge_method") == "S256",
            request_scheme=request.scheme,
            request_netloc=request.host,
        ):
            return self.json_message("Invalid redirect URI", HTTPStatus.FORBIDDEN)

        # The redirect URI check awaited, so a concurrent callback may have won.
        if not self._flow_mgr.async_is_awaiting_external_callback(flow_id):
            return self.json_message("Invalid flow specified", HTTPStatus.NOT_FOUND)

        user_input = {
            key: value for key, value in request.query.items() if key != "state"
        }

        try:
            await self._flow_mgr.async_configure(flow_id, user_input)
        except data_entry_flow.UnknownFlow:
            return self.json_message("Invalid flow specified", HTTPStatus.NOT_FOUND)
        except probatio.Invalid:
            return self.json_message("User input malformed", HTTPStatus.BAD_REQUEST)

        location = URL("/auth/authorize").with_query(
            {
                "flow_id": flow_id,
                "client_id": flow["context"]["client_id"],
                "redirect_uri": flow["context"]["redirect_uri"],
                "auth_callback": "1",
            }
        )
        response = web.Response(
            status=HTTPStatus.FOUND, headers={"location": str(location)}
        )
        # Renewed so the finish step does not inherit the time spent away.
        _set_browser_token(request, response, flow_id, flow["context"]["browser_token"])
        return response
