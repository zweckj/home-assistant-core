"""A software passkey authenticator for WebAuthn tests."""

from dataclasses import dataclass, field
import hashlib
import json
import struct
from typing import Any

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers.bytes_to_base64url import bytes_to_base64url

FLAG_USER_PRESENT = 0x01
FLAG_USER_VERIFIED = 0x04
FLAG_ATTESTED_CREDENTIAL_DATA = 0x40


def _private_key() -> ec.EllipticCurvePrivateKey:
    """Return a fixed ES256 key, so the stored passkey is the same every run."""
    return ec.derive_private_key(0x5EC12E7_9A55_4E7, ec.SECP256R1())


@dataclass(kw_only=True)
class SoftwareAuthenticator:
    """A passkey that answers ceremonies like a browser with a platform authenticator."""

    credential_id: bytes = b"software-passkey"
    sign_count: int = 0
    private_key: ec.EllipticCurvePrivateKey = field(default_factory=_private_key)

    @property
    def id(self) -> str:
        """Return the credential ID as the relying party stores it."""
        return bytes_to_base64url(self.credential_id)

    @property
    def public_key(self) -> bytes:
        """Return the public key as a COSE EC2 key."""
        numbers = self.private_key.public_key().public_numbers()
        return cbor2.dumps(
            {
                1: 2,  # kty: EC2
                3: -7,  # alg: ES256
                -1: 1,  # crv: P-256
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )

    def _authenticator_data(self, rp_id: str, flags: int) -> bytes:
        return (
            hashlib.sha256(rp_id.encode()).digest()
            + bytes([flags])
            + struct.pack(">I", self.sign_count)
        )

    def _credential(self, response: dict[str, bytes]) -> dict[str, Any]:
        return {
            "id": self.id,
            "rawId": self.id,
            "type": "public-key",
            "response": {
                key: bytes_to_base64url(value) for key, value in response.items()
            },
        }

    @staticmethod
    def _client_data(ceremony: str, options: dict[str, Any], origin: str) -> bytes:
        return json.dumps(
            {"type": ceremony, "challenge": options["challenge"], "origin": origin}
        ).encode()

    def create(self, options: dict[str, Any], origin: str) -> dict[str, Any]:
        """Return the registration response to creation options, attesting `none`."""
        authenticator_data = (
            self._authenticator_data(
                options["rp"]["id"],
                FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_ATTESTED_CREDENTIAL_DATA,
            )
            + bytes(16)  # AAGUID
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + self.public_key
        )
        return self._credential(
            {
                "clientDataJSON": self._client_data("webauthn.create", options, origin),
                "attestationObject": cbor2.dumps(
                    {"fmt": "none", "attStmt": {}, "authData": authenticator_data}
                ),
            }
        )

    def get(
        self, options: dict[str, Any], origin: str, user_handle: str
    ) -> dict[str, Any]:
        """Return the assertion to request options, counting one more signature."""
        self.sign_count += 1
        authenticator_data = self._authenticator_data(
            options["rpId"], FLAG_USER_PRESENT | FLAG_USER_VERIFIED
        )
        client_data = self._client_data("webauthn.get", options, origin)
        signature = self.private_key.sign(
            authenticator_data + hashlib.sha256(client_data).digest(),
            ec.ECDSA(hashes.SHA256()),
        )
        return self._credential(
            {
                "clientDataJSON": client_data,
                "authenticatorData": authenticator_data,
                "signature": signature,
                "userHandle": user_handle.encode(),
            }
        )
