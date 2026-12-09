"""Local key service for the split model.

In production this is the one component that runs inside a confidential
enclave (Azure Gov SEV-SNP / SGX); this module is the local stand-in used to
validate the wrap/re-wrap protocol before any enclave deployment.

The service holds a single RSA keypair (the key-encrypting key). Nodes never
see its private key: an owner wraps a DEK under the service's *public* key and
sends only the wrapped blob; the service unwraps with its private key and
re-wraps the DEK under the reader's public key. File bytes never reach the
service — anything too large to be a wrapped key is rejected outright.
"""
import base64
import hashlib

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

# RSA-2048 OAEP-SHA256 wraps up to 190 bytes; a 32-byte DEK is well within it.
# A wrapped DEK is 256 bytes under RSA-2048, 512 under RSA-4096. Real files
# are orders of magnitude larger, so the ceiling cleanly separates keys from
# data-plane payloads.
MAX_WRAPPED_DEK_LEN = 1024


class AccessDenied(Exception):
    """Raised when the on-chain ACL refuses a rewrap request."""


def generate_keypair(bits: int = 2048) -> RSA.RsaKey:
    return RSA.generate(bits)


def public_pem(key: RSA.RsaKey) -> str:
    return key.publickey().export_key().decode()


def private_pem(key: RSA.RsaKey) -> str:
    return key.export_key().decode()


def rewrap_payload(wrapped_dek: bytes, reader_public_pem: str,
                   cid: str | None, reader_address: str | None) -> bytes:
    """Canonical bytes a node signs to authenticate a rewrap request.

    Length-prefixed so the boundary between fields is unambiguous. ``keyclient``
    builds the identical payload and signs it; the key service verifies against
    the trusted node's public key.
    """
    parts = [
        b"web3fs-rewrap-v1",
        wrapped_dek,
        (reader_public_pem or "").encode("utf-8"),
        (cid or "").encode("utf-8"),
        (reader_address or "").encode("utf-8"),
    ]
    message = b"".join(len(p).to_bytes(4, "big") + p for p in parts)
    return hashlib.sha256(message).digest()


def verify_node_signature(payload: bytes, signature: bytes, public_pem: str) -> bool:
    """True if ``signature`` is a valid RSA-PKCS1-v1.5/SHA-256 signature of ``payload``."""
    try:
        pkcs1_15.new(RSA.import_key(public_pem)).verify(SHA256.new(payload), signature)
        return True
    except (ValueError, TypeError):
        return False


def wrap_dek_rsa(dek: bytes, recipient_public_pem: str) -> bytes:
    """RSA-OAEP-encrypt a DEK to a recipient's public key."""
    return PKCS1_OAEP.new(RSA.import_key(recipient_public_pem)).encrypt(dek)


def unwrap_dek_rsa(blob: bytes, private_pem: str) -> bytes:
    """RSA-OAEP-decrypt a wrapped DEK with the matching private key.

    Raises ValueError if the blob was tampered with or the key does not match.
    """
    return PKCS1_OAEP.new(RSA.import_key(private_pem)).decrypt(blob)


class ChainAuthorizer:
    """Gates rewrap on the on-chain FileStorage ACL (``canDownload``).

    Wraps a web3 contract; each call answers "may this reader download this
    cid?" purely from the chain, so the key service keeps no ACL copy of its
    own and revocation takes effect on the next block.
    """

    def __init__(self, contract):
        self._contract = contract

    def __call__(self, cid: str, reader_address: str) -> bool:
        return self._contract.functions.canDownload(cid, reader_address).call()


class KeyService:
    """Holds the key-encrypting key and re-wraps DEKs for authorized readers.

    Two independent gates protect a rewrap:

    * ``trusted_node_keys`` authenticates the *caller*: the reader's public key
      must be a registered node key, and the request must carry a valid signature
      over the canonical rewrap payload. Without this, anyone could claim to be
      an authorized reader and have a DEK re-wrapped to their own key.
    * ``authorizer`` authorizes the *reader* against the on-chain ACL.

    By default both are required (fail-closed); ``allow_insecure=True`` skips the
    requirement for local protocol tests only.
    """

    def __init__(self, private_key_pem: str, authorizer=None,
                 trusted_node_keys=None, allow_insecure: bool = False):
        self._private = RSA.import_key(private_key_pem)
        self._authorizer = authorizer
        self._trusted_node_keys = list(trusted_node_keys or [])
        if not allow_insecure and (self._authorizer is None or not self._trusted_node_keys):
            raise ValueError(
                "KeyService requires both an authorizer and trusted node keys; "
                "pass allow_insecure=True only for local protocol testing")

    @property
    def public_key_pem(self) -> str:
        return self._private.publickey().export_key().decode()

    def rewrap(self, wrapped_dek: bytes, reader_public_pem: str,
               cid: str | None = None, reader_address: str | None = None,
               signature: bytes | None = None) -> bytes:
        """Unwrap a DEK and re-wrap it for the reader's public key.

        When trusted node keys are configured (the default), ``reader_public_pem``
        must be one of them and ``signature`` must verify over the canonical
        payload; otherwise the request is denied. The on-chain authorizer then
        gates on ``cid``/``reader_address``. Anything too large to be a wrapped
        key (i.e. file bytes) is rejected outright.
        """
        if len(wrapped_dek) > MAX_WRAPPED_DEK_LEN:
            raise ValueError("payload too large: not a wrapped key")
        if self._trusted_node_keys:
            if reader_public_pem not in self._trusted_node_keys:
                raise AccessDenied("reader_public_key is not a trusted node")
            if not signature:
                raise AccessDenied("missing node signature")
            payload = rewrap_payload(wrapped_dek, reader_public_pem, cid, reader_address)
            if not verify_node_signature(payload, signature, reader_public_pem):
                raise AccessDenied("invalid node signature")
        if self._authorizer is not None:
            if cid is None or reader_address is None:
                raise AccessDenied("cid and reader_address required")
            if not self._authorizer(cid, reader_address):
                raise AccessDenied("reader not authorized to download this file")
        dek = PKCS1_OAEP.new(self._private).decrypt(wrapped_dek)
        return PKCS1_OAEP.new(RSA.import_key(reader_public_pem)).encrypt(dek)


def create_app(service: KeyService):
    """FastAPI app exposing the key service over HTTP."""
    from fastapi import FastAPI, HTTPException
    from pydantic import BaseModel

    app = FastAPI(title="web3fs-key-service")

    class RewrapRequest(BaseModel):
        wrapped_dek: str  # base64
        reader_public_key: str  # PEM
        cid: str | None = None
        reader_address: str | None = None
        signature: str | None = None  # base64

    @app.get("/public-key")
    def public_key():
        return {"public_key": service.public_key_pem}

    @app.post("/rewrap")
    def rewrap(req: RewrapRequest):
        try:
            wrapped = base64.b64decode(req.wrapped_dek)
        except Exception:
            raise HTTPException(status_code=400, detail="wrapped_dek is not valid base64")
        if len(wrapped) > MAX_WRAPPED_DEK_LEN:
            raise HTTPException(status_code=413, detail="payload too large: not a wrapped key")
        signature = None
        if req.signature is not None:
            try:
                signature = base64.b64decode(req.signature)
            except Exception:
                raise HTTPException(status_code=400, detail="signature is not valid base64")
        try:
            rewrapped = service.rewrap(
                wrapped, req.reader_public_key, req.cid, req.reader_address, signature)
        except AccessDenied as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"rewrapped_dek": base64.b64encode(rewrapped).decode()}

    return app


if __name__ == "__main__":
    import os

    import uvicorn

    trusted = os.getenv("KEY_SERVICE_TRUSTED_NODE_KEYS", "")
    if not trusted.strip():
        raise SystemExit(
            "Refusing to start: KEY_SERVICE_TRUSTED_NODE_KEYS must list the trusted "
            "node public keys (comma-separated PEMs). The key service must not run "
            "without caller authentication.")
    node_keys = [k.replace("\\n", "\n").strip() for k in trusted.split(",") if k.strip()]

    # Local stand-in: ephemeral KEK, no on-chain authorizer. Caller auth is still
    # enforced via the trusted node keys above; a production deploy must instead
    # load the KEK from the enclave's sealed storage and pass a real authorizer
    # (ChainAuthorizer) rather than allow_insecure=True.
    service = KeyService(private_pem(generate_keypair()),
                         trusted_node_keys=node_keys, allow_insecure=True)
    uvicorn.run(create_app(service), host="127.0.0.1", port=8085)
