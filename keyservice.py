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

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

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
    """Holds the key-encrypting key and re-wraps DEKs for authorized readers."""

    def __init__(self, private_key_pem: str, authorizer=None):
        self._private = RSA.import_key(private_key_pem)
        self._authorizer = authorizer

    @property
    def public_key_pem(self) -> str:
        return self._private.publickey().export_key().decode()

    def rewrap(self, wrapped_dek: bytes, reader_public_pem: str,
               cid: str | None = None, reader_address: str | None = None) -> bytes:
        """Unwrap a DEK and re-wrap it for the reader's public key.

        Rejects anything too large to be a wrapped key (i.e. file bytes) so the
        data plane cannot be pushed through the key service. When an authorizer
        is configured, the reader must also hold on-chain download permission
        for ``cid``, or the request is denied with no DEK issued.
        """
        if len(wrapped_dek) > MAX_WRAPPED_DEK_LEN:
            raise ValueError("payload too large: not a wrapped key")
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
        try:
            rewrapped = service.rewrap(wrapped, req.reader_public_key, req.cid, req.reader_address)
        except AccessDenied as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"rewrapped_dek": base64.b64encode(rewrapped).decode()}

    return app


if __name__ == "__main__":
    import uvicorn

    # Local test runs with an ephemeral key; production loads the key from the
    # enclave's sealed storage so the private key never exists on disk.
    service = KeyService(private_pem(generate_keypair()))
    uvicorn.run(create_app(service), host="127.0.0.1", port=8085)
