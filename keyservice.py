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


def wrap_dek_rsa(dek: bytes, recipient_public_pem: str, label: str | None = None) -> bytes:
    """RSA-OAEP-encrypt a DEK to a recipient's public key.

    ``label`` binds the wrapped DEK to a value (the file's owner address in the
    split model) so it can only be unwrapped with the same label — the key
    service supplies the on-chain owner, closing the CID-splicing bypass.
    """
    oaep_label = label.encode("utf-8") if label is not None else b""
    return PKCS1_OAEP.new(RSA.import_key(recipient_public_pem), label=oaep_label).encrypt(dek)


def unwrap_dek_rsa(blob: bytes, private_pem: str, label: str | None = None) -> bytes:
    """RSA-OAEP-decrypt a wrapped DEK with the matching private key.

    Raises ValueError if the blob was tampered with, the key does not match, or
    the label (if given) does not match the one used at wrap time.
    """
    oaep_label = label.encode("utf-8") if label is not None else b""
    return PKCS1_OAEP.new(RSA.import_key(private_pem), label=oaep_label).decrypt(blob)


class ChainAuthorizer:
    """Gates rewrap on the on-chain FileStorage ACL (``canDownload``) and owner.

    Wraps a web3 contract; each call answers "may this reader download this
    cid?" purely from the chain, so the key service keeps no ACL copy of its
    own and revocation takes effect on the next block. ``owner`` resolves the
    on-chain file owner, which the key service uses as the OAEP label to bind
    each wrapped DEK to its true owner.
    """

    def __init__(self, contract):
        self._contract = contract

    def __call__(self, cid: str, reader_address: str) -> bool:
        return self._contract.functions.canDownload(cid, reader_address).call()

    def owner(self, cid: str) -> str:
        return self._contract.functions.getFileOwner(cid).call()


class KeyService:
    """Holds the key-encrypting key and re-wraps DEKs for authorized readers.

    Three independent gates protect a rewrap:

    * ``trusted_node_keys`` authenticates the *caller*: the reader's public key
      must be a registered node key, and the request must carry a valid signature
      over the canonical rewrap payload. Without this, anyone could claim to be
      an authorized reader and have a DEK re-wrapped to their own key.
    * ``authorizer`` authorizes the *reader* against the on-chain ACL.
    * ``owner_lookup`` binds the wrapped DEK to the file's on-chain owner (used
      as the OAEP label), so a wrapped key can only be unwrapped for the file it
      actually belongs to — closing the CID-splicing bypass where an attacker
      re-registers someone else's ciphertext under an alternate CID.

    By default all three are required (fail-closed); ``allow_insecure=True``
    skips the requirement for local protocol tests only.
    """

    def __init__(self, private_key_pem: str, authorizer=None,
                 trusted_node_keys=None, owner_lookup=None,
                 allow_insecure: bool = False):
        self._private = RSA.import_key(private_key_pem)
        self._authorizer = authorizer
        self._trusted_node_keys = list(trusted_node_keys or [])
        self._owner_lookup = owner_lookup
        if not allow_insecure and (
                self._authorizer is None or not self._trusted_node_keys
                or self._owner_lookup is None):
            raise ValueError(
                "KeyService requires an authorizer, trusted node keys, and an "
                "owner lookup; pass allow_insecure=True only for local protocol "
                "testing")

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
        gates on ``cid``/``reader_address``, and the DEK is unwrapped under the
        on-chain owner's address as the OAEP label. Anything too large to be a
        wrapped key (i.e. file bytes) is rejected outright.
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
        label = b""
        if self._owner_lookup is not None:
            if cid is None:
                raise AccessDenied("cid required")
            owner = self._owner_lookup(cid)
            if not owner:
                raise AccessDenied("unknown file owner")
            label = owner.lower().encode("utf-8")
        try:
            dek = PKCS1_OAEP.new(self._private, label=label).decrypt(wrapped_dek)
        except ValueError:
            # Wrong owner label or a tampered/foreign wrapped key: fail closed.
            raise AccessDenied("wrapped key does not match this file's owner")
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


def main() -> None:
    import json
    import os

    import uvicorn
    from web3 import Web3

    trusted = os.getenv("KEY_SERVICE_TRUSTED_NODE_KEYS", "")
    if not trusted.strip():
        raise SystemExit(
            "Refusing to start: KEY_SERVICE_TRUSTED_NODE_KEYS must list the trusted "
            "node public keys (comma-separated PEMs). The key service must not run "
            "without caller authentication.")
    node_keys = [k.replace("\\n", "\n").strip() for k in trusted.split(",") if k.strip()]

    # The runnable service checks on-chain permissions, so it needs a contract.
    contract_address = os.getenv("CONTRACT_ADDRESS")
    if not contract_address:
        raise SystemExit(
            "Refusing to start: CONTRACT_ADDRESS is required so the key service "
            "can check on-chain permissions.")

    # The KEK must stay the same across restarts; production loads it from the
    # enclave's sealed storage (KEY_SERVICE_PRIVATE_KEY). An ephemeral key would
    # silently lose every wrapped DEK on restart, so fail closed here just like
    # the trusted-node-keys and contract checks above.
    private = os.getenv("KEY_SERVICE_PRIVATE_KEY")
    if not private:
        raise SystemExit(
            "Refusing to start: KEY_SERVICE_PRIVATE_KEY is required so the key "
            "service keeps a stable KEK across restarts (load it from the "
            "enclave's sealed storage).")

    rpc = os.getenv("RPC_URL") or os.getenv("INFURA_URL") or "http://127.0.0.1:8545"
    abi_path = os.getenv("KEY_SERVICE_ABI_PATH") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "app", "FileStorage.json")
    with open(abi_path) as f:
        abi = json.load(f)["abi"]
    w3 = Web3(Web3.HTTPProvider(rpc))
    contract = w3.eth.contract(address=contract_address, abi=abi)
    authorizer = ChainAuthorizer(contract)

    service = KeyService(private, authorizer=authorizer,
                         trusted_node_keys=node_keys,
                         owner_lookup=authorizer.owner)
    uvicorn.run(create_app(service), host="127.0.0.1", port=8085)


if __name__ == "__main__":
    main()
