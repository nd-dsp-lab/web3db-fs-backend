"""Node-side client for the cloud key service (split model).

The backend node holds its own RSA keypair — the "reader" identity in the
re-wrap protocol. On upload it wraps each fresh DEK under the key service's
public key and stores only the wrapped blob; on download it hands that wrapped
DEK to the key service, which unwraps it with the cloud KEK and re-wraps it
under this node's public key. File bytes never reach the key service, and the
KEK never leaves it.

The key service public key is fetched once from ``KEY_SERVICE_URL`` (or read
from ``KEY_SERVICE_PUBLIC_KEY``) and cached; the node keypair is generated on
first use next to the other secrets and, in production, lives in the enclave's
sealed mount rather than on disk.
"""
import base64
import os
import threading

import httpx
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

KEY_SERVICE_URL = os.getenv("KEY_SERVICE_URL", "").rstrip("/")
KEY_SERVICE_PUBLIC_KEY = os.getenv("KEY_SERVICE_PUBLIC_KEY", "")

_NODE_KEY_FILE = os.getenv("KEY_SERVICE_NODE_KEY_FILE") or os.path.join(
    os.path.dirname(__file__), "..", "secrets", "node_rsa_key")

_node_key = None
_node_key_lock = threading.Lock()
_ks_public_pem = None
_ks_public_lock = threading.Lock()


def _node_private_key() -> RSA.RsaKey:
    """The node's RSA private key, loaded from env/file or generated once."""
    global _node_key
    if _node_key is None:
        with _node_key_lock:
            if _node_key is None:
                env_key = os.getenv("KEY_SERVICE_NODE_PRIVATE_KEY")
                if env_key:
                    _node_key = RSA.import_key(env_key)
                else:
                    try:
                        with open(_NODE_KEY_FILE) as f:
                            _node_key = RSA.import_key(f.read())
                    except FileNotFoundError:
                        os.makedirs(os.path.dirname(_NODE_KEY_FILE), exist_ok=True)
                        _node_key = RSA.generate(2048)
                        with open(_NODE_KEY_FILE, "w") as f:
                            f.write(_node_key.export_key().decode())
    return _node_key


def node_public_key_pem() -> str:
    return _node_private_key().publickey().export_key().decode()


def _key_service_public_pem() -> str:
    """The key service's public KEK, from env or fetched once from its /public-key."""
    global _ks_public_pem
    if _ks_public_pem is None:
        with _ks_public_lock:
            if _ks_public_pem is None:
                if KEY_SERVICE_PUBLIC_KEY:
                    _ks_public_pem = KEY_SERVICE_PUBLIC_KEY
                else:
                    if not KEY_SERVICE_URL:
                        raise RuntimeError(
                            "KEY_SERVICE_URL (or KEY_SERVICE_PUBLIC_KEY) is not configured")
                    resp = httpx.get(f"{KEY_SERVICE_URL}/public-key", timeout=10.0)
                    resp.raise_for_status()
                    _ks_public_pem = resp.json()["public_key"]
    return _ks_public_pem


def wrap_dek(dek: bytes) -> bytes:
    """RSA-OAEP-encrypt a DEK under the key service's public key."""
    return PKCS1_OAEP.new(RSA.import_key(_key_service_public_pem())).encrypt(dek)


def unwrap_dek(blob: bytes) -> bytes:
    """RSA-OAEP-decrypt a re-wrapped DEK with this node's private key."""
    return PKCS1_OAEP.new(_node_private_key()).decrypt(blob)


async def rewrap(wrapped_dek: bytes, cid: str, reader_address: str) -> bytes:
    """Ask the key service to re-wrap ``wrapped_dek`` for this node.

    The key service unwraps with the cloud KEK, checks the on-chain ACL for
    ``cid``/``reader_address``, and re-wraps the DEK under the node's public
    key. Returns the re-wrapped DEK (base64-decoded).
    """
    if not KEY_SERVICE_URL:
        raise RuntimeError("KEY_SERVICE_URL is not configured")
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            f"{KEY_SERVICE_URL}/rewrap",
            json={
                "wrapped_dek": base64.b64encode(wrapped_dek).decode(),
                "reader_public_key": node_public_key_pem(),
                "cid": cid,
                "reader_address": reader_address,
            },
        )
    resp.raise_for_status()
    return base64.b64decode(resp.json()["rewrapped_dek"])
