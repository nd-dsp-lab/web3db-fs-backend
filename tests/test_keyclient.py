"""Node-side key client: wrap under the key-service key, unwrap under the node key."""
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

import keyclient


def test_wrap_dek_uses_key_service_public_key(key_service_keypair):
    ks_public, ks_private = key_service_keypair
    dek = b"\x10" * 32
    wrapped = keyclient.wrap_dek(dek)
    assert PKCS1_OAEP.new(RSA.import_key(ks_private)).decrypt(wrapped) == dek


def test_unwrap_dek_uses_node_private_key(node_keypair):
    node_public, node_private = node_keypair
    dek = b"\x11" * 32
    wrapped = PKCS1_OAEP.new(RSA.import_key(node_public)).encrypt(dek)
    assert keyclient.unwrap_dek(wrapped) == dek
