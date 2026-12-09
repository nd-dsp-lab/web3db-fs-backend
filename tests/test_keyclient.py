"""Node-side key client: wrap under the key-service key, unwrap under the node key."""
import os
import sys

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

import keyclient

# keyservice.py sits at the repo root, one level above app/ (which conftest
# already puts on sys.path).
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import keyservice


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


def test_rewrap_payload_matches_keyservice(node_keypair):
    # The node and key service must sign/verify the exact same bytes; a drift in
    # either copy silently breaks caller auth.
    node_public, _node_private = node_keypair
    wrapped = b"\x12" * 256
    cid, addr = "cidX", "0xabc"
    assert keyclient._rewrap_payload(wrapped, node_public, cid, addr) == \
        keyservice.rewrap_payload(wrapped, node_public, cid, addr)
