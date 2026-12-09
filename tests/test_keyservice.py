"""Split-model key service: RSA wrap/re-wrap, node auth, and on-chain ACL gating."""
import os
import sys
from types import SimpleNamespace

import pytest
from Crypto.Hash import SHA256
from Crypto.Signature import pkcs1_15

# keyservice.py sits at the repo root, one level above app/ (which conftest
# already puts on sys.path).
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import keyservice


def _sign_rewrap(node_key, wrapped_dek, reader_public_pem, cid, reader_address):
    payload = keyservice.rewrap_payload(wrapped_dek, reader_public_pem, cid, reader_address)
    return pkcs1_15.new(node_key).sign(SHA256.new(payload))


def _secure_service(authorizer_answer=True, owner="0x" + "0" * 40):
    """A fully-gated key service (node auth + ACL + owner binding)."""
    ks = keyservice.generate_keypair()
    node = keyservice.generate_keypair()
    svc = keyservice.KeyService(
        keyservice.private_pem(ks),
        authorizer=lambda cid, addr: authorizer_answer,
        trusted_node_keys=[keyservice.public_pem(node)],
        owner_lookup=lambda cid: owner,
    )
    return svc, ks, node, owner


def test_rsa_wrap_unwrap_roundtrip():
    reader = keyservice.generate_keypair()
    dek = b"\x00" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, keyservice.public_pem(reader))
    assert keyservice.unwrap_dek_rsa(wrapped, keyservice.private_pem(reader)) == dek


def test_rsa_wrap_wrong_private_key_fails():
    a = keyservice.generate_keypair()
    b = keyservice.generate_keypair()
    wrapped = keyservice.wrap_dek_rsa(b"\x01" * 32, keyservice.public_pem(a))
    with pytest.raises(ValueError):
        keyservice.unwrap_dek_rsa(wrapped, keyservice.private_pem(b))


def test_rewrap_roundtrip():
    svc = keyservice.KeyService(keyservice.private_pem(keyservice.generate_keypair()),
                                allow_insecure=True)
    reader = keyservice.generate_keypair()
    dek = b"\x02" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem)
    rewrapped = svc.rewrap(wrapped, keyservice.public_pem(reader))
    assert keyservice.unwrap_dek_rsa(rewrapped, keyservice.private_pem(reader)) == dek


def test_rewrap_rejects_file_bytes():
    svc = keyservice.KeyService(keyservice.private_pem(keyservice.generate_keypair()),
                                allow_insecure=True)
    with pytest.raises(ValueError):
        svc.rewrap(b"x" * (1024 * 1024), keyservice.public_pem(keyservice.generate_keypair()))


def test_rewrap_requires_cid_and_address_when_authorized():
    svc = keyservice.KeyService(keyservice.private_pem(keyservice.generate_keypair()),
                                authorizer=lambda cid, addr: True,
                                allow_insecure=True)
    dek = b"\x03" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem)
    with pytest.raises(keyservice.AccessDenied):
        svc.rewrap(wrapped, keyservice.public_pem(keyservice.generate_keypair()))


def test_rewrap_denies_unauthorized():
    svc = keyservice.KeyService(keyservice.private_pem(keyservice.generate_keypair()),
                                authorizer=lambda cid, addr: False,
                                allow_insecure=True)
    dek = b"\x04" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem)
    with pytest.raises(keyservice.AccessDenied):
        svc.rewrap(wrapped, keyservice.public_pem(keyservice.generate_keypair()),
                   "cid", "0x" + "0" * 40)


def test_keyservice_fails_closed_without_authorizer_or_trusted_keys():
    with pytest.raises(ValueError):
        keyservice.KeyService(keyservice.private_pem(keyservice.generate_keypair()))


def test_rewrap_verifies_node_signature():
    svc, _ks, node, owner = _secure_service()
    dek = b"\x05" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem, label=owner)
    sig = _sign_rewrap(node, wrapped, keyservice.public_pem(node), "cid", "0x" + "0" * 40)
    rewrapped = svc.rewrap(wrapped, keyservice.public_pem(node), "cid", "0x" + "0" * 40, sig)
    assert keyservice.unwrap_dek_rsa(rewrapped, keyservice.private_pem(node)) == dek


def test_rewrap_rejects_untrusted_node_key():
    svc, _ks, _node, owner = _secure_service()
    other = keyservice.generate_keypair()
    dek = b"\x06" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem, label=owner)
    with pytest.raises(keyservice.AccessDenied):
        svc.rewrap(wrapped, keyservice.public_pem(other), "cid", "0x" + "0" * 40)


def test_rewrap_rejects_missing_signature():
    svc, _ks, node, owner = _secure_service()
    dek = b"\x07" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem, label=owner)
    with pytest.raises(keyservice.AccessDenied):
        svc.rewrap(wrapped, keyservice.public_pem(node), "cid", "0x" + "0" * 40)


def test_rewrap_rejects_bad_signature():
    svc, _ks, node, owner = _secure_service()
    dek = b"\x08" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem, label=owner)
    # Signed over a different cid, so verification must fail for this cid.
    sig = _sign_rewrap(node, wrapped, keyservice.public_pem(node), "OTHER-CID", "0x" + "0" * 40)
    with pytest.raises(keyservice.AccessDenied):
        svc.rewrap(wrapped, keyservice.public_pem(node), "cid", "0x" + "0" * 40, sig)


def test_rewrap_binds_dek_to_owner():
    svc, _ks, node, owner = _secure_service()
    dek = b"\x09" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem, label=owner)
    sig = _sign_rewrap(node, wrapped, keyservice.public_pem(node), "cid", "0x" + "0" * 40)
    rewrapped = svc.rewrap(wrapped, keyservice.public_pem(node), "cid", "0x" + "0" * 40, sig)
    assert keyservice.unwrap_dek_rsa(rewrapped, keyservice.private_pem(node)) == dek


def test_rewrap_rejects_spliced_owner():
    # DEK wrapped for the true owner; the chain reports a different owner for
    # the (spliced) cid. Unwrap under the wrong label must fail closed.
    ks = keyservice.generate_keypair()
    node = keyservice.generate_keypair()
    svc = keyservice.KeyService(
        keyservice.private_pem(ks),
        authorizer=lambda cid, addr: True,
        trusted_node_keys=[keyservice.public_pem(node)],
        owner_lookup=lambda cid: "0x" + "1" * 40,  # spliced cid owned by attacker
    )
    dek = b"\x0a" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem, label="0x" + "0" * 40)
    sig = _sign_rewrap(node, wrapped, keyservice.public_pem(node), "spliced", "0x" + "1" * 40)
    with pytest.raises(keyservice.AccessDenied):
        svc.rewrap(wrapped, keyservice.public_pem(node), "spliced", "0x" + "1" * 40, sig)


class _FakeChain:
    def __init__(self, allow, owner="0x0"):
        self._allow = allow
        self._owner = owner

    @property
    def functions(self):
        return self

    def canDownload(self, cid, user):
        return SimpleNamespace(call=lambda: self._allow)

    def getFileOwner(self, cid):
        return SimpleNamespace(call=lambda: self._owner)


def test_chain_authorizer_queries_canDownload():
    assert keyservice.ChainAuthorizer(_FakeChain(True))("cid", "0x0") is True
    assert keyservice.ChainAuthorizer(_FakeChain(False))("cid", "0x0") is False


def test_chain_authorizer_queries_getFileOwner():
    assert keyservice.ChainAuthorizer(_FakeChain(True, owner="0x123")).owner("cid") == "0x123"


def test_main_refuses_to_start_without_private_key(monkeypatch):
    # With caller-auth and the contract configured, a missing KEK must fail
    # closed rather than silently minting an ephemeral key on every restart.
    monkeypatch.setenv("KEY_SERVICE_TRUSTED_NODE_KEYS", "node")
    monkeypatch.setenv("CONTRACT_ADDRESS", "0x" + "0" * 40)
    monkeypatch.delenv("KEY_SERVICE_PRIVATE_KEY", raising=False)
    with pytest.raises(SystemExit) as e:
        keyservice.main()
    assert "KEY_SERVICE_PRIVATE_KEY" in str(e.value)
