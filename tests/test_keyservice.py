"""Split-model key service: RSA wrap/re-wrap and on-chain ACL gating."""
import os
import sys
from types import SimpleNamespace

import pytest

# keyservice.py sits at the repo root, one level above app/ (which conftest
# already puts on sys.path).
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import keyservice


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
    svc = keyservice.KeyService(keyservice.private_pem(keyservice.generate_keypair()))
    reader = keyservice.generate_keypair()
    dek = b"\x02" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem)
    rewrapped = svc.rewrap(wrapped, keyservice.public_pem(reader))
    assert keyservice.unwrap_dek_rsa(rewrapped, keyservice.private_pem(reader)) == dek


def test_rewrap_rejects_file_bytes():
    svc = keyservice.KeyService(keyservice.private_pem(keyservice.generate_keypair()))
    with pytest.raises(ValueError):
        svc.rewrap(b"x" * (1024 * 1024), keyservice.public_pem(keyservice.generate_keypair()))


def test_rewrap_requires_cid_and_address_when_authorized():
    svc = keyservice.KeyService(keyservice.private_pem(keyservice.generate_keypair()),
                                authorizer=lambda cid, addr: True)
    dek = b"\x03" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem)
    with pytest.raises(keyservice.AccessDenied):
        svc.rewrap(wrapped, keyservice.public_pem(keyservice.generate_keypair()))


def test_rewrap_denies_unauthorized():
    svc = keyservice.KeyService(keyservice.private_pem(keyservice.generate_keypair()),
                                authorizer=lambda cid, addr: False)
    dek = b"\x04" * 32
    wrapped = keyservice.wrap_dek_rsa(dek, svc.public_key_pem)
    with pytest.raises(keyservice.AccessDenied):
        svc.rewrap(wrapped, keyservice.public_pem(keyservice.generate_keypair()),
                   "cid", "0x" + "0" * 40)


class _FakeChain:
    def __init__(self, allow):
        self._allow = allow

    @property
    def functions(self):
        return self

    def canDownload(self, cid, user):
        return SimpleNamespace(call=lambda: self._allow)


def test_chain_authorizer_queries_canDownload():
    assert keyservice.ChainAuthorizer(_FakeChain(True))("cid", "0x0") is True
    assert keyservice.ChainAuthorizer(_FakeChain(False))("cid", "0x0") is False
