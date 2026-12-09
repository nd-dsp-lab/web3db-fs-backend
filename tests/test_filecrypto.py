"""At-rest file encryption: sealed format, determinism, legacy passthrough."""
import pytest

import filecrypto
import routers.upload as upload


# --- the primitive ---

def test_roundtrip():
    data = b"the quick brown fox" * 100
    sealed = filecrypto.encrypt(data)
    assert sealed != data
    assert filecrypto.is_encrypted(sealed)
    assert filecrypto.decrypt(sealed) == data


def test_deterministic_same_content_same_ciphertext():
    # Identical plaintext must produce identical bytes, or the CID-based
    # duplicate detection would silently stop working for encrypted files.
    assert filecrypto.encrypt(b"same bytes") == filecrypto.encrypt(b"same bytes")


def test_different_content_different_ciphertext():
    assert filecrypto.encrypt(b"a") != filecrypto.encrypt(b"b")


def test_ciphertext_leaks_no_plaintext():
    sealed = filecrypto.encrypt(b"SUPER-SECRET-CONTENT" * 10)
    assert b"SUPER-SECRET-CONTENT" not in sealed


def test_tampered_ciphertext_raises():
    sealed = bytearray(filecrypto.encrypt(b"payload"))
    sealed[-1] ^= 0x01  # flip one ciphertext bit
    with pytest.raises(ValueError):
        filecrypto.decrypt(bytes(sealed))


def test_legacy_plaintext_passes_through():
    # Files stored before encryption existed have no magic header and must
    # come back untouched.
    legacy = b"%PDF-1.5 stored before encryption"
    assert not filecrypto.is_encrypted(legacy)
    assert filecrypto.maybe_decrypt(legacy) == legacy


def test_maybe_decrypt_unseals_own_format():
    data = b"round and round"
    assert filecrypto.maybe_decrypt(filecrypto.encrypt(data)) == data


# --- the wiring ---

def test_upload_hands_ipfs_only_ciphertext(client, patch_contract, fake_ipfs, monkeypatch):
    patch_contract()
    monkeypatch.setattr(upload, "prepare_inherited_shares", lambda *a: ([], []))
    monkeypatch.setattr(upload, "prepare_upload_transaction", lambda *a: {"tx": "up"})

    stored = {}
    real_add = upload.ipfs.add_unpinned  # fake_ipfs backs this with a fake node

    def spying_add(filename, data):
        stored[filename] = data
        return real_add(filename, data)

    monkeypatch.setattr(upload.ipfs, "add_unpinned", spying_add)

    r = client.post("/upload",
                    files={"file": ("s.txt", b"PLAINTEXT-SENTINEL")},
                    data={"user_address": "0x1A28b19f6d2ea1A05F9eFFbcCcbF7E9571877981"})

    assert r.status_code == 200
    # Split model: uploads now store a DEK envelope (wrapped DEK + ciphertext),
    # not the legacy single-master-key format, and never the plaintext.
    assert filecrypto.is_dek_envelope(stored["s.txt"])
    assert b"PLAINTEXT-SENTINEL" not in stored["s.txt"]
    wrapped_dek, _sealed = filecrypto.split_dek_envelope(stored["s.txt"])
    assert len(wrapped_dek) > 0


def test_download_returns_decrypted_bytes(client, patch_contract, auth_token, fake_gateway):
    owner = "0x1A28b19f6d2ea1A05F9eFFbcCcbF7E9571877981"
    patch_contract(owners={"cidE": owner})
    fake_gateway({"cidE": filecrypto.encrypt(b"SEALED CONTENT")})

    r = client.get("/download/cidE/s.txt", headers={"x-auth-token": auth_token(owner)})

    assert r.status_code == 200
    assert r.content == b"SEALED CONTENT"


def test_download_tampered_ciphertext_is_502(client, patch_contract, auth_token, fake_gateway):
    owner = "0x1A28b19f6d2ea1A05F9eFFbcCcbF7E9571877981"
    patch_contract(owners={"cidE": owner})
    sealed = bytearray(filecrypto.encrypt(b"SEALED CONTENT"))
    sealed[-1] ^= 0x01
    fake_gateway({"cidE": bytes(sealed)})

    r = client.get("/download/cidE/s.txt", headers={"x-auth-token": auth_token(owner)})

    assert r.status_code == 502


# --- split-model DEK primitives (P0) ---

def test_dek_roundtrip():
    dek = filecrypto.generate_dek()
    data = b"the quick brown fox" * 100
    sealed = filecrypto.encrypt_with_dek(data, dek)
    assert sealed != data
    assert filecrypto.decrypt_with_dek(sealed, dek) == data


def test_dek_wrong_key_fails():
    dek = filecrypto.generate_dek()
    sealed = filecrypto.encrypt_with_dek(b"payload", dek)
    with pytest.raises(ValueError):
        filecrypto.decrypt_with_dek(sealed, filecrypto.generate_dek())


def test_dek_tampered_ciphertext_fails():
    dek = filecrypto.generate_dek()
    sealed = bytearray(filecrypto.encrypt_with_dek(b"payload", dek))
    sealed[-1] ^= 0x01
    with pytest.raises(ValueError):
        filecrypto.decrypt_with_dek(bytes(sealed), dek)


def test_dek_wrap_unwrap_roundtrip():
    dek = filecrypto.generate_dek()
    assert filecrypto.unwrap_dek(filecrypto.wrap_dek(dek)) == dek


def test_dek_wrap_hides_dek():
    dek = filecrypto.generate_dek()
    assert dek not in filecrypto.wrap_dek(dek)


# --- split-model DEK envelope (on-IPFS format) ---

def test_dek_envelope_roundtrip():
    dek = filecrypto.generate_dek()
    data = b"envelope payload"
    sealed = filecrypto.seal_with_dek(data, dek, b"W" * 256)
    assert filecrypto.is_dek_envelope(sealed)
    wrapped, payload = filecrypto.split_dek_envelope(sealed)
    assert wrapped == b"W" * 256
    assert filecrypto.decrypt_with_dek(payload, dek) == data


def test_dek_envelope_rejects_oversized_wrapped_dek():
    with pytest.raises(ValueError):
        filecrypto.seal_with_dek(b"x", filecrypto.generate_dek(), b"W" * 1025)


def test_split_dek_envelope_rejects_non_envelope():
    with pytest.raises(ValueError):
        filecrypto.split_dek_envelope(b"not an envelope")


def test_dek_envelope_is_not_legacy_magic():
    sealed = filecrypto.seal_with_dek(b"x" * 32, filecrypto.generate_dek(), b"W" * 256)
    assert not filecrypto.is_encrypted(sealed)  # legacy W3FSENC1 magic differs
