"""Download endpoints: single file, folder-as-zip, and thumbnail guards.

Authorization itself is covered in test_security; here we assert the routes
wire it up and that the bytes/headers they emit are right.
"""
import io
import zipfile

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

import filecrypto
import keyclient
from permissions import READ, DOWNLOAD

OWNER = "0x1a28b19f6d2ea1a05f9effbcccbf7e9571877981"
OTHER = "0x3081acc05169336e7875ad9f896bf6511397809a"
PDF = b"%PDF-1.5 hello"


# --- /download/{cid}/{filename} ---

def test_download_without_token_is_401(client, patch_contract):
    patch_contract(owners={"cidA": OWNER})
    r = client.get("/download/cidA/a.pdf")
    assert r.status_code == 401


def test_download_without_permission_is_403(client, patch_contract, auth_token):
    from web3 import Web3
    patch_contract(owners={"cidA": OWNER},
                   permissions={("cidA", Web3.to_checksum_address(OTHER)): READ})
    r = client.get("/download/cidA/a.pdf", headers={"x-auth-token": auth_token(OTHER)})
    assert r.status_code == 403


def test_download_returns_bytes_and_attachment_header(
        client, patch_contract, auth_token, fake_gateway):
    patch_contract(owners={"cidA": OWNER})
    fake_gateway({"cidA": PDF})

    r = client.get("/download/cidA/a.pdf", headers={"x-auth-token": auth_token(OWNER)})

    assert r.status_code == 200
    assert r.content == PDF
    assert r.headers["content-disposition"] == "attachment; filename=\"a.pdf\"; filename*=UTF-8''a.pdf"
    # Explicit length, never chunked: the reverse proxy speaks HTTP/1.0, where
    # chunked transfer-encoding is invalid and broke PDF preview through it.
    assert r.headers["content-length"] == str(len(PDF))
    assert "transfer-encoding" not in r.headers


def test_download_non_ascii_filename_is_not_502(
        client, patch_contract, auth_token, fake_gateway):
    # macOS screenshot names carry a narrow no-break space (U+202F) before
    # AM/PM; headers are latin-1, so the raw name used to crash into a 502.
    patch_contract(owners={"cidA": OWNER})
    fake_gateway({"cidA": PDF})

    name = "Screenshot 2026-08-20 at 2.51.04\u202fAM.png"
    r = client.get(f"/download/cidA/{name}", headers={"x-auth-token": auth_token(OWNER)})

    assert r.status_code == 200
    assert r.content == PDF
    cd = r.headers["content-disposition"]
    assert cd.encode("latin-1")  # header must be encodable
    assert "filename*=UTF-8''Screenshot%202026-08-20%20at%202.51.04%E2%80%AFAM.png" in cd


def test_download_shared_user_with_download_bit_allowed(
        client, patch_contract, auth_token, fake_gateway):
    from web3 import Web3
    patch_contract(owners={"cidA": OWNER},
                   permissions={("cidA", Web3.to_checksum_address(OTHER)): READ | DOWNLOAD})
    fake_gateway({"cidA": PDF})

    r = client.get("/download/cidA/a.pdf", headers={"x-auth-token": auth_token(OTHER)})
    assert r.status_code == 200


def test_download_gateway_miss_is_502(client, patch_contract, auth_token, fake_gateway):
    patch_contract(owners={"cidA": OWNER})
    fake_gateway({})  # nothing on the node

    r = client.get("/download/cidA/a.pdf", headers={"x-auth-token": auth_token(OWNER)})
    assert r.status_code == 502
    assert "error" in r.json()


def test_download_spliced_cid_does_not_leak_plaintext(
        client, patch_contract, auth_token, fake_gateway, node_keypair, monkeypatch):
    """A DEK wrapped for the true owner must not decrypt under a CID owned by
    someone else (CID splicing: attacker re-registers the owner's ciphertext)."""
    import os
    import sys

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import keyservice as ks_mod

    node_public, _node_private = node_keypair
    dek = filecrypto.generate_dek()

    # Wrapped for OWNER on upload (owner bound as the OAEP label).
    ks_key = ks_mod.generate_keypair()
    wrapped = ks_mod.wrap_dek_rsa(dek, ks_mod.public_pem(ks_key), label=OWNER)
    sealed = filecrypto.seal_with_dek(b"TOP-SECRET", dek, wrapped)

    # Attacker re-registered the same bytes under "splicedCid", which the chain
    # now reports as owned by OTHER.
    patch_contract(owners={"splicedCid": OTHER})
    fake_gateway({"splicedCid": sealed})

    svc = ks_mod.KeyService(
        ks_mod.private_pem(ks_key),
        owner_lookup=lambda cid: OTHER,  # chain says the spliced cid is OTHER's
        allow_insecure=True,  # ACL already enforced by the route; we test owner binding
    )

    async def fake_rewrap(wrapped_dek, cid, reader_address):
        return svc.rewrap(wrapped_dek, node_public, cid, reader_address)

    monkeypatch.setattr(keyclient, "rewrap", fake_rewrap)

    r = client.get("/download/splicedCid/s.txt", headers={"x-auth-token": auth_token(OTHER)})

    assert r.status_code != 200
    assert b"TOP-SECRET" not in r.content


def test_download_dek_envelope_roundtrip(
        client, patch_contract, auth_token, fake_gateway,
        key_service_keypair, monkeypatch):
    """A split-model DEK envelope is re-wrapped via the key service and decrypted."""
    ks_public, ks_private = key_service_keypair
    patch_contract(owners={"cidA": OWNER})

    dek = filecrypto.generate_dek()
    wrapped = PKCS1_OAEP.new(RSA.import_key(ks_public)).encrypt(dek)
    sealed = filecrypto.seal_with_dek(b"SEALED CONTENT", dek, wrapped)
    fake_gateway({"cidA": sealed})

    async def fake_rewrap(wrapped_dek, cid, reader_address):
        assert cid == "cidA"
        assert reader_address == OWNER
        # Simulate the cloud key service: unwrap with the KEK, re-wrap for this node.
        dek = PKCS1_OAEP.new(RSA.import_key(ks_private)).decrypt(wrapped_dek)
        return PKCS1_OAEP.new(RSA.import_key(keyclient.node_public_key_pem())).encrypt(dek)

    monkeypatch.setattr(keyclient, "rewrap", fake_rewrap)

    r = client.get("/download/cidA/a.txt", headers={"x-auth-token": auth_token(OWNER)})

    assert r.status_code == 200
    assert r.content == b"SEALED CONTENT"


# --- /download-folder ---

def test_download_folder_without_token_is_401(client, patch_contract):
    patch_contract()
    assert client.get("/download-folder", params={"path": "/docs"}).status_code == 401


def test_download_folder_root_path_is_400(client, patch_contract, auth_token):
    patch_contract()
    r = client.get("/download-folder", params={"path": "/"},
                   headers={"x-auth-token": auth_token(OWNER)})
    assert r.status_code == 400


def test_download_folder_empty_is_404(client, patch_contract, auth_token):
    patch_contract(user_files=[("cid1", "other/a.txt", "txt", 1)])
    r = client.get("/download-folder", params={"path": "/docs"},
                   headers={"x-auth-token": auth_token(OWNER)})
    assert r.status_code == 404


def test_download_folder_zips_matching_files_with_relative_paths(
        client, patch_contract, auth_token, fake_gateway):
    patch_contract(
        owners={"cid1": OWNER, "cid2": OWNER},
        user_files=[
            ("cid1", "docs/a.txt", "txt", 1),
            ("cid2", "docs/sub/b.txt", "txt", 2),
            ("cid3", "photos/c.jpg", "jpg", 3),  # outside the folder
        ])
    fake_gateway({"cid1": b"AAA", "cid2": b"BBB"})

    r = client.get("/download-folder", params={"path": "/docs"},
                   headers={"x-auth-token": auth_token(OWNER)})

    assert r.status_code == 200
    assert r.headers["content-disposition"] == "attachment; filename=\"docs.zip\"; filename*=UTF-8''docs.zip"
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        assert sorted(zf.namelist()) == ["docs/a.txt", "docs/sub/b.txt"]
        assert zf.read("docs/a.txt") == b"AAA"


def test_download_folder_omits_files_without_permission(
        client, patch_contract, auth_token, fake_gateway):
    # cid2 belongs to someone else with no bits granted — it must not be zipped
    patch_contract(
        owners={"cid1": OWNER, "cid2": OTHER},
        user_files=[("cid1", "docs/a.txt", "txt", 1), ("cid2", "docs/secret.txt", "txt", 2)])
    fetched = fake_gateway({"cid1": b"AAA", "cid2": b"SECRET"})

    r = client.get("/download-folder", params={"path": "/docs"},
                   headers={"x-auth-token": auth_token(OWNER)})

    assert r.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        assert zf.namelist() == ["docs/a.txt"]
    assert "cid2" not in fetched, "unauthorized content must never leave the node"


def test_download_folder_skips_cids_missing_from_gateway(
        client, patch_contract, auth_token, fake_gateway):
    patch_contract(owners={"cid1": OWNER, "cid2": OWNER},
                   user_files=[("cid1", "docs/a.txt", "txt", 1),
                               ("cid2", "docs/gone.txt", "txt", 2)])
    fake_gateway({"cid1": b"AAA"})

    r = client.get("/download-folder", params={"path": "/docs"},
                   headers={"x-auth-token": auth_token(OWNER)})

    assert r.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        assert zf.namelist() == ["docs/a.txt"]


# --- /thumbnail/{cid} ---

def test_thumbnail_rejects_path_like_cid(client, patch_contract, auth_token):
    patch_contract()
    r = client.get("/thumbnail/..%2F..%2Fetc%2Fpasswd", headers={"x-auth-token": auth_token(OWNER)})
    assert r.status_code in (400, 404)


def test_thumbnail_without_token_is_401(client, patch_contract):
    patch_contract(owners={"cidA": OWNER})
    assert client.get("/thumbnail/cidA").status_code == 401
