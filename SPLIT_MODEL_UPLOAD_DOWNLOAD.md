# Split Model — Upload/Download Integration

Branch: `feature/split-model-upload-download`
Parent: `feature/split-model-key-service` (DEK primitives, key service, `split-model.md`)

This branch completes Section 7.2 of `split-model.md`: it wires the production
`upload`/`download` path to the DEK envelope + cloud key service, so file bytes never
transit the cloud and the KEK stays only on the cloud node (the one TEE component).

## What changed

- **`app/keyclient.py`** (new) — the node's client to the cloud key service.
  - Holds/generates the node's RSA keypair (`secrets/node_rsa_key` or `KEY_SERVICE_NODE_PRIVATE_KEY`).
  - `wrap_dek` encrypts a fresh DEK under the key-service public key (RSA-OAEP).
  - `unwrap_dek` decrypts a re-wrapped DEK with the node's private key.
  - `rewrap` POSTs a wrapped DEK to `{KEY_SERVICE_URL}/rewrap` with the node's public
    key plus `cid` + reader address; the key service checks the on-chain ACL and
    re-wraps the DEK for this node.
- **`app/filecrypto.py`** — added the `W3FSDEK2` envelope format:
  `DEK_MAGIC || wrapped_dek_len || wrapped_dek || encrypt_with_dek(data, dek)`.
  Helpers: `seal_with_dek`, `split_dek_envelope`, `is_dek_envelope`.
- **`app/routers/upload.py`** — `_seal()` now encrypts with a fresh per-file DEK and
  embeds the wrapped DEK in the envelope before pushing to IPFS.
- **`app/routers/download.py`** — `_decrypt_content()` unseals DEK envelopes via the
  key service (single file, folder-as-zip, and thumbnail paths); legacy
  single-master-key files and plain pre-encryption files still fall through to
  `maybe_decrypt`.

## Envelope format

```
W3FSDEK2 (8 bytes)
wrapped_dek_len (4 bytes, big-endian)
wrapped_dek (RSA-2048 OAEP: 256 bytes)
nonce (12) || GCM tag (16) || ciphertext
```

## Configuration (see `.env.example`)

| Var | Purpose |
| --- | --- |
| `KEY_SERVICE_URL` | Cloud key-service base URL; enables `rewrap`. |
| `KEY_SERVICE_PUBLIC_KEY` | Optional PEM; pins the key-service public key (else fetched from `/public-key`). |
| `KEY_SERVICE_NODE_PRIVATE_KEY` | Optional PEM; the node's RSA private key (else generated at `secrets/node_rsa_key`). |

## Design decisions

- **Node-level RSA keypair, server-side decryption.** The "reader" in the rewrap
  protocol is the node, not the browser; `cid` + the auth-token reader address are
  passed to the key service for the ACL check. This keeps the existing frontend UX.
- **Random per-file DEK → no cross-user CID dedup.** Identical content now yields
  distinct CIDs, so the old CID-based duplicate check no longer fires for new uploads
  (see `split-model.md` Section 5.1). The check is left in place as a defensive guard.
- **Backward compatible.** Legacy `W3FSENC1` files and pre-encryption plaintext still
  decrypt via `maybe_decrypt`.

## Tests

- `tests/test_filecrypto.py` — DEK-envelope format round-trip + upload-seals-envelope.
- `tests/test_keyclient.py` — wrap under key-service key, unwrap under node key.
- `tests/test_download.py` — DEK-envelope download round trip via a stubbed rewrap.
- `tests/test_e2e_ipfs.py` — real-IPFS round trips use a stubbed rewrap; the duplicate
  test now asserts distinct CIDs for identical content.

Run the unit suite (no real node/key service):

```bash
python -m pytest -m "not e2e"
```
