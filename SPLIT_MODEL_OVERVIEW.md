# Web3FS Split Model — Overview, Changes & Decisions

This is the single reference for the **cloud SGX / "split model"** work on the
Web3FS backend. It explains what changed, why each decision was made, and what
is left to do. Read this before touching any of the split-model code.

Companion documents (more detail, read in this order if diving deeper):

1. `split-model.md` — the original validation report (P0–P5 test phases).
2. `SPLIT_MODEL_UPLOAD_DOWNLOAD.md` — the upload/download integration branch.
3. `BESU_MIGRATION_DIFF.md` / `runbook.md` — the chain migration (separate work).

***

## 1. What is Web3FS?

Web3FS is a decentralized file system:

- **Backend** — a FastAPI service that stores user files **encrypted on IPFS**.
- **Ownership & sharing** — recorded in an Ethereum smart contract
  (`FileStorage`). Uploading pins a CID; download/delete/revoke check the
  contract.
- **In production** — the whole service (including TLS) runs inside an
  **Intel SGX enclave**, so no host or proxy administrator can read file bytes
  or secrets.

Chain details (after the Besu migration):

- Chain ID: **20260928** (QBFT, 2s blocks, zero base fee).
- Contract: `FileStorage` at `0x5F4E720845757d3Cf62cd58187b04Ed4fDF77021`.

***

## 2. The problem the split model solves

The original design put **every backend node inside an SGX enclave**. That
makes every node a confidential-computing machine, which is expensive and hard
to operate at scale.

The **split model** asks: *what if only one small component needs SGX?*

The insight is to separate two concerns:

1. **Data plane** — storing and moving encrypted file bytes (IPFS). This needs
   no trust: anyone can pin and relay ciphertext.
2. **Key plane** — deciding who may decrypt (the access-control authority).
   This is the only part that must be trusted.

If the master key (KEK) lives only in a small **cloud key service** (the single
SGX/TEE component), then the IPFS nodes can be ordinary stock nodes, and file
bytes never transit the cloud.

***

## 3. The split model architecture

```
Node A (IPFS, no TEE)  <-- ciphertext P2P -->  Node B (IPFS, no TEE)
      \                                              /
       \   wrapped DEK                         re-wrapped DEK
        \                                        /
         +------>  Key service (TEE enclave)  <--+
                         |
                         +--> Besu chain 20260928 (ACL · audit)
```

Two planes:

- **IPFS nodes** (stock kubo, no TEE): encrypt/decrypt with a **per-file DEK**
  (data-encryption key); exchange ciphertext peer-to-peer. They never hold the
  KEK.
- **Key service** (the only TEE; Azure Gov enclave in production): holds the
  **KEK** (RSA private key), wraps/re-wraps DEKs, and gates every re-wrap on the
  on-chain ACL.
- **Besu chain** — `FileStorage` contract records CID / ownership / permissions
  / audit. **Unchanged** by the split model.

**Why SGX is only needed on the cloud node:** the KEK is the crown jewel, and it
lives only in the key service. Nodes see only wrapped DEKs and ciphertext, so a
stock IPFS node is sufficient for the data plane.

***

## 4. What changed (the two branches)

The work landed in two branches, one on top of the other, both currently
**unmerged** from `develop`.

### Phase A — `feature/split-model-key-service` (commit `9e5d18e`)

Added the crypto primitives and the key service itself, with no change to the
production upload/download path yet.

| File                       | What it adds                                                                                      |
| -------------------------- | ------------------------------------------------------------------------------------------------- |
| `app/filecrypto.py`        | DEK primitives: `generate_dek`, `encrypt_with_dek`, `decrypt_with_dek`, `wrap_dek`, `unwrap_dek`. |
| `keyservice.py`            | RSA-OAEP wrap/re-wrap, `ChainAuthorizer`, `KeyService`, and the FastAPI `create_app`.             |
| `split-model.md`           | The validation report (P0–P5).                                                                    |
| `tests/test_filecrypto.py` | DEK round-trip / wrong-key / tamper / wrap tests.                                                 |
| `tests/test_keyservice.py` | RSA wrap/unwrap, rewrap, ACL gating tests.                                                        |

### Phase B — `feature/split-model-upload-download` (commit `40ceea2`)

Wired the production upload/download path to the DEK envelope + key service.

| File                             | What it adds                                                                             |
| -------------------------------- | ---------------------------------------------------------------------------------------- |
| `app/keyclient.py`               | The node's client to the key service (node keypair, `wrap_dek`, `unwrap_dek`, `rewrap`). |
| `app/filecrypto.py`              | The `W3FSDEK2` envelope: `seal_with_dek`, `split_dek_envelope`, `is_dek_envelope`.       |
| `app/routers/upload.py`          | `_seal()` encrypts with a fresh per-file DEK before IPFS.                                |
| `app/routers/download.py`        | `_decrypt_content()` unseals via the key service (single / folder / thumbnail).          |
| `.env.example`                   | Key-service config vars.                                                                 |
| `tests/*`                        | Envelope + keyclient + DEK-download + e2e updates.                                       |
| `SPLIT_MODEL_UPLOAD_DOWNLOAD.md` | The branch-specific doc.                                                                 |

### Phase C — security hardening (commits `8c56c7c`, `c7e5383`)

Closed the holes found in review, on the same `feature/split-model-upload-download`
branch.

| File                    | What it adds                                                                                       |
| ----------------------- | -------------------------------------------------------------------------------------------------- |
| `keyservice.py`         | Node-signature verification over the rewrap payload; fail-closed init; on-chain owner lookup; `__main__` builds a real contract + `ChainAuthorizer` (no `allow_insecure`). |
| `app/keyclient.py`      | Signs each rewrap request; wraps the DEK bound to the owner address (OAEP label).                  |
| `app/routers/upload.py` | Passes the uploader into `wrap_dek` so the DEK is owner-bound.                                     |
| `app/routers/download.py`| Skips a single undecryptable file in folder-zip instead of failing the whole zip.                  |
| `app/filecrypto.py`     | Truncated-envelope length guard; corrected stale docstring.                                        |
| `.env.example`          | Trusted-node keys, KEK, and chain config for the runnable service.                                 |
| `tests/*`               | Node-signature, owner-binding, spliced-owner, and spliced-download tests.                          |

***

## 5. Design decisions & rationale

These are the choices a future reader (or the professor) is most likely to ask
about. Each is stated with the reasoning and the trade-off.

### 5.1 Per-file random DEK (no CID dedup) — *under review*

- **What:** each upload gets a fresh random AES-256 DEK.
- **Why:** confidentiality. A deterministic DEK would make identical plaintext
  produce identical ciphertext (and the same IPFS CID), which leaks "these two
  parties hold identical content". In the split model, where the whole point is
  to hide content from the data plane, that leak is undesirable.
- **Trade-off:** the old system's CID-based duplicate detection stops working —
  re-uploading the same file now creates a new CID/entry instead of returning
  `409 file_already_exists`.
- **Does it break anything?** No. Upload/download are unaffected; it only
  disables a storage/UX optimization (dedup).
- **Status:** this is the one decision being revisited. The original system
  (since 2026-07-27) used *deterministic* encryption **specifically** to keep
  dedup, arguing the equality leak was acceptable. Reverting is not a one-line
  change because the split model's RSA-OAEP wrapped-DEK is itself randomized, so
  restoring true dedup requires a separate mechanism (e.g. a plaintext-hash
  index) — see the trade-off discussion in §5.4.

### 5.2 Asymmetric RSA-OAEP re-wrap (not symmetric `wrap_dek`)

- **What:** the DEK is wrapped under the key service's *public* key; the service
  unwraps with its private KEK and re-wraps under the reader node's public key.
- **Why:** the key service never needs to see a plaintext DEK, and its private
  key never leaves the enclave. (The `wrap_dek` in `filecrypto.py` is a legacy
  P0 stand-in superseded by `keyservice.py`'s RSA path.)

### 5.3 ACL enforced by the key service

- **What:** every re-wrap is gated on `contract.canDownload(cid, reader)`.
- **Why:** no key-service-side ACL cache, so **revocation takes effect on the
  next block**.

### 5.4 Server-side decryption with a node-level keypair

- **What:** the "reader" identity in the re-wrap protocol is the **node** (one
  RSA keypair per backend), not the browser. The key service re-wraps the DEK
  for the node, the node decrypts, and returns plaintext. The reader's wallet
  address (from the auth token) is still passed through for the ACL check.
- **Why:** keeps the existing frontend UX unchanged (client still gets plaintext
  back).

### 5.5 Caller authentication — node-signed rewrap (wallet-signature is cleaner)

The key service must authenticate *who is asking* for a rewrap; otherwise anyone
could claim to be the owner and get a DEK re-wrapped to their own key. This
branch uses **node-signed requests**:

- Each backend node has an RSA keypair; the key service holds a registry of
  trusted node public keys (`KEY_SERVICE_TRUSTED_NODE_KEYS`).
- The node signs the canonical rewrap payload (`wrapped_dek || node public key ||
  cid || reader_address`) with its private key; the key service verifies it before
  checking the ACL.

This is a pragmatic compromise that avoids touching the frontend: the key service
still trusts the node to report `reader_address` correctly, so a **compromised
node** could impersonate any reader. The **cleaner** design is a **wallet
signature** — the end user signs the rewrap request (nonce + cid + node public
key), so identity is proven by the reader, not the node — but that requires a
frontend change. Recorded here so the trade-off is explicit.

### 5.6 Backward compatibility

- Legacy `W3FSENC1` files (single master key, deterministic) and pre-encryption
  plaintext still decrypt via `maybe_decrypt`. Nothing already stored breaks.

### 5.7 Owner-bound DEK (closes CID splicing)

Each DEK is wrapped under the key service's public key with the **owner address as
the OAEP label**; the key service resolves the on-chain `getFileOwner(cid)` and
uses that as the label to unwrap. This ties each wrapped key to its true owner, so
an attacker who re-registers someone else's ciphertext under an alternate CID (CID
splicing) gets a wrapped key that fails to decrypt — the on-chain owner of the
spliced CID is the attacker, not the label the DEK was wrapped with.

***

## 6. The on-IPFS envelope format (`W3FSDEK2`)

```
W3FSDEK2 (8 bytes)
wrapped_dek_len (4 bytes, big-endian)
wrapped_dek (RSA-2048 OAEP: 256 bytes)
nonce (12) || GCM tag (16) || ciphertext
```

The node stores only this envelope. The wrapped DEK can only be unwrapped by the
cloud key service (which holds the KEK).

***

## 7. Configuration

| Var                              | Purpose                                                                                  |
| -------------------------------- | ---------------------------------------------------------------------------------------- |
| `KEY_SERVICE_URL`                | Cloud key-service base URL; enables `rewrap`.                                            |
| `KEY_SERVICE_PUBLIC_KEY`         | Optional PEM; pins the key-service public key (else fetched from `/public-key`).         |
| `KEY_SERVICE_NODE_PRIVATE_KEY`   | Optional PEM; the node's RSA private key (else generated at `secrets/node_rsa_key`).     |
| `KEY_SERVICE_TRUSTED_NODE_KEYS`  | (Key-service side) comma-separated trusted node public PEMs; required, else it won't start. |
| `KEY_SERVICE_PRIVATE_KEY`        | (Key-service side) the KEK PEM; persistent in production, else every DEK is lost on restart. |
| `CONTRACT_ADDRESS` / `RPC_URL`   | (Key-service side) required so the runnable service can check on-chain permissions.      |

See `.env.example` for the full set.

***

## 8. Test coverage

- Unit/format: `tests/test_filecrypto.py`, `tests/test_keyclient.py`,
  `tests/test_keyservice.py`.
- Download path: `tests/test_download.py`.
- Real-IPFS round trips: `tests/test_e2e_ipfs.py` (stubbed rewrap; skipped
  without an IPFS node).

Run the unit suite (no real node/key service needed):

```bash
python -m pytest -m "not e2e"
```

***

## 9. Branches & merge status

| Branch                                | Contents                                        | Merged into `develop`? |
| ------------------------------------- | ----------------------------------------------- | ---------------------- |
| `feature/split-model-key-service`     | DEK primitives + key service + `split-model.md` | **No**                 |
| `feature/split-model-upload-download` | Upload/download DEK envelope integration        | **No**                 |

Both are pushed to `origin`. Nothing split-model-related has been merged into
the main line (`develop`).

***

## 10. Remaining work

1. **Rebase onto `develop`** — the branch is currently behind `develop` (which
   added download/`file-key` changes) and will conflict in
   `app/routers/download.py` + tests. Rebase and re-run the suite before merging.
2. **Cloud-only checks (blocked on Azure Gov access):** remote attestation via
   MAA (`sgx/verify-attestation.py` already exists) and flow-log capture (NSG /
   Network Watcher) to prove file bytes never reach the cloud. These reuse
   existing infra, not new crypto.
3. **Resolve the dedup decision** (§5.1) — still open.
4. **Optional hardening:** split the node's OAEP and signing keys; add a request
   body size limit at the key-service proxy/middleware (defense in depth); pin
   `KEY_SERVICE_PUBLIC_KEY` in production rather than trusting the unauthenticated
   `/public-key` fetch.
5. **Deploy:** sign + deploy the key service to the Azure Gov enclave; wire
   `KEY_SERVICE_URL`/`KEY_SERVICE_TRUSTED_NODE_KEYS`/`KEY_SERVICE_PRIVATE_KEY` and
   the chain config (`CONTRACT_ADDRESS`, `RPC_URL`) in production.
