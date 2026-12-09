# Web3FS Split Model — Validation Report

Author: Andrew Feng
Date: 2026-12-02

## Executive Summary

The "split model" separates Web3FS into two planes: a **peer-to-peer data plane** of
stock IPFS nodes (no TEE/SGX) that encrypt and exchange file ciphertext, and a small
**cloud key authority** (the only TEE component) that holds the master key and issues
DEK re-wraps only to readers the on-chain ACL authorizes. The goal was to prove that
file bytes never transit the cloud, nodes need no confidential hardware, and access
control still holds — all while leaving the existing Besu chain `20260928` and
`FileStorage` contract unchanged.

All locally-verifiable test phases (P0–P5) passed. The two cloud-only checks (remote
attestation, cloud flow-log capture) are deferred pending Azure Government access but
reuse existing infrastructure. The production `upload`/`download` rewiring is now
implemented in the follow-up branch `feature/split-model-upload-download` (see
SPLIT_MODEL_UPLOAD_DOWNLOAD.md); only the Azure-Gov-only checks remain deferred.

## 1. Objective

Prove four claims before any production deployment:

1. Nodes need no SGX/TEE — a stock IPFS node can join, pin, serve, encrypt, and relay ciphertext.
2. Data never transits the cloud — the cloud sees only wrapped key blobs + ACL decisions, never file bytes.
3. Access control holds — authorized readers decrypt, unauthorized ones get no DEK, revocation is effective.
4. The Besu layer is unchanged — CIDs, ACL, and audit still land on chain `20260928` via the existing `FileStorage` contract.

## 2. Architecture

```
Node A (IPFS, no TEE)  <-- ciphertext P2P -->  Node B (IPFS, no TEE)
      \                                              /
       \   wrapped DEK                         re-wrapped DEK
        \                                        /
         +------>  Key service (TEE enclave)  <--+
                         |
                         +--> Besu chain 20260928 (ACL · audit)
```

- **IPFS nodes** (stock kubo, no TEE): encrypt/decrypt locally with a per-file DEK; exchange ciphertext P2P.
- **Key service** (the only TEE component; Azure Gov enclave in production): holds the master/KEK key, does DEK wrap/re-wrap, and gates every rewrap on the on-chain ACL.
- **Besu chain `20260928`**: `FileStorage` contract records CID/ACL/audit (unchanged).

## 3. Implementation (changes)

### 3.1 `app/filecrypto.py` — DEK primitives (added; existing code left intact)

- `DEK_LEN = 32`
- `generate_dek()` — fresh random AES-256 data-encryption key.
- `encrypt_with_dek(data, dek)` — AES-256-GCM; returns `nonce || tag || ciphertext`.
- `decrypt_with_dek(blob, dek)` — reverse; raises `ValueError` on tamper or wrong key.
- `wrap_dek(dek)` / `unwrap_dek(blob)` — AES-256-GCM wrap under the master key (KEK only; the P0 stand-in later superseded by RSA in `keyservice.py`).

The legacy `encrypt`/`decrypt`/`maybe_decrypt` (single master key, deterministic) were **not
changed** — rewiring them is the production-integration phase (Section 7).

### 3.2 `keyservice.py` (new) — key authority

- RSA-OAEP (SHA-256) wrap/re-wrap: `generate_keypair`, `public_pem`, `private_pem`, `wrap_dek_rsa`, `unwrap_dek_rsa`.
- `ChainAuthorizer` — gates on `contract.canDownload(cid, reader)`; no key-service-side ACL cache, so revocation applies next block.
- `KeyService` — holds the private KEK, exposes `public_key_pem`, and `rewrap(wrapped_dek, reader_pub, cid, reader_address)`.
- `AccessDenied` exception; `MAX_WRAPPED_DEK_LEN = 1024` (anything larger is a file, not a key).
- `create_app()` — FastAPI: `GET /public-key`, `POST /rewrap` (returns 413 for oversized blobs, 403 on ACL denial).

### 3.3 Tests

- `tests/test_filecrypto.py` — added DEK round-trip, wrong-key fail, tamper fail, wrap/unwrap, wrap-hides-DEK.
- `tests/test_keyservice.py` (new) — RSA wrap/unwrap, rewrap, file-byte rejection, missing-cid denial, unauthorized denial, `ChainAuthorizer`.

## 4. Test methodology & results

### Phase 0 — Crypto unit tests (no cloud)
| Case | Proves | Result |
|---|---|---|
| T0.1 AES-256-GCM DEK round-trip | encrypt→decrypt identical | PASS |
| T0.2 DEK wrap/unwrap | wrap→unwrap same DEK | PASS |
| T0.3 wrong key fails | decrypt with different DEK fails | PASS |
| T0.4 tampered ciphertext fails | flipped byte fails GCM tag | PASS |

### Phase 1 — Two-node local round-trip (no cloud, no TEE)
Two stock kubo nodes (separate `IPFS_PATH`, isolated ports).
| Case | Result |
|---|---|
| T1.1 Node A encrypts + adds, CID returned | PASS |
| T1.2 Node B fetches ciphertext P2P (byte-identical) | PASS |
| T1.3 Node B cannot decrypt without the DEK | PASS |
| T1.4 No SGX/TEE on either node | PASS |

### Phase 2 — Key service + attestation
| Case | Result |
|---|---|
| T2.1 cloud rejects a full file (413 size gate) | PASS |
| T2.2 remote attestation via MAA | DEFERRED (cloud) |
| T2.3 re-wrap for authorized reader | PASS |
| T2.4 master key never leaves (public key only) | PASS |

### Phase 3 — Third stock IPFS node joins
| Case | Result |
|---|---|
| T3.1 Node C joins, pins, serves ciphertext | PASS |
| T3.2 Node C sees only ciphertext (no key material) | PASS |
| T3.3 zero SGX/TEE setup steps | PASS |

### Phase 4 — ACL / revocation / multi-tenant (live chain `20260928`)
| Case | Result |
|---|---|
| T4.1 authorized read → rewrap succeeds | PASS |
| T4.2 unauthorized read → no DEK issued | PASS |
| T4.3 revocation → post-revoke read denied | PASS |
| T4.4 Agency A cannot decrypt Agency B's data | PASS |

### Phase 5 — Negative + data-plane leak check
| Case | Result |
|---|---|
| T5.1 no data plane in cloud (size gate) | PASS (local) |
| T5.2 cloud sees only wrapped keys (846 bytes vs 10 MB) | PASS (local) |
| T5.3 ciphertext undecryptable in transit | PASS |
| T5.1/T5.2 flow-log capture (Azure NSG) | DEFERRED (cloud) |

**Key evidence (T5.2):** a 10 MB file (10,485,760 bytes) encrypted and pushed to IPFS; the
key service received a single 846-byte request (wrapped 256-byte DEK + reader public key),
and any blob over 1024 bytes is rejected with `413`.

## 5. Key decisions & rationale

1. **Random per-file DEK, no cross-user CID dedup.** Confidentiality is the whole point;
   dedup inherently leaks that two parties hold identical content, and a deterministic DEK
   derived under the master key would put that key back on the nodes and undo the split.
2. **Asymmetric RSA-OAEP re-wrap** (not symmetric `wrap_dek`). Nodes wrap under the key
   service's *public* key, so the service never sees a plaintext DEK and its private key
   never leaves.
3. **ACL enforced by the key service** via `contract.canDownload(cid, reader)`, so
   revocation takes effect on the next block with no key-service cache to invalidate.

## 6. Findings / conclusions

- The data plane works end-to-end with **zero TEE on the nodes**: a stock kubo node joins,
  pins, serves, and relays ciphertext with no SGX setup.
- The cloud is structurally unable to see file bytes: it only ever accepts key-sized blobs
  (at most 1024 bytes) and rejects anything larger, so a 10 MB file cannot transit it.
- Access control is correctly enforced at the key authority against the on-chain ACL, with
  revocation effective immediately (next block).
- The Besu `FileStorage` contract and chain `20260928` are untouched — the split model adds
  a key authority without changing the ACL/audit substrate.

## 7. Limitations & remaining work

1. **Cloud-only (blocked on Azure Gov access):** P2 attestation (MAA) and P5 flow-log capture
   (NSG / Network Watcher). The repo already has SGX/MAA attestation machinery
   (`sgx/verify-attestation.py`), so this is reuse of existing infrastructure, not new crypto.
2. **Production integration** — implemented in the follow-up branch
   `feature/split-model-upload-download` (see SPLIT_MODEL_UPLOAD_DOWNLOAD.md):
   `app/keyclient.py` holds the node's RSA keypair and talks to the key service;
   `app/filecrypto.py` gained the `W3FSDEK2` envelope (`seal_with_dek` /
   `split_dek_envelope`); and `routers/upload.py` + `routers/download.py` now seal and
   unseal with a per-file DEK. The four open decisions resolved as:
   - key-service public key via `KEY_SERVICE_PUBLIC_KEY` (or fetched from `KEY_SERVICE_URL/public-key`),
   - wrapped DEK embedded in the ciphertext header (`W3FSDEK2` envelope),
   - one RSA keypair per node (generated at `secrets/node_rsa_key`, or `KEY_SERVICE_NODE_PRIVATE_KEY`),
     with `cid` + the auth-token reader address passed to `/rewrap`,
   - key-service URL via `KEY_SERVICE_URL`.

## 8. Appendix — environment & hygiene

- Test IPFS nodes: `w3fs-p1-a`/`b`/`c` on `w3fs-p1-net`, data in `/tmp/w3fs-p1/`, API ports `5010`–`5012`. Public nodes `ipfs-public` and `ipfs-gc` were **not** touched.
- On-chain test artifacts: fresh throwaway accounts; test CIDs `p4-a-*`, `p4-b-*` on chain `20260928` (permanent).
- Contract: `FileStorage` at `0x5F4E720845757d3Cf62cd58187b04Ed4fDF77021` (chain `20260928`).
- Working copy: `/home/afeng3/dsp2/web3db-fs-backend` (remote `nd-dsp-lab/web3db-fs-backend.git`).
