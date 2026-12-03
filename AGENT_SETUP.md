# Agent setup

Read [AARON_CHANGES.md](AARON_CHANGES.md) first. Backend branch:
`review/app-and-deployment`. It contains general improvements followed by
deployment support. It does **not** contain the local 03 SGX settings.
Do not replace a working installation just to test this branch.

## New or isolated host

1. Clone backend and frontend into a separate directory. Frontend review branch:
   `fix/transient-thumbnail-retry`. Create fresh Python/Node environments.
2. Configure persistent IPFS storage and bootstrap/provider peers, then start the
   node. Keep the administrative API local. Match backend API/gateway URLs.
   The container configuration has not been standardized by this work.
3. Confirm SGX hardware/device access and compatible Gramine/Python libraries.
   Inspect `sgx/Makefile` and the manifest for the target host. The committed
   defaults come from upstream; they are not guaranteed to work on every host.
4. Provision local Besu RPC, FileStorage contract and login settings using the
   existing provisioning flow. Verify chain ID 20260928. Select/preserve an
   enclave signer. Never copy another host’s sealed files or virtualenv.
5. If existing encrypted files must be readable, stop the backend, build and run
   the optional key importer below. Skip this step for ordinary restarts.
6. Build SGX manifests on the target host and start `gramine-sgx web3fs` from
   `sgx/`. Configure/start frontend on 3000 with backend 8091. Forward both
   browser ports and check the exact origin is allowed by CORS.
7. Verify login, approved upload/receipt, download and contents. Test pins on a
   disposable IPFS node; do not run GC against working data.

## Import an existing file master key

From backend `sgx/`, with the correct host build configuration and backend stopped:

```bash
make -B import-key.manifest.sgx
gramine-sgx import-key
```

Type the 64-character hex file master key, Enter, then Ctrl+D. Input is visible.
This is not the enclave signing key. Import preserves the previous key and
refuses another replacement when a previous-key backup already exists.
Never paste keys into chat or logs. After success:

```bash
rm -f import-key.manifest import-key.manifest.sgx import-key.sig
```

Restart the backend. This trusts the provisioning host; it is not an attested
key transfer. Preserve the existing signer and secrets during rebuilds.

## Existing 03 installation: manual startup

These commands rely on **uncommitted 03 build settings and existing runtime
configuration** at `/home/awang27/web3db-fs-besu`. They are not fresh-host setup.
Use separate terminals; do not duplicate an already running service.

```bash
ssh -N -L 127.0.0.1:18545:127.0.0.1:8545 awang27@tjws-06.cse.nd.edu
```

```bash
cd /home/awang27/web3db-fs-besu
IPFS_PATH="$PWD/runtime/ipfs" ipfs daemon
```

```bash
cd /home/awang27/web3db-fs-besu/web3db-fs-backend/sgx
make -B
gramine-sgx web3fs
```

```bash
cd /home/awang27/web3db-fs-besu/web3db-fs-frontend/app
PATH="/home/awang27/web2db-fs2/runtime/tooling/node_modules/.bin:$PATH" npm run dev -- --host 127.0.0.1 --port 3000 --strictPort
```

Forward 3000 and 8091; open http://localhost:3000. IPFS uses native Kubo with
saved configuration in `runtime/ipfs/config`: API 35001, gateway 38082, swarm
34001 and peering to 06. These settings are not copied by Git. After host library
updates, rebuild manifests with the existing signer; stale measurements caused
the observed libexpat startup failure. Do not regenerate keys to repair it.

## Optional server importer

Separate repository: https://github.com/nd-dsp-lab/web3fs.node.
Its `feature/server-import` branch is local-only until Write access permits push.
The current installation is `/home/awang27/web3db-fs-besu/server-import`.
Follow its README for approved roots, wallet allowlist and dependencies. Start:

```bash
cd /home/awang27/web3db-fs-besu/server-import
.venv/bin/python -m uvicorn app:app --host 127.0.0.1 --port 8800
```

Forward 8800. Select server files → Import → Approve. File bytes go through the
local backend to IPFS; originals stay untouched. Keep runtime databases private.
