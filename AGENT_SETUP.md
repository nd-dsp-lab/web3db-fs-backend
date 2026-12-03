# Agent setup

Read [AARON_CHANGES.md](AARON_CHANGES.md) first. Backend branch:
`review/app-and-deployment`. It contains general improvements followed by
deployment support. It does **not** contain the local 03 SGX settings.
Do not replace a working installation just to test this branch.

## Prompt for an agent on a new SGX system

Give the next agent this prompt:

> Set up Web3FS on this SGX host using backend branch `review/app-and-deployment`
> and frontend branch `fix/transient-thumbnail-retry`. Preserve existing services,
> keys and data; use a separate directory and unused ports if needed. Keep manual
> startup and record commands/results without secrets. Do the following:
>
> 1. **Check dependencies.** Inspect the OS/architecture, SGX hardware and device
>    access, Gramine tools, Python version, compiler/build tools and required shared
>    libraries (including libexpat). Install compatible missing dependencies.
>    Create a fresh virtualenv from backend `requirements.txt`; use Node 20 and
>    `npm ci` for the frontend. Do not copy 03’s virtualenv or signed manifests.
>
> 2. **Adapt `sgx/Makefile`.** Check `VENV`, `ENTRYPOINT`, architecture library
>    directory, Gramine tool invocation and the selected enclave signing key.
>    The committed defaults differ from 03’s local adjustments. Preserve an
>    existing signer; do not generate a replacement to repair a startup error.
>
> 3. **Adapt `sgx/web3fs.manifest.template`.** Match Python site-packages and
>    trusted shared-library paths to this host. Check sealed secret/cache mounts,
>    writable funding state and logging. Choose supported EDMM, enclave size,
>    thread slots and worker limits for the hardware. 03 used 512 MB, 16 slots,
>    8 workers and `MALLOC_ARENA_MAX=1`, with EDMM/remote attestation disabled;
>    these are reference values, not universal defaults. Make TLS/attestation
>    choices explicit. Rebuild and sign locally after changes or library updates.
>
> 4. **Set up IPFS.** Install a compatible Kubo (03 was tested with 0.19.1), or
>    review the repository container setup before using it. Create persistent
>    node storage and a fresh identity only if none exists. Configure API,
>    gateway and swarm ports; keep the administrative API local. Obtain the
>    provider’s reachable swarm multiaddress and peer ID from the operator or
>    its node; configure persistent peering and check retrieval of known content.
>    Do not guess 06’s address or copy another node’s private identity. Peering
>    connects nodes; it does not automatically replicate every file. Match
>    `IPFS_API_URL` and `IPFS_GATEWAY_URL` in the backend configuration. On 03,
>    native Kubo uses API 35001, gateway 38082 and swarm TCP 34001. Git does not
>    include that node’s saved identity/peering/data; Docker setup is unchanged.
>
> 5. **Connect Besu.** In principle this host can run a local Besu node connected
>    to the existing network, given compatible resources, network access, the
>    operator-provided genesis and peers, and appropriate configuration. Follow
>    the existing `besu/` files and `runbook.md` with the operator; do not create
>    a separate chain or change validators just to connect the app. A local
>    synchronized RPC node need not become a validator. That local-node setup
>    has not been established by our 03 deployment. Currently 03 instead uses:
>
>    `ssh -N -L 127.0.0.1:18545:127.0.0.1:8545 awang27@tjws-06.cse.nd.edu`
>
>    Keep that SSH session open. Set `RPC_URL=http://127.0.0.1:18545` on the
>    application host. SSH forwards that local port to 06’s own loopback 8545;
>    it does not run Besu locally. For an actual local node, use its RPC URL.
>    Verify `eth_chainId` returns `0x1352840` (20260928), then obtain/confirm
>    `CONTRACT_ADDRESS` for the intended deployed FileStorage contract. A working
>    chain ID response alone does not confirm the contract. Do not redeploy it.
>
> 6. **Provision and start SGX.** Configure RPC/contract, IPFS URLs and required
>    login settings in the sealed environment using `sgx/provision.py`’s tar-input
>    provisioning flow. All provisioning/import/server enclaves must use the
>    selected signer. Import the matching file master key only when existing
>    encrypted content must remain readable; see commands below. Do not copy
>    sealed secrets between hosts. From `sgx/`, build with `make -B` and start
>    `gramine-sgx web3fs`. Check `/docs` responds. Never substitute a non-SGX
>    launch against the sealed state to make a failed SGX setup pass.
>
> 7. **Start the frontend.** Configure Privy/login, Besu chain 20260928 and a
>    backend API URL reachable from the browser. Start on 3000 with backend 8091
>    unless those ports conflict. Forward both ports when using a remote host;
>    verify CORS allows the exact browser origin. Test login, wallet-approved
>    upload and receipt, download/decryption and contents. Use disposable data
>    for pin checks. Report host-specific edits and the manual startup commands.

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
