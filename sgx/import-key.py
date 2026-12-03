"""Trusted-host import: read a file master key on stdin and seal it in SGX.

Pair with the existing export enclave. This is not an attested transfer:
the host carrying the pipe must be trusted. Signing keys are not transferred.
Stop the destination backend first; it caches the active key in memory.
"""
from pathlib import Path
import hashlib
import re
import sys

KEY_FILE = Path('/web3fs/secrets/file_master_key')


def decode_key(incoming):
    if len(incoming) > 256:
        sys.exit('Export input too long; nothing changed.')
    incoming = incoming.strip()
    # This Gramine build can combine the legacy exporter's stderr metadata
    # into stdout. Accept only that exact format and verify its digest.
    legacy = re.fullmatch(
        rb'exported 32-byte key, sha256\(hex-text\) = ([0-9a-f]{64})\r?\n([0-9a-fA-F]{64})', incoming)
    if legacy:
        digest, incoming = legacy.groups()
        if hashlib.sha256(incoming).hexdigest().encode() != digest:
            sys.exit('Export digest mismatch; nothing changed.')
    if not re.fullmatch(rb'[0-9a-fA-F]{64}', incoming):
        sys.exit('Expected exactly one 32-byte hex file key; nothing changed.')
    return incoming.lower()


def main():
    # Bound input and validate before touching existing state. Never echo input.
    key = decode_key(sys.stdin.buffer.read(257))
    previous = KEY_FILE.read_bytes() if KEY_FILE.exists() else None
    if previous is not None and previous.strip().lower() == key:
        print('Matching file key already installed.', file=sys.stderr)
        return
    backup = KEY_FILE.with_name('file_master_key.previous')
    if previous is not None:
        # Reading/writing inside this encrypted mount reseals at each path.
        # Host-side copies/renames cannot substitute for this operation.
        if backup.exists():
            sys.exit('Previous-key backup already exists; nothing changed. Review it before replacing another key.')
        with backup.open('xb') as dst:
            dst.write(previous)
    try:
        KEY_FILE.write_bytes(key)
    except OSError:
        if previous is not None:
            KEY_FILE.write_bytes(previous)
        raise
    print('File key sealed. Previous key retained as file_master_key.previous when present. Restart the backend.', file=sys.stderr)


if __name__ == '__main__':
    main()
