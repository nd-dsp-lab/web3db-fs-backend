"""Run ONLY against a disposable IPFS repo: verifies actual pin transitions."""
import os
import pytest
import requests
from web3 import Web3
from configure import IPFS_API_URL
from permissions import READ, DOWNLOAD

pytestmark = pytest.mark.e2e
OWNER = '0x1a28b19f6d2ea1a05f9effbcccbf7e9571877981'
RECIPIENT = '0x3081acc05169336e7875ad9f896bf6511397809a'


@pytest.mark.parametrize('route', ['download', 'thumbnail'])
def test_shared_read_changes_unpinned_to_pinned(client, patch_contract, auth_token, monkeypatch, tmp_path, route):
    if os.getenv('WEB3FS_TEST_SCRATCH_IPFS') != '1':
        pytest.skip('requires explicitly opted-in disposable IPFS repo')
    from routers import download
    import filecrypto
    plain = ('shared pin integration ' + os.urandom(12).hex()).encode()
    encrypted = filecrypto.encrypt(plain)
    response = requests.post(f'{IPFS_API_URL}/add', params={'pin': 'false'}, files={'file': ('shared.txt', encrypted)}, timeout=10)
    response.raise_for_status(); cid = response.json()['Hash']
    def pinned():
        result = requests.post(f'{IPFS_API_URL}/pin/ls', params={'arg': cid, 'type': 'recursive'}, timeout=10)
        return result.status_code == 200 and cid in result.json().get('Keys', {})
    assert not pinned()
    patch_contract(owners={cid: OWNER}, permissions={(cid, Web3.to_checksum_address(RECIPIENT)): READ | DOWNLOAD})
    monkeypatch.setattr(download, 'THUMBS_DIR', str(tmp_path))
    url = f'/download/{cid}/shared.txt' if route == 'download' else f'/thumbnail/{cid}'
    result = client.get(url, headers={'x-auth-token': auth_token(RECIPIENT)})
    assert result.status_code == 200
    if route == 'download': assert result.content == plain
    assert pinned()
    requests.post(f'{IPFS_API_URL}/pin/rm', params={'arg': cid}, timeout=10).raise_for_status()
