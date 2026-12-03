"""Automatic retention is authorized, successful, local and best-effort."""
from unittest.mock import Mock

import pytest
from web3 import Web3

from permissions import READ, DOWNLOAD

OWNER = '0x1a28b19f6d2ea1a05f9effbcccbf7e9571877981'
RECIPIENT = '0x3081acc05169336e7875ad9f896bf6511397809a'


@pytest.fixture
def pin_spy(fake_gateway, monkeypatch):
    from routers import download
    spy = Mock()
    monkeypatch.setattr(download, 'pin_retrieved_cid', spy)
    return spy


def shared(patch_contract, cid='sharedcid'):
    patch_contract(owners={cid: OWNER}, permissions={(cid, Web3.to_checksum_address(RECIPIENT)): READ | DOWNLOAD})


def test_shared_download_retains_encrypted_source(client, patch_contract, auth_token, fake_gateway, pin_spy):
    import filecrypto
    shared(patch_contract)
    fake_gateway({'sharedcid': filecrypto.encrypt(b'shared content')})
    response = client.get('/download/sharedcid/shared.txt', headers={'x-auth-token': auth_token(RECIPIENT)})
    assert response.status_code == 200 and response.content == b'shared content'
    pin_spy.assert_called_once_with('sharedcid')


@pytest.mark.parametrize('url', ['/download/sharedcid/shared.txt', '/thumbnail/sharedcid'])
@pytest.mark.parametrize('authorized', [False, True])
def test_denied_reads_never_pin(client, patch_contract, auth_token, pin_spy, url, authorized):
    # A valid token without permission is different from no token.
    patch_contract(owners={'sharedcid': OWNER})
    headers = {'x-auth-token': auth_token(RECIPIENT)} if authorized else {}
    assert client.get(url, headers=headers).status_code == (403 if authorized else 401)
    pin_spy.assert_not_called()


@pytest.mark.parametrize('url', ['/download/sharedcid/shared.txt', '/thumbnail/sharedcid'])
def test_failed_decryption_never_pins(client, patch_contract, auth_token, fake_gateway, pin_spy, tmp_path, monkeypatch, url):
    import filecrypto
    from routers import download
    shared(patch_contract)
    sealed = bytearray(filecrypto.encrypt(b'test content')); sealed[-1] ^= 1
    fake_gateway({'sharedcid': bytes(sealed)})
    monkeypatch.setattr(download, 'THUMBS_DIR', str(tmp_path))
    assert client.get(url, headers={'x-auth-token': auth_token(RECIPIENT)}).status_code == 502
    pin_spy.assert_not_called()


def test_gateway_miss_never_pins(client, patch_contract, auth_token, fake_gateway, pin_spy):
    shared(patch_contract); fake_gateway({})
    assert client.get('/download/sharedcid/shared.txt', headers={'x-auth-token': auth_token(RECIPIENT)}).status_code == 502
    pin_spy.assert_not_called()


def test_thumbnail_retains_source_including_cache_hits(client, patch_contract, auth_token, fake_gateway, pin_spy, tmp_path, monkeypatch):
    from routers import download
    shared(patch_contract); fetched = fake_gateway({'sharedcid': b'A shared text document.'})
    monkeypatch.setattr(download, 'THUMBS_DIR', str(tmp_path))
    headers = {'x-auth-token': auth_token(RECIPIENT)}
    assert client.get('/thumbnail/sharedcid', headers=headers).status_code == 200
    assert client.get('/thumbnail/sharedcid', headers=headers).status_code == 200
    assert fetched == ['sharedcid']  # second response used the cached preview
    assert [call.args for call in pin_spy.call_args_list] == [('sharedcid',), ('sharedcid',)]


def test_unsupported_thumbnail_does_not_pin(client, patch_contract, auth_token, fake_gateway, pin_spy, tmp_path, monkeypatch):
    from routers import download
    shared(patch_contract); fake_gateway({'sharedcid': b'\xff\xfe\x00\x01'})
    monkeypatch.setattr(download, 'THUMBS_DIR', str(tmp_path))
    assert client.get('/thumbnail/sharedcid', headers={'x-auth-token': auth_token(RECIPIENT)}).status_code == 404
    pin_spy.assert_not_called()


def test_pin_failure_does_not_break_download_and_retries_later(client, patch_contract, auth_token, fake_gateway, pin_spy, caplog):
    shared(patch_contract); fake_gateway({'sharedcid': b'shared bytes'})
    pin_spy.side_effect = [TimeoutError(''), None]
    headers = {'x-auth-token': auth_token(RECIPIENT)}
    for _ in range(2):
        response = client.get('/download/sharedcid/shared.txt', headers=headers)
        assert response.status_code == 200 and response.content == b'shared bytes'
    assert pin_spy.call_count == 2
    assert 'Could not pin retrieved IPFS content cid=sharedcid' in caplog.text


def test_folder_pins_only_included_files(client, patch_contract, auth_token, fake_gateway, pin_spy):
    import filecrypto
    checksum = Web3.to_checksum_address(RECIPIENT)
    patch_contract(
        owners={cid: OWNER for cid in ['ok', 'denied', 'missing', 'bad', 'elsewhere']},
        permissions={(cid, checksum): READ | DOWNLOAD for cid in ['ok', 'missing', 'bad', 'elsewhere']},
        user_files=[(cid, path, 'txt', 1) for cid, path in [('ok', 'docs/ok.txt'), ('denied', 'docs/denied.txt'), ('missing', 'docs/missing.txt'), ('bad', 'docs/bad.txt'), ('elsewhere', 'other/file.txt')]])
    corrupted = bytearray(filecrypto.encrypt(b'bad')); corrupted[-1] ^= 1
    fake_gateway({'ok': b'good', 'bad': bytes(corrupted), 'elsewhere': b'outside folder'})
    response = client.get('/download-folder', params={'path': '/docs'}, headers={'x-auth-token': auth_token(RECIPIENT)})
    assert response.status_code == 200
    pin_spy.assert_called_once_with('ok')
