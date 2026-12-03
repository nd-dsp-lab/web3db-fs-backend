"""Key import must reject malformed input before changing any state."""
import importlib.util
import io
from pathlib import Path
from types import SimpleNamespace

import pytest

spec = importlib.util.spec_from_file_location('key_import', Path(__file__).parents[1] / 'sgx/import-key.py')
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


def setup(monkeypatch, tmp_path, data):
    path = tmp_path / 'file_master_key'
    monkeypatch.setattr(tool, 'KEY_FILE', path)
    monkeypatch.setattr(tool.sys, 'stdin', SimpleNamespace(buffer=io.BytesIO(data)))
    return path


@pytest.mark.parametrize('data', [b'', b'x' * 64, b'a' * 63, b'a' * 65, b'a' * 1000, b'key=' + b'a' * 64])
def test_invalid_input_does_not_touch_state(monkeypatch, tmp_path, data):
    path = setup(monkeypatch, tmp_path, data)
    path.write_bytes(b'b' * 64)
    with pytest.raises(SystemExit):
        tool.main()
    assert path.read_bytes() == b'b' * 64
    assert not path.with_name('file_master_key.previous').exists()


def test_import_preserves_old_key_and_prints_no_key(monkeypatch, tmp_path, capsys):
    path = setup(monkeypatch, tmp_path, b'A' * 64 + b'\n')
    path.write_bytes(b'b' * 64)
    tool.main()
    assert path.read_bytes() == b'a' * 64
    assert path.with_name('file_master_key.previous').read_bytes() == b'b' * 64
    output = capsys.readouterr()
    assert output.out == ''
    assert 'a' * 64 not in output.err and 'b' * 64 not in output.err


def test_existing_backup_prevents_another_replacement(monkeypatch, tmp_path):
    path = setup(monkeypatch, tmp_path, b'a' * 64)
    path.write_bytes(b'b' * 64)
    backup = path.with_name('file_master_key.previous')
    backup.write_bytes(b'c' * 64)
    with pytest.raises(SystemExit):
        tool.main()
    assert path.read_bytes() == b'b' * 64
    assert backup.read_bytes() == b'c' * 64


def test_same_key_is_noop_even_with_backup(monkeypatch, tmp_path):
    path = setup(monkeypatch, tmp_path, b'a' * 64)
    path.write_bytes(b'a' * 64)
    path.with_name('file_master_key.previous').write_bytes(b'b' * 64)
    tool.main()
    assert path.read_bytes() == b'a' * 64


def test_first_import_needs_no_previous_key(monkeypatch, tmp_path):
    path = setup(monkeypatch, tmp_path, b'a' * 64)
    tool.main()
    assert path.read_bytes() == b'a' * 64
    assert not path.with_name('file_master_key.previous').exists()


def test_legacy_export_framing(monkeypatch, tmp_path):
    import hashlib
    key = b'a' * 64
    metadata = b'exported 32-byte key, sha256(hex-text) = ' + hashlib.sha256(key).hexdigest().encode()
    path = setup(monkeypatch, tmp_path, metadata + b'\n' + key)
    tool.main()
    assert path.read_bytes() == key


def test_legacy_digest_mismatch_changes_nothing(monkeypatch, tmp_path):
    data = b'exported 32-byte key, sha256(hex-text) = ' + b'0' * 64 + b'\n' + b'a' * 64
    path = setup(monkeypatch, tmp_path, data)
    with pytest.raises(SystemExit):
        tool.main()
    assert not path.exists()
