"""Besu sign-in must not require a configured funding wallet."""
from types import SimpleNamespace


def test_zero_gas_chain_skips_faucet(client, monkeypatch):
    from routers import wallet
    monkeypatch.setattr(wallet, "w3", SimpleNamespace(eth=SimpleNamespace(gas_price=0)))
    monkeypatch.delenv("PRIVATE_KEY", raising=False)
    response = client.post("/fund-wallet", json={"address": "0x0000000000000000000000000000000000000001"})
    assert response.status_code == 200
    assert response.json()["funded"] is False
    assert "not required" in response.json()["reason"]
