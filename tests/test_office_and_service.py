import pytest
from fastapi.testclient import TestClient

from client.service import create_app
from common.license_format import verify_license
from office.issuer import issue_license


def test_registry_numbers_reissues_per_machine(env):
    g = env.guard()
    env.issue(g, name="a.lic")
    token = env.issue(g, name="b.lic").read_text()
    assert verify_license(token, env.public_keys).seq == 2
    assert [r.seq for r in env.registry.all()] == [1, 2]


def test_unknown_service_cannot_be_issued(env):
    req = env.guard().create_request()
    with pytest.raises(ValueError, match="unknown feature"):
        issue_license(env.office, env.registry, req, "X", ["teleport"], 30)


def test_wrong_passphrase_is_refused(env):
    from office.keystore import load_office
    with pytest.raises(SystemExit, match="Wrong office passphrase"):
        load_office(env.tmp / "office", b"not-the-passphrase")


def test_http_service_enforces_license(env):
    g = env.guard()
    g.install(env.issue(g, features=("ocr",)))
    client = TestClient(create_app(g))
    assert client.get("/license").json()["services"] == ["ocr"]
    r = client.post("/services/ocr", json={"text": "invoice with signature"})
    assert r.status_code == 200 and r.json()["matched_keywords"] == ["invoice", "signature"]
    r = client.post("/services/gis", json={"text": "latitude"})
    assert r.status_code == 403 and "not included" in r.json()["detail"]
