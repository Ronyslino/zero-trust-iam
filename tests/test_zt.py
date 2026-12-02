import pytest
from zt.pdp import Request, evaluate, SCENARIOS
from zt import token
import app as webapp


def test_scenario_decisions():
    got = [evaluate(r).decision for _, r in SCENARIOS]
    assert got == ["allow", "deny", "deny", "deny", "step_up", "allow", "step_up", "deny", "deny", "allow"]


def test_least_privilege():
    d = evaluate(Request("marco", "LAP-MARCO-01", "erp", "read"))
    assert d.decision == "deny" and "no role grants erp:read" in d.reasons


def test_token_roundtrip_and_audience():
    t = token.issue("anna", "erp", "LAP-ANNA-01", secret="s")
    assert token.verify(t, "erp", secret="s")["sub"] == "anna"
    with pytest.raises(PermissionError):
        token.verify(t, "git", secret="s")
    with pytest.raises(PermissionError):
        token.verify(t[:-2] + "xx", "erp", secret="s")
    with pytest.raises(PermissionError):
        token.verify(token.issue("anna", "erp", "x", ttl=-1, secret="s"), "erp", secret="s")


def test_enforcement_point():
    c = webapp.app.test_client()
    r = c.post("/api/token", json=dict(user="anna", device="LAP-ANNA-01", resource="erp", action="read", hour=10))
    assert r.status_code == 200
    ok = c.get("/api/res/erp", headers={"Authorization": "Bearer " + r.json["token"]})
    assert ok.status_code == 200
    assert c.get("/api/res/git", headers={"Authorization": "Bearer " + r.json["token"]}).status_code == 401
    assert c.post("/api/token", json=dict(user="marco", device="LAP-MARCO-01", resource="erp")).status_code == 403
