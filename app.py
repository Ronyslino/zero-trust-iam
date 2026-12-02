"""Run: python app.py  ->  http://127.0.0.1:5000
/            access simulator (policy decision point)
/scenarios   ten predefined requests
/api/token   POST: get a 5-minute token if the policy allows       /api/res/<resource>  GET with Bearer token (enforcement point)
/log         decision log
"""
import os
import time
from dataclasses import asdict
from flask import Flask, render_template, request, jsonify
from zt.pdp import Request, evaluate, SCENARIOS, D
from zt import token

app = Flask(__name__)
LOG = []


def decide(r: Request):
    d = evaluate(r)
    LOG.insert(0, dict(ts=time.strftime("%H:%M:%S"), user=r.user, device=r.device, resource=r.resource, action=r.action,
                       country=r.country, decision=d.decision, risk=d.risk, reason="; ".join(d.reasons)))
    del LOG[200:]
    return d


def form_request(f) -> Request:
    mfa = f.get("mfa_age_min", "5")
    return Request(user=f.get("user", "anna"), device=f.get("device", "LAP-ANNA-01"), resource=f.get("resource", "erp"),
                   action=f.get("action", "read"), country=f.get("country", "IT"), hour=int(f.get("hour", 10)),
                   mfa_age_min=None if mfa in ("", "none") else int(mfa), new_device=bool(f.get("new_device")),
                   impossible_travel=bool(f.get("impossible_travel")))


@app.route("/", methods=["GET", "POST"])
def simulator():
    r = form_request(request.form) if request.method == "POST" else Request("anna", "LAP-ANNA-01", "erp", "write")
    d = decide(r)
    tok = token.issue(r.user, r.resource, r.device) if d.decision == "allow" else None
    return render_template("simulator.html", r=r, d=d, D=D, tok=tok)


@app.route("/scenarios")
def scenarios():
    rows = [(n, r, decide(r)) for n, r in SCENARIOS]
    return render_template("scenarios.html", rows=rows)


@app.route("/log")
def log():
    return render_template("log.html", log=LOG)


@app.post("/api/token")
def api_token():
    r = form_request(request.get_json(force=True) or {})
    d = decide(r)
    body = dict(decision=d.decision, risk=d.risk, reasons=d.reasons)
    if d.decision == "allow":
        body["token"] = token.issue(r.user, r.resource, r.device)
        body["expires_in"] = 300
    return jsonify(body), (200 if d.decision == "allow" else 401 if d.decision == "step_up" else 403)


@app.get("/api/res/<resource>")
def api_resource(resource):
    auth = request.headers.get("Authorization", "")
    try:
        claims = token.verify(auth.removeprefix("Bearer ").strip(), resource)
    except PermissionError as e:
        return jsonify(error=str(e)), 401
    # continuous verification: the user/device are re-checked on every call, not only at login
    d = decide(Request(claims["sub"], claims["dev"], resource, "read", mfa_age_min=5))
    if d.decision != "allow":
        return jsonify(error="access re-evaluated and denied", reasons=d.reasons), 403
    return jsonify(resource=D["resources"][resource]["name"], user=claims["sub"], data="sample protected content")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
