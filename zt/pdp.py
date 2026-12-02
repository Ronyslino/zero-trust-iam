"""Policy Decision Point: never trust, always verify. Every request is evaluated on identity, device, context and risk."""
from __future__ import annotations
from dataclasses import dataclass, field
from pathlib import Path
import yaml

D = yaml.safe_load(Path(__file__).with_name("directory.yaml").read_text())
SENS = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Request:
    user: str
    device: str
    resource: str
    action: str = "read"
    country: str = "IT"
    hour: int = 10
    mfa_age_min: int | None = 5        # minutes since last MFA (None = no MFA in this session)
    new_device: bool = False
    impossible_travel: bool = False


@dataclass
class Decision:
    decision: str                      # allow | step_up | deny
    risk: int
    reasons: list = field(default_factory=list)
    checks: list = field(default_factory=list)   # (name, passed, detail)


def risk_score(r: Request, user: dict, dev: dict) -> tuple[int, list]:
    pts, why = 0, []
    if r.country != user["home_country"]:
        pts += 20; why.append(f"sign-in from {r.country} (home {user['home_country']})")
    if r.impossible_travel:
        pts += 50; why.append("impossible travel")
    if r.new_device:
        pts += 15; why.append("first time on this device")
    if not (7 <= r.hour <= 20):
        pts += 10; why.append(f"unusual hour ({r.hour}:00)")
    if not dev.get("os_patched"):
        pts += 15; why.append("device OS not patched")
    return min(pts, 100), why


def evaluate(r: Request) -> Decision:
    checks, deny, step = [], [], []
    user, dev, res = D["users"].get(r.user), D["devices"].get(r.device, D["devices"]["UNKNOWN"]), D["resources"].get(r.resource)

    def c(name, ok, detail, on_fail="deny"):
        checks.append((name, ok, detail))
        if not ok:
            (deny if on_fail == "deny" else step).append(detail)

    c("Identity exists and is active", bool(user) and user["status"] == "active", "account disabled or unknown" if not user or user["status"] != "active" else user["name"])
    if not user or not res:
        return Decision("deny", 100, deny or ["unknown resource"], checks)
    perm = f"{r.resource}:{r.action}"
    granted = {p for role in user["roles"] for p in D["roles"][role]}
    c("Least privilege (role grants permission)", perm in granted, perm if perm in granted else f"no role grants {perm}")
    owner = dev.get("owner")
    if res["require_managed_device"] or owner:
        c("Device registered to the user", owner == r.user,
          f"{r.device} registered to {r.user}" if owner == r.user else f"{r.device} " + (f"belongs to {owner}" if owner else "is not registered"))
    if res["require_managed_device"]:
        c("Managed & compliant device", dev["managed"] and dev["compliant"], "managed, compliant" if dev["managed"] and dev["compliant"] else "unmanaged or non-compliant device")
    if res.get("countries"):
        c("Allowed location", r.country in res["countries"], f"{r.country}" + ("" if r.country in res["countries"] else f" not in {res['countries']}"))
    if res["business_hours"]:
        c("Business hours", 7 <= r.hour <= 20, f"{r.hour}:00" if 7 <= r.hour <= 20 else f"outside business hours ({r.hour}:00)", on_fail="deny")
    risk, why = risk_score(r, user, dev)
    need_fresh = res.get("max_mfa_age_min") or (60 if SENS[res["sensitivity"]] >= 2 else None)
    mfa_ok = r.mfa_age_min is not None and (need_fresh is None or r.mfa_age_min <= need_fresh)
    if SENS[res["sensitivity"]] >= 1 or risk >= 30:
        c("Recent MFA", mfa_ok, f"MFA {r.mfa_age_min} min ago (max {need_fresh or 'session'})" if r.mfa_age_min is not None else "no MFA in this session", on_fail="step")
    if not user["mfa"]:
        step.append("user not enrolled in MFA")
    checks.append(("Risk score", risk < 60, f"{risk}/100" + (": " + ", ".join(why) if why else "")))
    if risk >= 60:
        deny.append(f"risk too high ({risk})")
    elif risk >= 30 and SENS[res["sensitivity"]] >= 2 and "Recent MFA" not in [x for x, ok, _ in checks if ok]:
        step.append(f"elevated risk ({risk})")
    if deny:
        return Decision("deny", risk, deny, checks)
    if step:
        return Decision("step_up", risk, step, checks)
    return Decision("allow", risk, ["all checks passed"], checks)


SCENARIOS = [
    ("Finance analyst opens the ERP from her laptop", Request("anna", "LAP-ANNA-01", "erp", "write")),
    ("Same user, ERP at 23:00", Request("anna", "LAP-ANNA-01", "erp", "read", hour=23)),
    ("Developer tries to read the ERP", Request("marco", "LAP-MARCO-01", "erp", "read")),
    ("Developer pushes code from an unmanaged phone", Request("marco", "PHONE-LUCA", "git", "write")),
    ("Admin console with MFA 40 min old", Request("giulia", "LAP-GIULIA-01", "admin-console", "write", mfa_age_min=40)),
    ("Admin console after a fresh MFA", Request("giulia", "LAP-GIULIA-01", "admin-console", "write", mfa_age_min=3)),
    ("Sales uses the CRM on his phone, no MFA", Request("luca", "PHONE-LUCA", "crm", "write", mfa_age_min=None)),
    ("Disabled account tries the ERP", Request("ex.emp", "LAP-ANNA-01", "erp", "read")),
    ("Impossible travel to Singapore", Request("anna", "LAP-ANNA-01", "wiki", "read", country="SG", impossible_travel=True)),
    ("Wiki from Spain on a new device", Request("marco", "LAP-MARCO-01", "wiki", "read", country="ES", new_device=True)),
]
