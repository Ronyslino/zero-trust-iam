# zero-trust-iam — a Zero Trust access module you can read and test

![tests](https://github.com/Ronyslino/zero-trust-iam/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.11%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

A small **Identity & Access Management** module built on **Zero Trust** principles (NIST SP 800-207):
**never trust, always verify, least privilege**. A **Policy Decision Point** evaluates every request on identity, role,
device posture, location, time, MFA freshness and a risk score, and returns **allow**, **step-up MFA** or **deny** with the reasons.
Allowed requests get a **5-minute token bound to one resource**; a **Policy Enforcement Point** re-checks the user
and device on **every call** instead of trusting the login.

![Simulator](docs/screenshots/simulator.png)

## Features

- **Directory** (`zt/directory.yaml`): users, roles → permissions, registered devices with posture, resources with sensitivity and conditions.
- **Policy Decision Point** (`zt/pdp.py`):
  - Identity active.
  - Least-privilege permission.
  - Device registered to the user, managed and compliant.
  - Allowed countries and business hours.
  - MFA freshness (15 min for the admin console, 60 min for high-sensitivity apps).
  - **Risk score**: foreign country, impossible travel, new device, unusual hour, unpatched OS.
- **Decisions**: `allow`, `step_up` (ask for MFA again), `deny`, with the list of checks and reasons.
- **Tokens** (`zt/token.py`): HS256 JWT built with the standard library, with an audience (one resource), a device claim and a 5-minute expiry.
- **Enforcement point** (`/api/res/<resource>`): verifies the token and **re-evaluates** the request on every call.
- **Web UI**: access simulator, 10 scenarios, decision log.

## Architecture

```mermaid
sequenceDiagram
  participant U as User + device
  participant PDP as Policy Decision Point
  participant PEP as Enforcement point
  participant R as Resource
  U->>PDP: request (who, device, what, where, when, MFA)
  PDP-->>U: allow + 5-min token (aud = resource) / step-up / deny
  U->>PEP: call with Bearer token
  PEP->>PEP: verify signature, expiry, audience
  PEP->>PDP: re-evaluate user + device (continuous verification)
  PEP->>R: forward only if still allowed
```

## Quick start

```bash
git clone https://github.com/Ronyslino/zero-trust-iam.git
cd zero-trust-iam
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export ZT_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")
python app.py                      # http://127.0.0.1:5000
pytest -q
```

API:

```bash
# ask for access (403 deny, 401 step-up, 200 allow + token)
curl -s -X POST localhost:5000/api/token -H 'content-type: application/json' \
  -d '{"user":"anna","device":"LAP-ANNA-01","resource":"erp","action":"read","hour":10}'
# use the token on the protected resource
curl -s localhost:5000/api/res/erp -H "Authorization: Bearer <token>"
# the same token on another resource is refused (audience check)
curl -s localhost:5000/api/res/git -H "Authorization: Bearer <token>"
```

## Try it

1. In the **Access simulator**, Anna opens the ERP from her laptop: **allow**, every check is green, and you get a token.
2. Change the hour to 23: **deny** (business hours only).
3. Pick Giulia → Admin console and set *minutes since MFA* to 40: **step-up** (the console needs MFA within 15 min).
4. Tick **impossible travel**: the risk jumps to 70 and the request is denied whatever the resource.
5. Open **Scenarios** for ten typical cases and **Decision log** to audit every decision.

## Expected results (scenarios)

| Scenario | Decision | Reason |
|---|---|---|
| Finance analyst → ERP, own laptop | allow | all checks passed |
| Same, at 23:00 | deny | outside business hours |
| Developer → ERP | deny | no role grants `erp:read` |
| Developer → git from someone else's unmanaged phone | deny | device not his, not compliant |
| Admin console, MFA 40 min old | step-up | MFA older than 15 min |
| Admin console, fresh MFA | allow | — |
| Sales → CRM on phone, no MFA | step-up | no MFA in session, not enrolled |
| Disabled account → ERP | deny | account disabled |
| Impossible travel to Singapore | deny | risk 70/100 |
| Wiki from Spain on a new device | allow (risk 35) | low-sensitivity resource, MFA fresh |

## Screenshots

| Scenarios | Decision log |
|---|---|
| ![Scenarios](docs/screenshots/scenarios.png) | ![Log](docs/screenshots/decision-log.png) |

## Project structure

```
zt/directory.yaml   users, roles, devices, resources (sample)
zt/pdp.py           policy decision point and risk score
zt/token.py         short-lived HS256 tokens (standard library)
app.py              simulator UI, token API and enforcement point
```

## Limitations

- Device posture and context are declared in the directory or the request; a real deployment reads them from MDM/EDR and the identity provider (Entra ID, Okta, Keycloak).
- The decision log is in memory. Tokens use a shared secret; use asymmetric keys (RS256/ES256) when several services verify them.

## Author

**Ronys Lino Madeira** — AI & cybersecurity engineer, founder of [TOVSEC](https://tovsec.com). MIT licence.
