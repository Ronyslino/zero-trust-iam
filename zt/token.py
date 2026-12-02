"""Minimal HS256 JWT (standard library only) for short-lived, per-resource access tokens."""
from __future__ import annotations
import base64
import hashlib
import hmac
import json
import os
import time

SECRET = os.environ.get("ZT_SECRET", os.urandom(32).hex())   # set ZT_SECRET in production
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
unb64 = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue(sub: str, resource: str, device: str, ttl: int = 300, secret: str = SECRET) -> str:
    now = int(time.time())
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64(json.dumps({"sub": sub, "aud": resource, "dev": device, "iat": now, "exp": now + ttl}).encode())
    sig = b64(hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def verify(token: str, resource: str, secret: str = SECRET) -> dict:
    try:
        head, body, sig = token.split(".")
    except ValueError:
        raise PermissionError("malformed token")
    good = b64(hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, good):
        raise PermissionError("bad signature")
    claims = json.loads(unb64(body))
    if claims["exp"] < time.time():
        raise PermissionError("token expired")
    if claims["aud"] != resource:
        raise PermissionError("token not valid for this resource")
    return claims
