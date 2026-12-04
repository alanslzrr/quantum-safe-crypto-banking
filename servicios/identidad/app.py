"""Servicio de Identidad de QBank · Emisión de tokens JWS/JWT.

Soporta emisión configurable mediante JWS_SIGN_ALG:
- ES256 (ECDSA P-256): línea base clásica (Fase 1).
- ML-DSA-65 (RFC 9964, JWK kty=AKP): Oleada 3 (Fase 5).

Publica en /.well-known/jwks.json las claves públicas activas y de transición
para que los servicios consumidores verifiquen tokens previos y nuevos.
"""

from __future__ import annotations

import base64
import json
import os
import time
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="QBank Identidad", version="0.1.0")

JWS_SIGN_ALG = os.environ.get("JWS_SIGN_ALG", "ES256")
if JWS_SIGN_ALG not in ("ES256", "ML-DSA-65"):
    raise RuntimeError(f"JWS_SIGN_ALG no soportado: {JWS_SIGN_ALG}")

JWS_VERIFY_ALGS = [
    a.strip()
    for a in os.environ.get("JWS_VERIFY_ALGS", JWS_SIGN_ALG).split(",")
    if a.strip()
]

# Clientes autorizados en el laboratorio (clásico y moderno)
DEMO_CLIENTS = {
    "qbank-moderno": "qbank-moderno-secret",
    "qbank-heredado": "qbank-heredado-secret",
}


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_b64u(n: int, length: int = 32) -> str:
    return _b64u(n.to_bytes(length, "big"))


# Claves efímeras en memoria (nunca persistidas en Git)
EC_PRIV = ec.generate_private_key(ec.SECP256R1())
EC_NUMS = EC_PRIV.public_key().public_numbers()
EC_JWK = {
    "kty": "EC",
    "crv": "P-256",
    "alg": "ES256",
    "use": "sig",
    "kid": "id-es256-v1",
    "x": _int_to_b64u(EC_NUMS.x, 32),
    "y": _int_to_b64u(EC_NUMS.y, 32),
}

MLDSA_PRIV = mldsa.MLDSA65PrivateKey.generate()
MLDSA_JWK = {
    "kty": "AKP",
    "alg": "ML-DSA-65",
    "use": "sig",
    "kid": "id-mldsa65-v1",
    "pub": _b64u(MLDSA_PRIV.public_key().public_bytes_raw()),
}


class TokenRequest(BaseModel):
    client_id: str = "qbank-moderno"
    client_secret: str = "qbank-moderno-secret"
    tenant: str = "entidad-a"
    subject: str = "operador-prueba"
    ttl_seconds: int = 3600


def _sign_jws(header: dict[str, Any], payload: dict[str, Any]) -> tuple[str, int]:
    signing_input = (
        f"{_b64u(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64u(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    ).encode("ascii")

    if header["alg"] == "ES256":
        sig_der = EC_PRIV.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(sig_der)
        sig_raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    elif header["alg"] == "ML-DSA-65":
        sig_raw = MLDSA_PRIV.sign(signing_input)
    else:
        raise HTTPException(status_code=500, detail=f"Algoritmo inválido: {header['alg']}")

    token = f"{signing_input.decode('ascii')}.{_b64u(sig_raw)}"
    return token, len(sig_raw)


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "identidad",
        "jws_sign_alg": JWS_SIGN_ALG,
        "jws_verify_algs": JWS_VERIFY_ALGS,
        "active_kid": "id-es256-v1" if JWS_SIGN_ALG == "ES256" else "id-mldsa65-v1",
    }


@app.get("/.well-known/jwks.json")
def jwks() -> dict[str, Any]:
    keys = []
    if "ES256" in JWS_VERIFY_ALGS or JWS_SIGN_ALG == "ES256":
        keys.append(EC_JWK)
    if "ML-DSA-65" in JWS_VERIFY_ALGS or JWS_SIGN_ALG == "ML-DSA-65":
        keys.append(MLDSA_JWK)
    return {
        "active_alg": JWS_SIGN_ALG,
        "verify_algs": JWS_VERIFY_ALGS,
        "keys": keys,
    }


@app.post("/oauth/token")
def issue_token(req: TokenRequest) -> dict[str, Any]:
    expected = DEMO_CLIENTS.get(req.client_id)
    if expected is None or expected != req.client_secret:
        raise HTTPException(status_code=401, detail="Credenciales de cliente inválidas")
    if req.tenant not in ("entidad-a", "entidad-b"):
        raise HTTPException(status_code=400, detail="Entidad inválida")

    now = int(time.time())
    kid = "id-es256-v1" if JWS_SIGN_ALG == "ES256" else "id-mldsa65-v1"
    header = {"alg": JWS_SIGN_ALG, "typ": "JWT", "kid": kid}
    payload = {
        "iss": "https://identidad.qbank.local",
        "sub": req.subject,
        "client_id": req.client_id,
        "aud": f"pagos-{req.tenant}",
        "tenant": req.tenant,
        "iat": now,
        "exp": now + req.ttl_seconds,
    }
    token, sig_bytes = _sign_jws(header, payload)
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": req.ttl_seconds,
        "alg": JWS_SIGN_ALG,
        "kid": kid,
        "signature_bytes": sig_bytes,
        "token_bytes": len(token.encode("ascii")),
    }
