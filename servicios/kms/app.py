"""Servicio KMS de QBank · Protección de claves de datos (cifrado en sobre).

Soporta rotación y lectura simultánea de sobres cifrados con:
- RSA-2048 (OAEP-SHA256): línea base clásica (Fase 1).
- ML-KEM-768 (HKDF-SHA256 + AES-256-GCM): Oleada 4 (Fase 6).
- ML-KEM-1024 (HKDF-SHA256 + AES-256-GCM): ensayo de cripto-agilidad (OE5).

El algoritmo activo de escritura se selecciona mediante KMS_ACTIVE_ALG sin
modificar lógica de negocio. Todos los sobres previos siguen siendo legibles.
"""

from __future__ import annotations

import base64
import os
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="QBank KMS", version="0.1.0")

VALID_ALGS = ("RSA-2048", "ML-KEM-768", "ML-KEM-1024")
ACTIVE_ALG = os.environ.get("KMS_ACTIVE_ALG", "RSA-2048")
if ACTIVE_ALG not in VALID_ALGS:
    raise RuntimeError(f"KMS_ACTIVE_ALG no soportado: {ACTIVE_ALG}")

# Material privado efímero en memoria de ejecución (nunca persistido en Git)
KEYS: dict[str, dict[str, Any]] = {}


def _init_keys() -> None:
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub_der = rsa_priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    KEYS["kek-rsa2048-v1"] = {
        "alg": "RSA-2048",
        "priv": rsa_priv,
        "pub_bytes": rsa_pub_der,
    }

    kem768_priv = mlkem.MLKEM768PrivateKey.generate()
    KEYS["kek-mlkem768-v1"] = {
        "alg": "ML-KEM-768",
        "priv": kem768_priv,
        "pub_bytes": kem768_priv.public_key().public_bytes_raw(),
    }

    kem1024_priv = mlkem.MLKEM1024PrivateKey.generate()
    KEYS["kek-mlkem1024-v1"] = {
        "alg": "ML-KEM-1024",
        "priv": kem1024_priv,
        "pub_bytes": kem1024_priv.public_key().public_bytes_raw(),
    }


_init_keys()

ALG_TO_KEY_ID = {
    "RSA-2048": "kek-rsa2048-v1",
    "ML-KEM-768": "kek-mlkem768-v1",
    "ML-KEM-1024": "kek-mlkem1024-v1",
}


class EncryptRequest(BaseModel):
    plaintext_b64: str
    aad: str = "qbank-data"


class Envelope(BaseModel):
    key_id: str
    wrap_alg: str
    wrapped_dek_b64: str
    kem_ct_b64: str | None = None
    wrap_nonce_b64: str | None = None
    data_nonce_b64: str
    ciphertext_b64: str
    aad: str = "qbank-data"


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "kms",
        "active_alg": ACTIVE_ALG,
        "active_key_id": ALG_TO_KEY_ID[ACTIVE_ALG],
        "readable_key_ids": list(KEYS.keys()),
    }


@app.get("/api/v1/keys/public")
def public_keys() -> dict[str, Any]:
    return {
        "active_alg": ACTIVE_ALG,
        "active_key_id": ALG_TO_KEY_ID[ACTIVE_ALG],
        "keys": {
            kid: {
                "alg": meta["alg"],
                "public_key_bytes": len(meta["pub_bytes"]),
                "public_key_b64": _b64e(meta["pub_bytes"]),
            }
            for kid, meta in KEYS.items()
        },
    }


@app.post("/api/v1/encrypt")
def encrypt(req: EncryptRequest) -> dict[str, Any]:
    plaintext = _b64d(req.plaintext_b64)
    aad_bytes = req.aad.encode("utf-8")

    # 1. Cifrado simétrico de datos con DEK efímera AES-256-GCM
    dek = os.urandom(32)
    data_nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(data_nonce, plaintext, aad_bytes)

    # 2. Envoltura de la DEK según KMS_ACTIVE_ALG
    key_id = ALG_TO_KEY_ID[ACTIVE_ALG]
    entry = KEYS[key_id]
    kem_ct_b64: str | None = None
    wrap_nonce_b64: str | None = None
    kem_ct_bytes = 0

    if ACTIVE_ALG == "RSA-2048":
        wrapped_dek = entry["priv"].public_key().encrypt(
            dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    else:
        shared_secret, kem_ct = entry["priv"].public_key().encapsulate()
        info = f"qbank-kms-{ACTIVE_ALG}-{key_id}".encode("ascii")
        kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_secret)
        wrap_nonce = os.urandom(12)
        wrapped_dek = AESGCM(kek).encrypt(wrap_nonce, dek, info)
        kem_ct_b64 = _b64e(kem_ct)
        wrap_nonce_b64 = _b64e(wrap_nonce)
        kem_ct_bytes = len(kem_ct)

    return {
        "key_id": key_id,
        "wrap_alg": ACTIVE_ALG,
        "wrapped_dek_b64": _b64e(wrapped_dek),
        "kem_ct_b64": kem_ct_b64,
        "wrap_nonce_b64": wrap_nonce_b64,
        "data_nonce_b64": _b64e(data_nonce),
        "ciphertext_b64": _b64e(ciphertext),
        "aad": req.aad,
        "sizes": {
            "public_key_bytes": len(entry["pub_bytes"]),
            "wrapped_dek_bytes": len(wrapped_dek),
            "kem_ciphertext_bytes": kem_ct_bytes,
            "ciphertext_bytes": len(ciphertext),
        },
    }


@app.post("/api/v1/decrypt")
def decrypt(env: Envelope) -> dict[str, Any]:
    entry = KEYS.get(env.key_id)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"Clave desconocida: {env.key_id}")

    wrapped_dek = _b64d(env.wrapped_dek_b64)
    if entry["alg"] == "RSA-2048":
        dek = entry["priv"].decrypt(
            wrapped_dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    else:
        if not env.kem_ct_b64 or not env.wrap_nonce_b64:
            raise HTTPException(status_code=400, detail="Falta kem_ct_b64 o wrap_nonce_b64")
        shared_secret = entry["priv"].decapsulate(_b64d(env.kem_ct_b64))
        info = f"qbank-kms-{entry['alg']}-{env.key_id}".encode("ascii")
        kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_secret)
        dek = AESGCM(kek).decrypt(_b64d(env.wrap_nonce_b64), wrapped_dek, info)

    plaintext = AESGCM(dek).decrypt(
        _b64d(env.data_nonce_b64),
        _b64d(env.ciphertext_b64),
        env.aad.encode("utf-8"),
    )
    return {
        "plaintext_b64": _b64e(plaintext),
        "key_id": env.key_id,
        "wrap_alg": entry["alg"],
    }
