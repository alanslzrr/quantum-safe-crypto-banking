"""Servicio KMS de QBank · Protección de claves de datos (cifrado en sobre).

Soporta rotación, reenvoltura sin recifrado de datos y lectura simultánea de sobres:
- RSA-2048 (OAEP-SHA256): línea base clásica (Fase 1).
- ML-KEM-768 (encapsulación 1.088 B + HKDF-SHA256 + AES-256-GCM): Oleada 4 (Fase 6).
- ML-KEM-1024 (encapsulación 1.568 B + HKDF-SHA256 + AES-256-GCM): ensayo de cripto-agilidad (OE5).

Construcción de seguridad del sobre:
- Datos cifrados simétricamente con DEK efímera de 256 bits (AES-256-GCM, resistente a Grover).
- Vinculación de AAD contextual (registro + key_id + wrap_alg) tanto en la derivación HKDF y
  la envoltura de la DEK como en el cifrado de datos, impidiendo trasplantar un sobre entre
  registros o alterar metadatos de algoritmo/clave.
- Reenvoltura (/api/v1/rewrap): desenvuelve y vuelve a envolver únicamente la DEK de 32 B sin
  modificar ni re-cifrar el bloque AES-256-GCM de datos.
- Limitación documentada de laboratorio: sin HSM físico, las claves privadas KEK residen
  exclusivamente en memoria volátil del proceso (nunca en disco ni en Git).
"""

from __future__ import annotations

import base64
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

app = FastAPI(title="QBank KMS", version="0.2.0")

VALID_ALGS = ("RSA-2048", "ML-KEM-768", "ML-KEM-1024")
ACTIVE_ALG = os.environ.get("KMS_ACTIVE_ALG", "RSA-2048")
if ACTIVE_ALG not in VALID_ALGS:
    raise RuntimeError(f"KMS_ACTIVE_ALG no soportado: {ACTIVE_ALG}")

# Estado del ciclo de vida de la KEK RSA-2048:
# active -> read_only (durante transición ML-KEM) -> custody_disabled (retirada reversible en custodia) -> destroyed (irreversible)
RSA_KEK_STATE = os.environ.get("KMS_RSA_KEK_STATE", "active")

# Material privado efímero en memoria de ejecución (sin persistencia en disco ni HSM físico)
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
    expected_aad: str | None = None
    envelope_version: int = 2


class RewrapRequest(BaseModel):
    envelope: Envelope
    target_alg: str | None = None


class KmsPolicyUpdate(BaseModel):
    active_alg: str | None = None
    rsa_kek_state: str | None = None


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _wrap_aad_bytes(alg: str, key_id: str, record_aad: str, version: int = 2) -> bytes:
    if version <= 1:
        return f"qbank-kms-{alg}-{key_id}".encode("utf-8")
    return f"qbank-kms|v2|{alg}|{key_id}|{record_aad}".encode("utf-8")


def _wrap_dek(dek: bytes, alg: str, record_aad: str) -> dict[str, Any]:
    key_id = ALG_TO_KEY_ID[alg]
    entry = KEYS.get(key_id)
    if entry is None:
        raise HTTPException(status_code=410, detail=f"Clave {key_id} destruida")
    if alg == "RSA-2048" and RSA_KEK_STATE in ("custody_disabled", "destroyed"):
        raise HTTPException(status_code=403, detail=f"KEK RSA-2048 no disponible (estado={RSA_KEK_STATE})")

    wrap_aad = _wrap_aad_bytes(alg, key_id, record_aad, version=2)
    kem_ct_b64: str | None = None
    wrap_nonce_b64: str | None = None
    kem_ct_bytes = 0

    if alg == "RSA-2048":
        wrapped_dek = entry["priv"].public_key().encrypt(
            dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=wrap_aad,
            ),
        )
    else:
        shared_secret, kem_ct = entry["priv"].public_key().encapsulate()
        kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=wrap_aad).derive(shared_secret)
        wrap_nonce = os.urandom(12)
        wrapped_dek = AESGCM(kek).encrypt(wrap_nonce, dek, wrap_aad)
        kem_ct_b64 = _b64e(kem_ct)
        wrap_nonce_b64 = _b64e(wrap_nonce)
        kem_ct_bytes = len(kem_ct)

    return {
        "key_id": key_id,
        "wrap_alg": alg,
        "wrapped_dek_b64": _b64e(wrapped_dek),
        "kem_ct_b64": kem_ct_b64,
        "wrap_nonce_b64": wrap_nonce_b64,
        "envelope_version": 2,
        "sizes": {
            "public_key_bytes": len(entry["pub_bytes"]),
            "wrapped_dek_bytes": len(wrapped_dek),
            "kem_ciphertext_bytes": kem_ct_bytes,
        },
    }


def _unwrap_dek(env: Envelope) -> tuple[bytes, str]:
    entry = KEYS.get(env.key_id)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"Clave desconocida o destruida: {env.key_id}")
    if env.wrap_alg != entry["alg"]:
        raise HTTPException(
            status_code=400,
            detail=f"Discrepancia algoritmo/clave en sobre KMS: wrap_alg={env.wrap_alg}, key_id={env.key_id} ({entry['alg']})",
        )
    if entry["alg"] == "RSA-2048" and RSA_KEK_STATE in ("custody_disabled", "destroyed"):
        raise HTTPException(
            status_code=410,
            detail=f"KEK RSA-2048 retirada ({RSA_KEK_STATE}): no se permite abrir sobres RSA",
        )
    if env.expected_aad is not None and env.expected_aad != env.aad:
        raise HTTPException(
            status_code=403,
            detail=f"Trasplante de sobre KMS rechazado: aad={env.aad} != expected_aad={env.expected_aad}",
        )

    wrapped_dek = _b64d(env.wrapped_dek_b64)
    wrap_aad = _wrap_aad_bytes(entry["alg"], env.key_id, env.aad, version=env.envelope_version)

    try:
        if entry["alg"] == "RSA-2048":
            try:
                dek = entry["priv"].decrypt(
                    wrapped_dek,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=wrap_aad,
                    ),
                )
            except ValueError:
                # Compatibilidad retroactiva con sobres v1 sin label OAEP
                if env.envelope_version <= 1:
                    dek = entry["priv"].decrypt(
                        wrapped_dek,
                        padding.OAEP(
                            mgf=padding.MGF1(algorithm=hashes.SHA256()),
                            algorithm=hashes.SHA256(),
                            label=None,
                        ),
                    )
                else:
                    raise
        else:
            if not env.kem_ct_b64 or not env.wrap_nonce_b64:
                raise HTTPException(status_code=400, detail="Falta kem_ct_b64 o wrap_nonce_b64")
            shared_secret = entry["priv"].decapsulate(_b64d(env.kem_ct_b64))
            kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=wrap_aad).derive(shared_secret)
            dek = AESGCM(kek).decrypt(_b64d(env.wrap_nonce_b64), wrapped_dek, wrap_aad)
    except (InvalidTag, ValueError) as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Fallo de autenticación al desenvolver DEK ({entry['alg']} / {env.key_id}): AAD o sobre alterado",
        ) from exc

    return dek, entry["alg"]


@app.get("/health")
def health() -> dict[str, Any]:
    readable = [
        kid
        for kid, meta in KEYS.items()
        if not (meta["alg"] == "RSA-2048" and RSA_KEK_STATE in ("custody_disabled", "destroyed"))
    ]
    return {
        "status": "ok",
        "service": "kms",
        "active_alg": ACTIVE_ALG,
        "active_key_id": ALG_TO_KEY_ID[ACTIVE_ALG],
        "rsa_kek_state": RSA_KEK_STATE,
        "readable_key_ids": readable,
        "key_protection_note": "Entorno experimental sin HSM: KEK privadas únicamente en memoria volátil del proceso.",
    }


@app.post("/admin/politica")
def update_policy(upd: KmsPolicyUpdate, request: Request) -> dict[str, Any]:
    global ACTIVE_ALG, RSA_KEK_STATE
    if request.headers.get("x-client-dn") or (request.client and request.client.host not in ("127.0.0.1", "::1")):
        raise HTTPException(status_code=403, detail="Solo administración local")
    if upd.rsa_kek_state is not None:
        if upd.rsa_kek_state not in ("active", "read_only", "custody_disabled", "destroyed"):
            raise HTTPException(status_code=400, detail="rsa_kek_state inválido")
        if upd.rsa_kek_state == "destroyed":
            KEYS.pop("kek-rsa2048-v1", None)
        RSA_KEK_STATE = upd.rsa_kek_state
    if upd.active_alg is not None:
        if upd.active_alg not in VALID_ALGS:
            raise HTTPException(status_code=400, detail=f"Algoritmo KMS no soportado: {upd.active_alg}")
        if upd.active_alg == "RSA-2048" and RSA_KEK_STATE in ("custody_disabled", "destroyed"):
            raise HTTPException(status_code=409, detail="No se puede activar RSA-2048 con KEK retirada/destruida")
        ACTIVE_ALG = upd.active_alg
    return health()


@app.get("/api/v1/keys/public")
def public_keys() -> dict[str, Any]:
    return {
        "active_alg": ACTIVE_ALG,
        "active_key_id": ALG_TO_KEY_ID[ACTIVE_ALG],
        "rsa_kek_state": RSA_KEK_STATE,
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

    # 2. Envoltura de la DEK con AAD contextual (algoritmo + key_id + registro)
    wrapped = _wrap_dek(dek, ACTIVE_ALG, req.aad)
    wrapped["sizes"]["ciphertext_bytes"] = len(ciphertext)

    return {
        "key_id": wrapped["key_id"],
        "wrap_alg": wrapped["wrap_alg"],
        "envelope_version": wrapped["envelope_version"],
        "wrapped_dek_b64": wrapped["wrapped_dek_b64"],
        "kem_ct_b64": wrapped["kem_ct_b64"],
        "wrap_nonce_b64": wrapped["wrap_nonce_b64"],
        "data_nonce_b64": _b64e(data_nonce),
        "ciphertext_b64": _b64e(ciphertext),
        "aad": req.aad,
        "sizes": wrapped["sizes"],
    }


@app.post("/api/v1/rewrap")
def rewrap(req: RewrapRequest) -> dict[str, Any]:
    """Vuelve a envolver únicamente la DEK (32 B) con el algoritmo destino sin recifrar ni
    tocar el bloque AES-256-GCM de datos (data_nonce_b64 y ciphertext_b64 permanecen idénticos)."""
    target_alg = req.target_alg or ACTIVE_ALG
    if target_alg not in VALID_ALGS:
        raise HTTPException(status_code=400, detail=f"target_alg inválido: {target_alg}")

    dek, prev_alg = _unwrap_dek(req.envelope)
    wrapped = _wrap_dek(dek, target_alg, req.envelope.aad)
    wrapped["sizes"]["ciphertext_bytes"] = len(_b64d(req.envelope.ciphertext_b64))

    return {
        "key_id": wrapped["key_id"],
        "wrap_alg": wrapped["wrap_alg"],
        "envelope_version": wrapped["envelope_version"],
        "wrapped_dek_b64": wrapped["wrapped_dek_b64"],
        "kem_ct_b64": wrapped["kem_ct_b64"],
        "wrap_nonce_b64": wrapped["wrap_nonce_b64"],
        "data_nonce_b64": req.envelope.data_nonce_b64,
        "ciphertext_b64": req.envelope.ciphertext_b64,
        "aad": req.envelope.aad,
        "sizes": wrapped["sizes"],
        "previous_wrap_alg": prev_alg,
        "rewrapped_without_reencrypting_data": True,
    }


@app.post("/api/v1/decrypt")
def decrypt(env: Envelope) -> dict[str, Any]:
    dek, alg = _unwrap_dek(env)
    try:
        plaintext = AESGCM(dek).decrypt(
            _b64d(env.data_nonce_b64),
            _b64d(env.ciphertext_b64),
            env.aad.encode("utf-8"),
        )
    except InvalidTag as exc:
        raise HTTPException(
            status_code=400,
            detail="Fallo de autenticación al descifrar datos AES-256-GCM (AAD o ciphertext alterado)",
        ) from exc

    return {
        "plaintext_b64": _b64e(plaintext),
        "key_id": env.key_id,
        "wrap_alg": alg,
    }
