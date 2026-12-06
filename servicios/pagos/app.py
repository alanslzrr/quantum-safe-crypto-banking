"""Servicio de Pagos y Banca de Entidad de QBank (entidad-a / entidad-b).

Expone los cinco flujos bancarios a través de la pasarela nginx de la entidad:
1. Alta de cliente (Fineract + custodia cifrada de PII vía KMS).
2. Consulta de saldo (verificación JWS + lectura Fineract + descifrado KMS).
3. Transferencia interna (verificación JWS + asiento en Fineract).
4. Transferencia interbancaria ISO 20022 pacs.008 firmada (ECDSA P-256 -> ML-DSA-65).
5. Liquidación por lotes CMS (RSA-2048 -> ML-DSA-65 -> SLH-DSA) idempotente en Fineract.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import subprocess
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

ENTITY_ID = os.environ.get("ENTITY_ID", "entidad-a")
PEER_ENTITY_ID = os.environ.get("PEER_ENTITY_ID", "entidad-b")
PEER_SERVICE = os.environ.get("PEER_SERVICE", "pagos-b")
FINERACT_TENANT_ID = os.environ.get("FINERACT_TENANT_ID", "entidad_a")
FINERACT_BASE = os.environ.get("FINERACT_BASE", "http://fineract:8080/fineract-provider/api/v1")
FINERACT_USER = os.environ.get("FINERACT_USER", "mifos")
FINERACT_PASS = os.environ.get("FINERACT_PASS", "password")
EGRESS_BASE = os.environ.get("EGRESS_BASE", "http://127.0.0.1:9080/to")
DB_PATH = os.environ.get("PAGOS_DB", f"/tmp/pagos-{ENTITY_ID}.db")

PACS_SIGN_ALG = os.environ.get("PACS_SIGN_ALG", "ES256")
PACS_VERIFY_ALGS = [
    a.strip()
    for a in os.environ.get("PACS_VERIFY_ALGS", "ES256,ML-DSA-65").split(",")
    if a.strip()
]
JWS_VERIFY_ALGS = [
    a.strip()
    for a in os.environ.get("JWS_VERIFY_ALGS", "ES256,ML-DSA-65").split(",")
    if a.strip()
]
CMS_VERIFY_ALGS = [
    a.strip()
    for a in os.environ.get("CMS_VERIFY_ALGS", "RSA-2048,ML-DSA-65,SLH-DSA-SHA2-128f").split(",")
    if a.strip()
]
OPENSSL_BIN = "/opt/openssl/bin/openssl"
CMS_PKI_DIR = Path(os.environ.get("CMS_PKI_DIR", "/pki/cms"))

# Política anti-rebaja por emisor (en cuanto un emisor migra a ML-DSA-65, se rechaza ES256 de ese emisor)
PACS_ISSUER_POLICY: dict[str, list[str]] = {}
_JWKS_META: dict[str, Any] = {}
_JWKS_LAST_FETCH: float = 0.0

app = FastAPI(title=f"QBank Pagos ({ENTITY_ID})", version="0.2.0")

# Claves de firma pacs.008 propias de la entidad (efímeras en memoria, nunca en Git)
def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


EC_PACS_PRIV = ec.generate_private_key(ec.SECP256R1())
EC_PACS_NUMS = EC_PACS_PRIV.public_key().public_numbers()
MLDSA_PACS_PRIV = mldsa.MLDSA65PrivateKey.generate()

PACS_PUBLIC_KEYS = {
    f"{ENTITY_ID}-es256-v1": {
        "kid": f"{ENTITY_ID}-es256-v1",
        "alg": "ES256",
        "kty": "EC",
        "crv": "P-256",
        "x": _b64u(EC_PACS_NUMS.x.to_bytes(32, "big")),
        "y": _b64u(EC_PACS_NUMS.y.to_bytes(32, "big")),
    },
    f"{ENTITY_ID}-mldsa65-v1": {
        "kid": f"{ENTITY_ID}-mldsa65-v1",
        "alg": "ML-DSA-65",
        "kty": "AKP",
        "pub": _b64u(MLDSA_PACS_PRIV.public_key().public_bytes_raw()),
    },
}

_JWKS_CACHE: dict[str, dict[str, Any]] = {}
_PEER_KEYS_CACHE: dict[str, dict[str, Any]] = {}
_SAVINGS_PRODUCT_ID: int | None = None


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db() -> None:
    with _db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS clientes_pii (
                account_id INTEGER PRIMARY KEY,
                client_id INTEGER NOT NULL,
                envelope_json TEXT NOT NULL,
                wrap_alg TEXT NOT NULL DEFAULT 'RSA-2048',
                version INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ordenes_auditoria (
                end_to_end_id TEXT PRIMARY KEY,
                direction TEXT NOT NULL,
                pacs_sig_alg TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                wrap_alg TEXT NOT NULL DEFAULT 'RSA-2048',
                version INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS lotes_liquidados (
                batch_id TEXT PRIMARY KEY,
                cms_alg TEXT NOT NULL,
                net_position TEXT NOT NULL,
                movements_count INTEGER NOT NULL,
                settled_at INTEGER NOT NULL
            )
            """
        )
        # Migración segura de columnas en bases ya existentes
        for tbl in ("clientes_pii", "ordenes_auditoria"):
            cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
            if "wrap_alg" not in cols:
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN wrap_alg TEXT NOT NULL DEFAULT 'RSA-2048'")
            if "version" not in cols:
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN version INTEGER NOT NULL DEFAULT 1")


_init_db()


def _fineract_headers() -> dict[str, str]:
    token = base64.b64encode(f"{FINERACT_USER}:{FINERACT_PASS}".encode()).decode("ascii")
    return {
        "Authorization": f"Basic {token}",
        "Fineract-Platform-TenantId": FINERACT_TENANT_ID,
        "Content-Type": "application/json",
    }


def _today_fineract() -> str:
    return datetime.now(timezone.utc).strftime("%d %B %Y")


async def _get_savings_product_id(client: httpx.AsyncClient) -> int:
    global _SAVINGS_PRODUCT_ID
    if _SAVINGS_PRODUCT_ID is not None:
        return _SAVINGS_PRODUCT_ID
    r = await client.get(f"{FINERACT_BASE}/savingsproducts", headers=_fineract_headers())
    r.raise_for_status()
    for p in r.json():
        if p.get("shortName") == "CCEU":
            _SAVINGS_PRODUCT_ID = int(p["id"])
            return _SAVINGS_PRODUCT_ID
    raise HTTPException(status_code=503, detail="Producto CCEU no inicializado en Fineract")


def _verify_jwk_signature(jwk: dict[str, Any], signing_input: bytes, sig_raw: bytes) -> None:
    alg = jwk["alg"]
    if alg == "ES256":
        if len(sig_raw) != 64:
            raise InvalidSignature("Longitud ES256 inválida")
        x = int.from_bytes(_b64u_dec(jwk["x"]), "big")
        y = int.from_bytes(_b64u_dec(jwk["y"]), "big")
        pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        r_int = int.from_bytes(sig_raw[:32], "big")
        s_int = int.from_bytes(sig_raw[32:], "big")
        pub.verify(utils.encode_dss_signature(r_int, s_int), signing_input, ec.ECDSA(hashes.SHA256()))
    elif alg == "ML-DSA-65":
        pub = mldsa.MLDSA65PublicKey.from_public_bytes(_b64u_dec(jwk["pub"]))
        pub.verify(sig_raw, signing_input)
    else:
        raise InvalidSignature(f"Algoritmo no soportado: {alg}")


async def _load_jwks(force: bool = False) -> dict[str, dict[str, Any]]:
    global _JWKS_CACHE, _JWKS_META, _JWKS_LAST_FETCH
    now_f = time.time()
    if _JWKS_CACHE and not force and (now_f - _JWKS_LAST_FETCH) < 2.0:
        return _JWKS_CACHE
    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.get(f"{EGRESS_BASE}/identidad/.well-known/jwks.json")
        r.raise_for_status()
        data = r.json()
    _JWKS_CACHE = {k["kid"]: k for k in data.get("keys", [])}
    _JWKS_META = {
        "active_alg": data.get("active_alg"),
        "verify_algs": data.get("verify_algs", []),
        "cutover_ts": data.get("cutover_ts"),
    }
    _JWKS_LAST_FETCH = now_f
    return _JWKS_CACHE


async def verify_bearer_token(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Falta cabecera Authorization Bearer")
    token = authorization.split(" ", 1)[1].strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Formato JWS inválido")
    try:
        header = json.loads(_b64u_dec(parts[0]).decode("utf-8"))
        payload = json.loads(_b64u_dec(parts[1]).decode("utf-8"))
        sig_raw = _b64u_dec(parts[2])
    except Exception as exc:
        raise HTTPException(status_code=401, detail=f"Token malformado: {exc}") from exc

    alg = header.get("alg")
    kid = header.get("kid")
    if alg not in JWS_VERIFY_ALGS:
        raise HTTPException(status_code=401, detail=f"Algoritmo JWS no permitido: {alg}")

    keys = await _load_jwks()
    jwk = keys.get(kid)
    if jwk is None:
        keys = await _load_jwks(force=True)
        jwk = keys.get(kid)
    # Vinculación estricta kid/alg (impide confusión de algoritmos)
    if jwk is None or jwk.get("alg") != alg:
        raise HTTPException(status_code=401, detail=f"Par kid/alg JWS inválido o desconocido: kid={kid}, alg={alg}")

    # Anti-rebaja por emisor en JWS: tras la hora de corte (cutover_ts) a ML-DSA-65,
    # los tokens ES256 emitidos ANTES siguen válidos hasta expirar su TTL, pero se rechaza
    # cualquier token ES256 con iat >= cutover_ts.
    cutover_ts = _JWKS_META.get("cutover_ts")
    if cutover_ts is not None and alg == "ES256" and int(payload.get("iat", 0)) >= int(cutover_ts):
        raise HTTPException(
            status_code=401,
            detail="Rebaja JWS rechazada: emisor migrado a ML-DSA-65 (iat >= cutover_ts)",
        )

    try:
        _verify_jwk_signature(jwk, f"{parts[0]}.{parts[1]}".encode("ascii"), sig_raw)
    except InvalidSignature as exc:
        raise HTTPException(status_code=401, detail="Firma JWS inválida") from exc

    now = int(time.time())
    if payload.get("exp", 0) < now:
        raise HTTPException(status_code=401, detail="Token caducado")
    if payload.get("tenant") != ENTITY_ID:
        raise HTTPException(status_code=403, detail="Token emitido para otra entidad")

    return {"header": header, "payload": payload}


async def _kms_encrypt(data: dict[str, Any], aad: str) -> dict[str, Any]:
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.post(
            f"{EGRESS_BASE}/kms/api/v1/encrypt",
            json={"plaintext_b64": base64.b64encode(raw).decode("ascii"), "aad": aad},
        )
        r.raise_for_status()
        return r.json()


async def _kms_decrypt(envelope: dict[str, Any], expected_aad: str | None = None) -> dict[str, Any]:
    payload = dict(envelope)
    if expected_aad is not None:
        payload["expected_aad"] = expected_aad
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.post(f"{EGRESS_BASE}/kms/api/v1/decrypt", json=payload)
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=f"KMS decrypt rechazado: {r.text}")
        plain = base64.b64decode(r.json()["plaintext_b64"]).decode("utf-8")
        return json.loads(plain)


async def _kms_rewrap(envelope: dict[str, Any], target_alg: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.post(
            f"{EGRESS_BASE}/kms/api/v1/rewrap",
            json={"envelope": envelope, "target_alg": target_alg},
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=f"KMS rewrap rechazado: {r.text}")
        return r.json()


def _sign_pacs008(xml_bytes: bytes) -> tuple[str, str, bytes]:
    if PACS_SIGN_ALG == "ES256":
        sig_der = EC_PACS_PRIV.sign(xml_bytes, ec.ECDSA(hashes.SHA256()))
        r_int, s_int = utils.decode_dss_signature(sig_der)
        sig_raw = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")
        return f"{ENTITY_ID}-es256-v1", "ES256", sig_raw
    if PACS_SIGN_ALG == "ML-DSA-65":
        sig_raw = MLDSA_PACS_PRIV.sign(xml_bytes)
        return f"{ENTITY_ID}-mldsa65-v1", "ML-DSA-65", sig_raw
    raise HTTPException(status_code=500, detail=f"PACS_SIGN_ALG no soportado: {PACS_SIGN_ALG}")


def _build_pacs008_xml(
    end_to_end_id: str,
    source_account_id: int,
    target_account_id: int,
    amount: Decimal,
    currency: str,
) -> bytes:
    root = ET.Element("Document", xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08")
    fi = ET.SubElement(root, "FIToFICstmrCdtTrf")
    hdr = ET.SubElement(fi, "GrpHdr")
    ET.SubElement(hdr, "MsgId").text = f"MSG-{end_to_end_id}"
    ET.SubElement(hdr, "CreDtTm").text = datetime.now(timezone.utc).isoformat()
    ET.SubElement(hdr, "NbOfTxs").text = "1"
    tx = ET.SubElement(fi, "CdtTrfTxInf")
    pmt = ET.SubElement(tx, "PmtId")
    ET.SubElement(pmt, "EndToEndId").text = end_to_end_id
    amt_el = ET.SubElement(tx, "IntrBkSttlmAmt", Ccy=currency)
    amt_el.text = str(amount.quantize(Decimal("0.01")))
    ET.SubElement(tx, "DbtrAgt").text = ENTITY_ID
    ET.SubElement(tx, "DbtrAcct").text = str(source_account_id)
    ET.SubElement(tx, "CdtrAgt").text = PEER_ENTITY_ID
    ET.SubElement(tx, "CdtrAcct").text = str(target_account_id)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _verify_cms_batch(cms_der: bytes, cms_alg: str) -> dict[str, Any]:
    if cms_alg not in CMS_VERIFY_ALGS:
        raise HTTPException(status_code=400, detail=f"Algoritmo CMS no permitido: {cms_alg}")
    slug = cms_alg.lower()
    ca_crt = CMS_PKI_DIR / f"ca-{slug}.crt"
    if not ca_crt.exists():
        raise HTTPException(status_code=500, detail=f"CA CMS no encontrada: {ca_crt}")
    with tempfile.TemporaryDirectory(prefix="qbank-cms-ver-") as tmp:
        in_f = Path(tmp) / "batch.p7s"
        out_f = Path(tmp) / "batch.json"
        in_f.write_bytes(cms_der)
        res = subprocess.run(
            [
                OPENSSL_BIN,
                "cms",
                "-verify",
                "-inform",
                "DER",
                "-in",
                str(in_f),
                "-CAfile",
                str(ca_crt),
                "-purpose",
                "any",
                "-out",
                str(out_f),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if res.returncode != 0:
            raise HTTPException(
                status_code=400,
                detail=f"Firma CMS inválida ({cms_alg}): {res.stderr.decode(errors='replace')}",
            )
        return json.loads(out_f.read_text(encoding="utf-8"))


class CreateClientRequest(BaseModel):
    firstname: str
    lastname: str
    dni: str
    initial_deposit: str = "1000.00"


class InternalTransferRequest(BaseModel):
    from_account_id: int
    to_account_id: int
    amount: str
    description: str = "Transferencia interna QBank"


class InterbankTransferRequest(BaseModel):
    from_account_id: int
    to_account_id: int
    amount: str
    currency: str = "EUR"
    end_to_end_id: str | None = None


class IncomingPacs008(BaseModel):
    end_to_end_id: str
    source_entity: str
    kid: str
    alg: str
    xml_b64: str
    signature_b64: str


class SettlementBatchRequest(BaseModel):
    batch_id: str
    cms_alg: str
    cms_der_b64: str


class PagosPolicyUpdate(BaseModel):
    pacs_sign_alg: str | None = None
    pacs_verify_algs: list[str] | None = None
    pacs_issuer_policy: dict[str, list[str]] | None = None
    jws_verify_algs: list[str] | None = None
    cms_verify_algs: list[str] | None = None
    flush_jwks_cache: bool = False


class SamplePacsRequest(BaseModel):
    end_to_end_id: str
    from_account_id: int = 1
    to_account_id: int = 1
    amount: str = "5.00"
    alg: str = "ML-DSA-65"
    tamper_xml: bool = False


class RewrapBatchRequest(BaseModel):
    target_alg: str = "ML-KEM-768"
    batch_limit: int = 100
    simulate_cas_conflict_once: bool = False


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": f"pagos-{ENTITY_ID}",
        "entity_id": ENTITY_ID,
        "fineract_tenant": FINERACT_TENANT_ID,
        "pacs_sign_alg": PACS_SIGN_ALG,
        "pacs_verify_algs": PACS_VERIFY_ALGS,
        "pacs_issuer_policy": PACS_ISSUER_POLICY,
        "jws_verify_algs": JWS_VERIFY_ALGS,
        "cms_verify_algs": CMS_VERIFY_ALGS,
    }


@app.post("/admin/politica")
def update_policy(upd: PagosPolicyUpdate, request: Request) -> dict[str, Any]:
    global PACS_SIGN_ALG, PACS_VERIFY_ALGS, PACS_ISSUER_POLICY, JWS_VERIFY_ALGS, CMS_VERIFY_ALGS, _JWKS_LAST_FETCH
    if request.headers.get("x-client-dn") or (request.client and request.client.host not in ("127.0.0.1", "::1")):
        raise HTTPException(status_code=403, detail="Solo administración local")
    if upd.pacs_sign_alg is not None:
        if upd.pacs_sign_alg not in ("ES256", "ML-DSA-65"):
            raise HTTPException(status_code=400, detail="PACS_SIGN_ALG inválido")
        PACS_SIGN_ALG = upd.pacs_sign_alg
    if upd.pacs_verify_algs is not None:
        PACS_VERIFY_ALGS = list(upd.pacs_verify_algs)
    if upd.pacs_issuer_policy is not None:
        PACS_ISSUER_POLICY = dict(upd.pacs_issuer_policy)
    if upd.jws_verify_algs is not None:
        JWS_VERIFY_ALGS = list(upd.jws_verify_algs)
    if upd.cms_verify_algs is not None:
        CMS_VERIFY_ALGS = list(upd.cms_verify_algs)
    if upd.flush_jwks_cache:
        _JWKS_LAST_FETCH = 0.0
    return health()


@app.post("/admin/firmar-pacs-muestra")
def sign_sample_pacs(req: SamplePacsRequest, request: Request) -> dict[str, Any]:
    """Solo administración local: firma una muestra pacs.008 con las claves vivas en memoria para pruebas de rebaja/manipulación."""
    if request.headers.get("x-client-dn") or (request.client and request.client.host not in ("127.0.0.1", "::1")):
        raise HTTPException(status_code=403, detail="Solo administración local")
    xml_bytes = _build_pacs008_xml(
        req.end_to_end_id, req.from_account_id, req.to_account_id, Decimal(req.amount), "EUR"
    )
    if req.alg == "ES256":
        sig_der = EC_PACS_PRIV.sign(xml_bytes, ec.ECDSA(hashes.SHA256()))
        r_int, s_int = utils.decode_dss_signature(sig_der)
        sig_raw = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")
        kid = f"{ENTITY_ID}-es256-v1"
    elif req.alg == "ML-DSA-65":
        sig_raw = MLDSA_PACS_PRIV.sign(xml_bytes)
        kid = f"{ENTITY_ID}-mldsa65-v1"
    else:
        raise HTTPException(status_code=400, detail="Algoritmo inválido")
    out_xml = xml_bytes.replace(req.amount.encode("ascii"), b"9.99", 1) if req.tamper_xml else xml_bytes
    return {
        "end_to_end_id": req.end_to_end_id,
        "source_entity": ENTITY_ID,
        "kid": kid,
        "alg": req.alg,
        "xml_b64": base64.b64encode(out_xml).decode("ascii"),
        "signature_b64": base64.b64encode(sig_raw).decode("ascii"),
    }


@app.get("/admin/inventario-sobres")
def envelope_inventory(request: Request) -> dict[str, Any]:
    if request.headers.get("x-client-dn") or (request.client and request.client.host not in ("127.0.0.1", "::1")):
        raise HTTPException(status_code=403, detail="Solo administración local")
    summary: dict[str, Any] = {"entity_id": ENTITY_ID, "tables": {}, "total_by_alg": {}, "total_bytes": 0}
    with _db() as conn:
        for tbl in ("clientes_pii", "ordenes_auditoria"):
            rows = conn.execute(f"SELECT wrap_alg, LENGTH(envelope_json) AS sz FROM {tbl}").fetchall()
            counts: dict[str, int] = {}
            tbl_bytes = 0
            for r in rows:
                alg = r["wrap_alg"]
                counts[alg] = counts.get(alg, 0) + 1
                summary["total_by_alg"][alg] = summary["total_by_alg"].get(alg, 0) + 1
                tbl_bytes += int(r["sz"] or 0)
            summary["tables"][tbl] = {"counts": counts, "total_rows": len(rows), "total_bytes": tbl_bytes}
            summary["total_bytes"] += tbl_bytes
    return summary


@app.post("/admin/revolver-sobres")
async def rewrap_envelopes_cas(req: RewrapBatchRequest, request: Request) -> dict[str, Any]:
    """Reenvuelve por lotes sobres KMS antiguos mediante CAS (WHERE pk=? AND version=?),
    idempotente, reanudable y sin modificar el bloque AES-256-GCM de datos."""
    import statistics

    if request.headers.get("x-client-dn") or (request.client and request.client.host not in ("127.0.0.1", "::1")):
        raise HTTPException(status_code=403, detail="Solo administración local")

    rewrapped = 0
    cas_conflicts = 0
    cas_retries_ok = 0
    ciphertext_unchanged = 0
    bytes_before_list: list[int] = []
    bytes_after_list: list[int] = []
    latencies_ms: list[float] = []
    simulated_used = False

    tables = (("clientes_pii", "account_id"), ("ordenes_auditoria", "end_to_end_id"))
    remaining_budget = req.batch_limit

    for tbl, pk_col in tables:
        if remaining_budget <= 0:
            break
        with _db() as conn:
            candidates = conn.execute(
                f"SELECT {pk_col} AS pk FROM {tbl} WHERE wrap_alg != ? LIMIT ?",
                (req.target_alg, remaining_budget),
            ).fetchall()

        for cand in candidates:
            pk_val = cand["pk"]
            remaining_budget -= 1
            for attempt in range(3):
                t0 = time.perf_counter()
                with _db() as conn:
                    row = conn.execute(
                        f"SELECT envelope_json, wrap_alg, version FROM {tbl} WHERE {pk_col} = ?",
                        (pk_val,),
                    ).fetchone()
                if row is None or row["wrap_alg"] == req.target_alg:
                    break
                old_json = row["envelope_json"]
                old_ver = int(row["version"])
                old_env = json.loads(old_json)

                new_env_resp = await _kms_rewrap(old_env, req.target_alg)
                # Verificar que AES-256-GCM (ciphertext_b64 + data_nonce_b64) no fue tocado
                assert new_env_resp["ciphertext_b64"] == old_env["ciphertext_b64"]
                assert new_env_resp["data_nonce_b64"] == old_env["data_nonce_b64"]
                # Guardar el sobre limpio (sin metadatos transitorios de respuesta)
                stored_env = {
                    k: new_env_resp[k]
                    for k in (
                        "key_id", "wrap_alg", "envelope_version", "wrapped_dek_b64",
                        "kem_ct_b64", "wrap_nonce_b64", "data_nonce_b64", "ciphertext_b64", "aad", "sizes",
                    )
                    if k in new_env_resp
                }
                new_json = json.dumps(stored_env)

                # Simulación determinista de carrera concurrente (solo si se pide explícitamente en prueba)
                if req.simulate_cas_conflict_once and not simulated_used and attempt == 0:
                    simulated_used = True
                    with _db() as conn:
                        conn.execute(
                            f"UPDATE {tbl} SET version = version + 1 WHERE {pk_col} = ? AND version = ?",
                            (pk_val, old_ver),
                        )

                # Control de concurrencia optimista (Compare-And-Swap)
                with _db() as conn:
                    cur = conn.execute(
                        f"UPDATE {tbl} SET envelope_json = ?, wrap_alg = ?, version = version + 1 WHERE {pk_col} = ? AND version = ?",
                        (new_json, req.target_alg, pk_val, old_ver),
                    )
                    updated = cur.rowcount

                if updated == 1:
                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                    bytes_before_list.append(len(old_json.encode("utf-8")))
                    bytes_after_list.append(len(new_json.encode("utf-8")))
                    rewrapped += 1
                    ciphertext_unchanged += 1
                    if attempt > 0:
                        cas_retries_ok += 1
                    break
                cas_conflicts += 1

    inv = envelope_inventory(request)
    s_lat = sorted(latencies_ms)
    p95 = s_lat[int((len(s_lat) - 1) * 0.95)] if s_lat else 0.0
    return {
        "entity_id": ENTITY_ID,
        "target_alg": req.target_alg,
        "rewrapped": rewrapped,
        "ciphertext_unchanged_verified": ciphertext_unchanged,
        "cas_conflicts": cas_conflicts,
        "cas_retries_ok": cas_retries_ok,
        "bytes_before_total": sum(bytes_before_list),
        "bytes_after_total": sum(bytes_after_list),
        "bytes_avg_before": round(statistics.mean(bytes_before_list), 1) if bytes_before_list else 0.0,
        "bytes_avg_after": round(statistics.mean(bytes_after_list), 1) if bytes_after_list else 0.0,
        "rewrap_ms_median": round(statistics.median(latencies_ms), 2) if latencies_ms else 0.0,
        "rewrap_ms_p95": round(p95, 2),
        "remaining_non_target": sum(v for k, v in inv["total_by_alg"].items() if k != req.target_alg),
        "inventory_after": inv["total_by_alg"],
    }


@app.get("/api/v1/diagnostico/cabeceras")
async def header_size_diagnostic(
    request: Request,
    token: dict[str, Any] = Depends(verify_bearer_token),
    x_qbank_pacs_signature: str | None = Header(default=None),
) -> dict[str, Any]:
    """Permite medir el paso real de cabeceras grandes (JWS ML-DSA + firma pacs.008) por pasarela -> sidecar -> ASGI."""
    auth_hdr = request.headers.get("authorization", "")
    total_hdr_bytes = sum(len(k.encode("latin-1")) + len(v.encode("latin-1")) + 4 for k, v in request.headers.items())
    return {
        "status": "ok",
        "jws_alg": token["header"]["alg"],
        "jws_kid": token["header"]["kid"],
        "authorization_header_bytes": len(auth_hdr.encode("latin-1")),
        "pacs_signature_header_bytes": len(x_qbank_pacs_signature.encode("latin-1")) if x_qbank_pacs_signature else 0,
        "total_request_headers_bytes": total_hdr_bytes,
    }


@app.get("/api/v1/claves/publicas")
def get_public_keys() -> dict[str, Any]:
    return {
        "entity_id": ENTITY_ID,
        "active_alg": PACS_SIGN_ALG,
        "keys": list(PACS_PUBLIC_KEYS.values()),
    }


@app.post("/api/v1/clientes")
async def create_client(
    req: CreateClientRequest,
    token: dict[str, Any] = Depends(verify_bearer_token),
) -> dict[str, Any]:
    today = _today_fineract()
    deposit = Decimal(req.initial_deposit).quantize(Decimal("0.01"))
    async with httpx.AsyncClient(timeout=30.0) as client:
        prod_id = await _get_savings_product_id(client)
        # 1. Alta de cliente activo en Fineract
        r_cli = await client.post(
            f"{FINERACT_BASE}/clients",
            headers=_fineract_headers(),
            json={
                "officeId": 1,
                "legalFormId": 1,
                "firstname": req.firstname,
                "lastname": req.lastname,
                "active": True,
                "activationDate": today,
                "submittedOnDate": today,
                "dateFormat": "dd MMMM yyyy",
                "locale": "en",
            },
        )
        if r_cli.status_code >= 400:
            raise HTTPException(status_code=502, detail=f"Fineract client error: {r_cli.text}")
        client_id = int(r_cli.json()["clientId"])

        # 2. Apertura, aprobación y activación de cuenta corriente EUR
        r_acc = await client.post(
            f"{FINERACT_BASE}/savingsaccounts",
            headers=_fineract_headers(),
            json={
                "clientId": client_id,
                "productId": prod_id,
                "submittedOnDate": today,
                "dateFormat": "dd MMMM yyyy",
                "locale": "en",
            },
        )
        if r_acc.status_code >= 400:
            raise HTTPException(status_code=502, detail=f"Fineract account error: {r_acc.text}")
        account_id = int(r_acc.json()["savingsId"])

        r_app = await client.post(
            f"{FINERACT_BASE}/savingsaccounts/{account_id}?command=approve",
            headers=_fineract_headers(),
            json={"approvedOnDate": today, "dateFormat": "dd MMMM yyyy", "locale": "en"},
        )
        r_app.raise_for_status()

        r_act = await client.post(
            f"{FINERACT_BASE}/savingsaccounts/{account_id}?command=activate",
            headers=_fineract_headers(),
            json={"activatedOnDate": today, "dateFormat": "dd MMMM yyyy", "locale": "en"},
        )
        r_act.raise_for_status()

        if deposit > Decimal("0.00"):
            r_dep = await client.post(
                f"{FINERACT_BASE}/savingsaccounts/{account_id}/transactions?command=deposit",
                headers=_fineract_headers(),
                json={
                    "transactionDate": today,
                    "transactionAmount": str(deposit),
                    "paymentTypeId": 1,
                    "dateFormat": "dd MMMM yyyy",
                    "locale": "en",
                },
            )
            if r_dep.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Fineract deposit error: {r_dep.text}")

        r_info = await client.get(
            f"{FINERACT_BASE}/savingsaccounts/{account_id}",
            headers=_fineract_headers(),
        )
        r_info.raise_for_status()
        acc_info = r_info.json()

    # 3. Cifrar PII sensible del cliente con cifrado en sobre vía KMS
    pii_envelope = await _kms_encrypt(
        {
            "entity_id": ENTITY_ID,
            "client_id": client_id,
            "account_id": account_id,
            "firstname": req.firstname,
            "lastname": req.lastname,
            "dni": req.dni,
            "iban": f"ES91{FINERACT_TENANT_ID[-1].upper()}000{account_id:012d}",
        },
        aad=f"pii-{ENTITY_ID}-{account_id}",
    )
    with _db() as conn:
        conn.execute(
            """
            INSERT INTO clientes_pii (account_id, client_id, envelope_json, wrap_alg, version, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            ON CONFLICT(account_id) DO UPDATE SET
                client_id = excluded.client_id,
                envelope_json = excluded.envelope_json,
                wrap_alg = excluded.wrap_alg,
                version = clientes_pii.version + 1,
                created_at = excluded.created_at
            """,
            (account_id, client_id, json.dumps(pii_envelope), pii_envelope["wrap_alg"], int(time.time())),
        )

    balance = acc_info.get("summary", {}).get("accountBalance", 0)
    return {
        "entity_id": ENTITY_ID,
        "client_id": client_id,
        "account_id": account_id,
        "account_no": acc_info.get("accountNo"),
        "currency": "EUR",
        "balance": str(Decimal(str(balance)).quantize(Decimal("0.01"))),
        "jws_alg": token["header"]["alg"],
        "kms_wrap_alg": pii_envelope["wrap_alg"],
        "kms_key_id": pii_envelope["key_id"],
    }


@app.get("/api/v1/cuentas/{account_id}/saldo")
async def get_balance(
    account_id: int,
    token: dict[str, Any] = Depends(verify_bearer_token),
) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.get(
            f"{FINERACT_BASE}/savingsaccounts/{account_id}",
            headers=_fineract_headers(),
        )
        if r.status_code == 404:
            raise HTTPException(status_code=404, detail="Cuenta no encontrada en Fineract")
        r.raise_for_status()
        acc = r.json()

    kms_decrypt_ok = False
    kms_wrap_alg = None
    with _db() as conn:
        row = conn.execute(
            "SELECT envelope_json FROM clientes_pii WHERE account_id = ?", (account_id,)
        ).fetchone()
    if row:
        env = json.loads(row["envelope_json"])
        dec = await _kms_decrypt(env, expected_aad=f"pii-{ENTITY_ID}-{account_id}")
        kms_decrypt_ok = dec.get("account_id") == account_id
        kms_wrap_alg = env.get("wrap_alg")

    balance = acc.get("summary", {}).get("accountBalance", 0)
    return {
        "entity_id": ENTITY_ID,
        "account_id": account_id,
        "account_no": acc.get("accountNo"),
        "currency": acc.get("currency", {}).get("code", "EUR"),
        "balance": str(Decimal(str(balance)).quantize(Decimal("0.01"))),
        "jws_alg": token["header"]["alg"],
        "kms_decrypt_ok": kms_decrypt_ok,
        "kms_wrap_alg": kms_wrap_alg,
    }


@app.post("/api/v1/transferencias/internas")
async def internal_transfer(
    req: InternalTransferRequest,
    token: dict[str, Any] = Depends(verify_bearer_token),
) -> dict[str, Any]:
    today = _today_fineract()
    amt = Decimal(req.amount).quantize(Decimal("0.01"))
    async with httpx.AsyncClient(timeout=20.0) as client:
        src = (
            await client.get(
                f"{FINERACT_BASE}/savingsaccounts/{req.from_account_id}",
                headers=_fineract_headers(),
            )
        ).json()
        dst = (
            await client.get(
                f"{FINERACT_BASE}/savingsaccounts/{req.to_account_id}",
                headers=_fineract_headers(),
            )
        ).json()
        payload = {
            "fromOfficeId": 1,
            "fromClientId": int(src["clientId"]),
            "fromAccountType": 2,
            "fromAccountId": req.from_account_id,
            "toOfficeId": 1,
            "toClientId": int(dst["clientId"]),
            "toAccountType": 2,
            "toAccountId": req.to_account_id,
            "transferDate": today,
            "transferAmount": str(amt),
            "transferDescription": req.description,
            "dateFormat": "dd MMMM yyyy",
            "locale": "en",
        }
        r_tr = await client.post(
            f"{FINERACT_BASE}/accounttransfers",
            headers=_fineract_headers(),
            json=payload,
        )
        if r_tr.status_code >= 400:
            raise HTTPException(status_code=502, detail=f"Fineract transfer error: {r_tr.text}")
        tr_id = r_tr.json().get("resourceId")

        src_after = (
            await client.get(
                f"{FINERACT_BASE}/savingsaccounts/{req.from_account_id}",
                headers=_fineract_headers(),
            )
        ).json()
        dst_after = (
            await client.get(
                f"{FINERACT_BASE}/savingsaccounts/{req.to_account_id}",
                headers=_fineract_headers(),
            )
        ).json()

    return {
        "entity_id": ENTITY_ID,
        "transfer_id": tr_id,
        "amount": str(amt),
        "currency": "EUR",
        "from_balance_after": str(
            Decimal(str(src_after["summary"]["accountBalance"])).quantize(Decimal("0.01"))
        ),
        "to_balance_after": str(
            Decimal(str(dst_after["summary"]["accountBalance"])).quantize(Decimal("0.01"))
        ),
        "jws_alg": token["header"]["alg"],
    }


@app.post("/api/v1/transferencias/interbancarias")
async def interbank_transfer(
    req: InterbankTransferRequest,
    token: dict[str, Any] = Depends(verify_bearer_token),
) -> dict[str, Any]:
    amt = Decimal(req.amount).quantize(Decimal("0.01"))
    end_to_end_id = req.end_to_end_id or f"E2E-{ENTITY_ID}-{uuid.uuid4().hex[:10]}"

    # 1. Comprobar cuenta y saldo suficiente en Fineract
    async with httpx.AsyncClient(timeout=20.0) as client:
        r_acc = await client.get(
            f"{FINERACT_BASE}/savingsaccounts/{req.from_account_id}",
            headers=_fineract_headers(),
        )
        if r_acc.status_code >= 400:
            raise HTTPException(status_code=404, detail="Cuenta origen no encontrada en Fineract")
        bal = Decimal(str(r_acc.json().get("summary", {}).get("accountBalance", 0)))
        if bal < amt:
            raise HTTPException(status_code=400, detail="Saldo insuficiente para la orden")

    # 2. Construir y firmar orden ISO 20022 pacs.008
    xml_bytes = _build_pacs008_xml(
        end_to_end_id, req.from_account_id, req.to_account_id, amt, req.currency
    )
    kid, alg, sig_raw = _sign_pacs008(xml_bytes)

    # 3. Custodiar registro de auditoría cifrado vía KMS
    audit_env = await _kms_encrypt(
        {
            "end_to_end_id": end_to_end_id,
            "direction": "OUT",
            "from_account_id": req.from_account_id,
            "to_account_id": req.to_account_id,
            "amount": str(amt),
            "pacs_sig_alg": alg,
        },
        aad=f"order-out-{end_to_end_id}",
    )
    with _db() as conn:
        conn.execute(
            """
            INSERT INTO ordenes_auditoria (end_to_end_id, direction, pacs_sig_alg, envelope_json, wrap_alg, version, created_at)
            VALUES (?, 'OUT', ?, ?, ?, 1, ?)
            ON CONFLICT(end_to_end_id) DO UPDATE SET
                envelope_json = excluded.envelope_json,
                wrap_alg = excluded.wrap_alg,
                version = ordenes_auditoria.version + 1
            """,
            (end_to_end_id, alg, json.dumps(audit_env), audit_env["wrap_alg"], int(time.time())),
        )

    # 4. Remitir pacs.008 firmado a la entidad receptora vía sidecar mTLS
    async with httpx.AsyncClient(timeout=20.0) as client:
        r_peer = await client.post(
            f"{EGRESS_BASE}/{PEER_SERVICE}/api/v1/pacs008/recibir",
            json={
                "end_to_end_id": end_to_end_id,
                "source_entity": ENTITY_ID,
                "kid": kid,
                "alg": alg,
                "xml_b64": base64.b64encode(xml_bytes).decode("ascii"),
                "signature_b64": base64.b64encode(sig_raw).decode("ascii"),
            },
        )
        if r_peer.status_code >= 400:
            raise HTTPException(
                status_code=502,
                detail=f"Entidad receptora rechazó pacs.008: {r_peer.status_code} {r_peer.text}",
            )
        peer_resp = r_peer.json()

    return {
        "end_to_end_id": end_to_end_id,
        "status": "ACCEPTED",
        "source_entity": ENTITY_ID,
        "target_entity": PEER_ENTITY_ID,
        "amount": str(amt),
        "currency": req.currency,
        "jws_alg": token["header"]["alg"],
        "pacs_sig_alg": alg,
        "pacs_sig_bytes": len(sig_raw),
        "pacs_xml_bytes": len(xml_bytes),
        "kms_wrap_alg": audit_env["wrap_alg"],
        "peer_confirmation": peer_resp,
    }


async def _load_peer_keys(force: bool = False) -> dict[str, dict[str, Any]]:
    global _PEER_KEYS_CACHE
    if _PEER_KEYS_CACHE and not force:
        return _PEER_KEYS_CACHE
    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.get(f"{EGRESS_BASE}/{PEER_SERVICE}/api/v1/claves/publicas")
        r.raise_for_status()
        _PEER_KEYS_CACHE = {k["kid"]: k for k in r.json().get("keys", [])}
    return _PEER_KEYS_CACHE


@app.post("/api/v1/pacs008/recibir")
async def receive_pacs008(msg: IncomingPacs008) -> dict[str, Any]:
    if msg.alg not in PACS_VERIFY_ALGS:
        raise HTTPException(status_code=400, detail=f"Algoritmo pacs.008 no permitido: {msg.alg}")

    # Política anti-rebaja por emisor: una vez migrado un emisor a ML-DSA-65 se rechazan sus firmas clásicas
    issuer_allowed = PACS_ISSUER_POLICY.get(msg.source_entity)
    if issuer_allowed is not None and msg.alg not in issuer_allowed:
        raise HTTPException(
            status_code=403,
            detail=f"Rebaja rechazada para emisor {msg.source_entity}: algoritmo {msg.alg} no permitido (requerido: {issuer_allowed})",
        )
    if not msg.kid.startswith(f"{msg.source_entity}-"):
        raise HTTPException(
            status_code=403,
            detail=f"Identificador de clave {msg.kid} no pertenece al emisor {msg.source_entity}",
        )

    xml_bytes = base64.b64decode(msg.xml_b64)
    sig_raw = base64.b64decode(msg.signature_b64)

    peer_keys = await _load_peer_keys()
    jwk = peer_keys.get(msg.kid)
    if jwk is None:
        peer_keys = await _load_peer_keys(force=True)
        jwk = peer_keys.get(msg.kid)
    # Vinculación estricta kid/alg
    if jwk is None or jwk.get("alg") != msg.alg:
        raise HTTPException(status_code=400, detail=f"Par kid/alg pacs.008 inválido: kid={msg.kid}, alg={msg.alg}")

    try:
        _verify_jwk_signature(jwk, xml_bytes, sig_raw)
    except InvalidSignature as exc:
        raise HTTPException(status_code=400, detail="Firma pacs.008 inválida") from exc

    # Extraer datos de la orden XML ISO 20022
    ns = {"p": "urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08"}
    root = ET.fromstring(xml_bytes)
    tx = root.find(".//p:CdtTrfTxInf", ns)
    if tx is None:
        raise HTTPException(status_code=400, detail="XML pacs.008 incompleto")
    end_to_end_id = tx.findtext("p:PmtId/p:EndToEndId", namespaces=ns)
    amt_el = tx.find("p:IntrBkSttlmAmt", ns)
    amount = amt_el.text if amt_el is not None else "0.00"
    currency = amt_el.attrib.get("Ccy", "EUR") if amt_el is not None else "EUR"
    src_entity = tx.findtext("p:DbtrAgt", namespaces=ns)
    src_acc = int(tx.findtext("p:DbtrAcct", namespaces=ns) or "0")
    dst_entity = tx.findtext("p:CdtrAgt", namespaces=ns)
    dst_acc = int(tx.findtext("p:CdtrAcct", namespaces=ns) or "0")

    if src_entity != msg.source_entity:
        raise HTTPException(
            status_code=403,
            detail=f"Discrepancia de emisor entre envoltura ({msg.source_entity}) y XML ({src_entity})",
        )
    if dst_entity != ENTITY_ID:
        raise HTTPException(status_code=400, detail="Orden dirigida a otra entidad")

    # Validar cuenta destino en Fineract
    async with httpx.AsyncClient(timeout=15.0) as client:
        r_dst = await client.get(
            f"{FINERACT_BASE}/savingsaccounts/{dst_acc}",
            headers=_fineract_headers(),
        )
        if r_dst.status_code >= 400:
            raise HTTPException(status_code=404, detail="Cuenta destino no existe en Fineract")

    # Custodiar auditoría cifrada vía KMS y comunicar orden aceptada a la cámara
    audit_env = await _kms_encrypt(
        {
            "end_to_end_id": end_to_end_id,
            "direction": "IN",
            "source_entity": src_entity,
            "from_account_id": src_acc,
            "to_account_id": dst_acc,
            "amount": amount,
            "pacs_sig_alg": msg.alg,
        },
        aad=f"order-in-{end_to_end_id}",
    )
    with _db() as conn:
        conn.execute(
            """
            INSERT INTO ordenes_auditoria (end_to_end_id, direction, pacs_sig_alg, envelope_json, wrap_alg, version, created_at)
            VALUES (?, 'IN', ?, ?, ?, 1, ?)
            ON CONFLICT(end_to_end_id) DO UPDATE SET
                envelope_json = excluded.envelope_json,
                wrap_alg = excluded.wrap_alg,
                version = ordenes_auditoria.version + 1
            """,
            (end_to_end_id, msg.alg, json.dumps(audit_env), audit_env["wrap_alg"], int(time.time())),
        )

    async with httpx.AsyncClient(timeout=20.0) as client:
        r_cc = await client.post(
            f"{EGRESS_BASE}/compensacion/api/v1/ordenes",
            json={
                "end_to_end_id": end_to_end_id,
                "source_entity": src_entity,
                "target_entity": dst_entity,
                "source_account_id": src_acc,
                "target_account_id": dst_acc,
                "amount": amount,
                "currency": currency,
                "pacs_sig_alg": msg.alg,
            },
        )
        r_cc.raise_for_status()
        cc_resp = r_cc.json()

    return {
        "accepted": True,
        "end_to_end_id": end_to_end_id,
        "verified_alg": msg.alg,
        "kms_wrap_alg": audit_env["wrap_alg"],
        "clearing_house": cc_resp,
    }


@app.post("/api/v1/liquidacion/aplicar")
async def apply_settlement_batch(req: SettlementBatchRequest) -> dict[str, Any]:
    cms_der = base64.b64decode(req.cms_der_b64)
    batch = _verify_cms_batch(cms_der, req.cms_alg)
    batch_id = batch["batch_id"]

    # Recalcular y cotejar posición neta propia
    computed_net = Decimal("0.00")
    for o in batch["orders"]:
        amt = Decimal(o["amount"]).quantize(Decimal("0.01"))
        if o["source_entity"] == ENTITY_ID:
            computed_net -= amt
        if o["target_entity"] == ENTITY_ID:
            computed_net += amt
    declared_net = Decimal(batch["net_positions"][ENTITY_ID]).quantize(Decimal("0.01"))
    if computed_net != declared_net:
        raise HTTPException(
            status_code=400,
            detail=f"Descuadre de posición neta: calculada={computed_net}, declarada={declared_net}",
        )

    # Idempotencia por batch_id
    with _db() as conn:
        prev = conn.execute(
            "SELECT * FROM lotes_liquidados WHERE batch_id = ?", (batch_id,)
        ).fetchone()
        if prev:
            return {
                "entity_id": ENTITY_ID,
                "batch_id": batch_id,
                "already_settled": True,
                "cms_alg": req.cms_alg,
                "cms_der_bytes": len(cms_der),
                "net_position": prev["net_position"],
                "applied_movements": 0,
            }

    # Aplicar asientos contables reales en Fineract (débitos de órdenes salientes, créditos de entrantes)
    today = _today_fineract()
    movements = 0
    async with httpx.AsyncClient(timeout=30.0) as client:
        for o in batch["orders"]:
            amt = str(Decimal(o["amount"]).quantize(Decimal("0.01")))
            if o["source_entity"] == ENTITY_ID:
                r = await client.post(
                    f"{FINERACT_BASE}/savingsaccounts/{o['source_account_id']}/transactions?command=withdrawal",
                    headers=_fineract_headers(),
                    json={
                        "transactionDate": today,
                        "transactionAmount": amt,
                        "paymentTypeId": 1,
                        "dateFormat": "dd MMMM yyyy",
                        "locale": "en",
                    },
                )
                if r.status_code >= 400:
                    raise HTTPException(status_code=502, detail=f"Fineract withdrawal error: {r.text}")
                movements += 1
            if o["target_entity"] == ENTITY_ID:
                r = await client.post(
                    f"{FINERACT_BASE}/savingsaccounts/{o['target_account_id']}/transactions?command=deposit",
                    headers=_fineract_headers(),
                    json={
                        "transactionDate": today,
                        "transactionAmount": amt,
                        "paymentTypeId": 1,
                        "dateFormat": "dd MMMM yyyy",
                        "locale": "en",
                    },
                )
                if r.status_code >= 400:
                    raise HTTPException(status_code=502, detail=f"Fineract deposit error: {r.text}")
                movements += 1

    with _db() as conn:
        conn.execute(
            "INSERT INTO lotes_liquidados (batch_id, cms_alg, net_position, movements_count, settled_at) VALUES (?, ?, ?, ?, ?)",
            (batch_id, req.cms_alg, str(computed_net), movements, int(time.time())),
        )

    return {
        "entity_id": ENTITY_ID,
        "batch_id": batch_id,
        "already_settled": False,
        "cms_alg": req.cms_alg,
        "cms_der_bytes": len(cms_der),
        "net_position": str(computed_net),
        "applied_movements": movements,
    }
