"""Cámara de Compensación de QBank · Posiciones netas y lotes firmados en CMS.

Recibe órdenes interbancarias aceptadas, calcula posiciones netas al cierre y
firma el lote de liquidación en CMS DER mediante OpenSSL 3.6.5:
- RSA-2048: línea base clásica (Fase 1).
- ML-DSA-65 (-md sha512, RFC 9882): Oleada 3 (Fase 5).
- SLH-DSA-SHA2-128f (-md sha256, RFC 9814): ensayo OE5 (Fase 7).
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
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

app = FastAPI(title="QBank Cámara de Compensación", version="0.2.0")

OPENSSL_BIN = "/opt/openssl/bin/openssl"
CMS_PKI_DIR = Path(os.environ.get("CMS_PKI_DIR", "/pki/cms"))
CMS_SIGN_ALG = os.environ.get("CMS_SIGN_ALG", "RSA-2048")
EGRESS_BASE = os.environ.get("EGRESS_BASE", "http://127.0.0.1:9080/to")
DB_PATH = os.environ.get("COMPENSACION_DB", "/tmp/compensacion.db")

CMS_PROFILES = {
    "RSA-2048": {"slug": "rsa-2048", "md": "sha256"},
    "ML-DSA-65": {"slug": "ml-dsa-65", "md": "sha512"},
    "SLH-DSA-SHA2-128f": {"slug": "slh-dsa-sha2-128f", "md": "sha256"},
}
if CMS_SIGN_ALG not in CMS_PROFILES:
    raise RuntimeError(f"CMS_SIGN_ALG no soportado: {CMS_SIGN_ALG}")


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db() -> None:
    with _db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ordenes (
                end_to_end_id TEXT PRIMARY KEY,
                source_entity TEXT NOT NULL,
                target_entity TEXT NOT NULL,
                source_account_id INTEGER NOT NULL,
                target_account_id INTEGER NOT NULL,
                amount TEXT NOT NULL,
                currency TEXT NOT NULL,
                pacs_sig_alg TEXT NOT NULL,
                batch_id TEXT,
                audit_envelope_json TEXT,
                wrap_alg TEXT NOT NULL DEFAULT 'RSA-2048',
                version INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS lotes (
                batch_id TEXT PRIMARY KEY,
                cms_alg TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                cms_der_b64 TEXT NOT NULL,
                cms_der_bytes INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(ordenes)").fetchall()}
        if "wrap_alg" not in cols:
            conn.execute("ALTER TABLE ordenes ADD COLUMN wrap_alg TEXT NOT NULL DEFAULT 'RSA-2048'")
        if "version" not in cols:
            conn.execute("ALTER TABLE ordenes ADD COLUMN version INTEGER NOT NULL DEFAULT 1")


_init_db()


class AcceptedOrder(BaseModel):
    end_to_end_id: str
    source_entity: str
    target_entity: str
    source_account_id: int
    target_account_id: int
    amount: str
    currency: str = "EUR"
    pacs_sig_alg: str


def _sign_cms_der(payload_bytes: bytes, alg: str) -> bytes:
    prof = CMS_PROFILES[alg]
    signer_crt = CMS_PKI_DIR / f"compensacion-{prof['slug']}.crt"
    signer_key = CMS_PKI_DIR / f"compensacion-{prof['slug']}.key"
    if not signer_crt.exists() or not signer_key.exists():
        raise RuntimeError(f"Faltan credenciales CMS para {alg} en {CMS_PKI_DIR}")

    with tempfile.TemporaryDirectory(prefix="qbank-cms-") as tmp:
        in_f = Path(tmp) / "batch.json"
        out_f = Path(tmp) / "batch.p7s"
        in_f.write_bytes(payload_bytes)
        cmd = [
            OPENSSL_BIN,
            "cms",
            "-sign",
            "-in",
            str(in_f),
            "-signer",
            str(signer_crt),
            "-inkey",
            str(signer_key),
            "-md",
            prof["md"],
            "-outform",
            "DER",
            "-out",
            str(out_f),
            "-binary",
            "-nodetach",
        ]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if res.returncode != 0:
            raise RuntimeError(
                f"Error firmando lote CMS ({alg}): {res.stderr.decode(errors='replace')}"
            )
        return out_f.read_bytes()


class CmsPolicyUpdate(BaseModel):
    cms_sign_alg: str


class CmsRewrapBatchRequest(BaseModel):
    target_alg: str = "ML-KEM-768"
    batch_limit: int = 100


@app.post("/admin/politica")
def update_policy(upd: CmsPolicyUpdate, request: Request) -> dict[str, Any]:
    global CMS_SIGN_ALG
    if request.headers.get("x-client-dn") or (request.client and request.client.host not in ("127.0.0.1", "::1")):
        raise HTTPException(status_code=403, detail="Solo administración local")
    if upd.cms_sign_alg not in CMS_PROFILES:
        raise HTTPException(status_code=400, detail=f"CMS_SIGN_ALG no soportado: {upd.cms_sign_alg}")
    CMS_SIGN_ALG = upd.cms_sign_alg
    return health()


@app.get("/admin/inventario-sobres")
def cc_envelope_inventory(request: Request) -> dict[str, Any]:
    if request.headers.get("x-client-dn") or (request.client and request.client.host not in ("127.0.0.1", "::1")):
        raise HTTPException(status_code=403, detail="Solo administración local")
    counts: dict[str, int] = {}
    total_bytes = 0
    with _db() as conn:
        rows = conn.execute("SELECT wrap_alg, LENGTH(audit_envelope_json) AS sz FROM ordenes WHERE audit_envelope_json IS NOT NULL").fetchall()
    for r in rows:
        alg = r["wrap_alg"]
        counts[alg] = counts.get(alg, 0) + 1
        total_bytes += int(r["sz"] or 0)
    return {"service": "compensacion", "total_by_alg": counts, "total_rows": len(rows), "total_bytes": total_bytes}


@app.post("/admin/revolver-sobres")
async def cc_rewrap_envelopes_cas(req: CmsRewrapBatchRequest, request: Request) -> dict[str, Any]:
    import statistics

    if request.headers.get("x-client-dn") or (request.client and request.client.host not in ("127.0.0.1", "::1")):
        raise HTTPException(status_code=403, detail="Solo administración local")
    rewrapped = 0
    cas_conflicts = 0
    bytes_before_list: list[int] = []
    bytes_after_list: list[int] = []
    latencies_ms: list[float] = []
    with _db() as conn:
        candidates = conn.execute(
            "SELECT end_to_end_id FROM ordenes WHERE audit_envelope_json IS NOT NULL AND wrap_alg != ? LIMIT ?",
            (req.target_alg, req.batch_limit),
        ).fetchall()
    async with httpx.AsyncClient(timeout=15.0) as client:
        for cand in candidates:
            e2e = cand["end_to_end_id"]
            for _ in range(3):
                t0 = time.perf_counter()
                with _db() as conn:
                    row = conn.execute(
                        "SELECT audit_envelope_json, wrap_alg, version FROM ordenes WHERE end_to_end_id = ?",
                        (e2e,),
                    ).fetchone()
                if row is None or row["wrap_alg"] == req.target_alg:
                    break
                old_json = row["audit_envelope_json"]
                old_ver = int(row["version"])
                old_env = json.loads(old_json)
                r_kms = await client.post(
                    f"{EGRESS_BASE}/kms/api/v1/rewrap",
                    json={"envelope": old_env, "target_alg": req.target_alg},
                )
                r_kms.raise_for_status()
                new_resp = r_kms.json()
                assert new_resp["ciphertext_b64"] == old_env["ciphertext_b64"]
                stored_env = {
                    k: new_resp[k]
                    for k in (
                        "key_id", "wrap_alg", "envelope_version", "wrapped_dek_b64",
                        "kem_ct_b64", "wrap_nonce_b64", "data_nonce_b64", "ciphertext_b64", "aad", "sizes",
                    )
                    if k in new_resp
                }
                new_json = json.dumps(stored_env)
                with _db() as conn:
                    cur = conn.execute(
                        "UPDATE ordenes SET audit_envelope_json = ?, wrap_alg = ?, version = version + 1 WHERE end_to_end_id = ? AND version = ?",
                        (new_json, req.target_alg, e2e, old_ver),
                    )
                    updated = cur.rowcount
                if updated == 1:
                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                    bytes_before_list.append(len(old_json.encode("utf-8")))
                    bytes_after_list.append(len(new_json.encode("utf-8")))
                    rewrapped += 1
                    break
                cas_conflicts += 1
    inv = cc_envelope_inventory(request)
    return {
        "service": "compensacion",
        "target_alg": req.target_alg,
        "rewrapped": rewrapped,
        "cas_conflicts": cas_conflicts,
        "bytes_before_total": sum(bytes_before_list),
        "bytes_after_total": sum(bytes_after_list),
        "bytes_avg_before": round(statistics.mean(bytes_before_list), 1) if bytes_before_list else 0.0,
        "bytes_avg_after": round(statistics.mean(bytes_after_list), 1) if bytes_after_list else 0.0,
        "rewrap_ms_median": round(statistics.median(latencies_ms), 2) if latencies_ms else 0.0,
        "remaining_non_target": sum(v for k, v in inv["total_by_alg"].items() if k != req.target_alg),
        "inventory_after": inv["total_by_alg"],
    }


@app.get("/health")
def health() -> dict[str, Any]:
    with _db() as conn:
        pending = conn.execute(
            "SELECT COUNT(*) FROM ordenes WHERE batch_id IS NULL"
        ).fetchone()[0]
        batches = conn.execute("SELECT COUNT(*) FROM lotes").fetchone()[0]
    return {
        "status": "ok",
        "service": "compensacion",
        "cms_sign_alg": CMS_SIGN_ALG,
        "pending_orders": pending,
        "settled_batches": batches,
    }


@app.post("/api/v1/ordenes")
async def register_order(order: AcceptedOrder) -> dict[str, Any]:
    with _db() as conn:
        existing = conn.execute(
            "SELECT end_to_end_id, batch_id FROM ordenes WHERE end_to_end_id = ?",
            (order.end_to_end_id,),
        ).fetchone()
        if existing:
            return {
                "end_to_end_id": order.end_to_end_id,
                "already_registered": True,
                "batch_id": existing["batch_id"],
            }

    # Cifrar copia de auditoría de la orden mediante el KMS (vía sidecar mTLS)
    audit_bytes = json.dumps(order.model_dump(), sort_keys=True).encode("utf-8")
    async with httpx.AsyncClient(timeout=15.0) as client:
        r_kms = await client.post(
            f"{EGRESS_BASE}/kms/api/v1/encrypt",
            json={
                "plaintext_b64": base64.b64encode(audit_bytes).decode("ascii"),
                "aad": f"cc-order-{order.end_to_end_id}",
            },
        )
        r_kms.raise_for_status()
        audit_env = r_kms.json()

    with _db() as conn:
        conn.execute(
            """
            INSERT INTO ordenes (
                end_to_end_id, source_entity, target_entity,
                source_account_id, target_account_id, amount,
                currency, pacs_sig_alg, batch_id, audit_envelope_json, wrap_alg, version, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, 1, ?)
            """,
            (
                order.end_to_end_id,
                order.source_entity,
                order.target_entity,
                order.source_account_id,
                order.target_account_id,
                str(Decimal(order.amount).quantize(Decimal("0.01"))),
                order.currency,
                order.pacs_sig_alg,
                json.dumps(audit_env),
                audit_env["wrap_alg"],
                int(time.time()),
            ),
        )
    return {
        "end_to_end_id": order.end_to_end_id,
        "already_registered": False,
        "kms_wrap_alg": audit_env["wrap_alg"],
    }


@app.post("/api/v1/lotes/cerrar")
async def close_and_settle_batch() -> dict[str, Any]:
    with _db() as conn:
        rows = conn.execute(
            "SELECT * FROM ordenes WHERE batch_id IS NULL ORDER BY created_at ASC, end_to_end_id ASC"
        ).fetchall()

    if not rows:
        raise HTTPException(status_code=400, detail="No hay órdenes pendientes de liquidación")

    batch_id = f"LOTE-{int(time.time())}-{uuid.uuid4().hex[:8]}"
    orders_list = []
    nets: dict[str, Decimal] = {"entidad-a": Decimal("0.00"), "entidad-b": Decimal("0.00")}

    for r in rows:
        amt = Decimal(r["amount"]).quantize(Decimal("0.01"))
        nets[r["source_entity"]] -= amt
        nets[r["target_entity"]] += amt
        orders_list.append(
            {
                "end_to_end_id": r["end_to_end_id"],
                "source_entity": r["source_entity"],
                "target_entity": r["target_entity"],
                "source_account_id": r["source_account_id"],
                "target_account_id": r["target_account_id"],
                "amount": str(amt),
                "currency": r["currency"],
                "pacs_sig_alg": r["pacs_sig_alg"],
            }
        )

    batch_payload = {
        "batch_id": batch_id,
        "currency": "EUR",
        "created_at": int(time.time()),
        "orders": orders_list,
        "net_positions": {k: str(v.quantize(Decimal("0.01"))) for k, v in nets.items()},
    }
    payload_bytes = json.dumps(batch_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    cms_der = _sign_cms_der(payload_bytes, CMS_SIGN_ALG)
    cms_der_b64 = base64.b64encode(cms_der).decode("ascii")

    # Entregar lote firmado a ambas entidades (pagos-a y pagos-b) vía sidecar mTLS
    delivery_results: dict[str, Any] = {}
    async with httpx.AsyncClient(timeout=30.0) as client:
        for svc in ("pagos-a", "pagos-b"):
            r = await client.post(
                f"{EGRESS_BASE}/{svc}/api/v1/liquidacion/aplicar",
                json={
                    "batch_id": batch_id,
                    "cms_alg": CMS_SIGN_ALG,
                    "cms_der_b64": cms_der_b64,
                },
            )
            if r.status_code >= 400:
                raise HTTPException(
                    status_code=502,
                    detail=f"Fallo aplicando lote en {svc}: {r.status_code} {r.text}",
                )
            delivery_results[svc] = r.json()

    with _db() as conn:
        conn.execute(
            """
            INSERT INTO lotes (batch_id, cms_alg, payload_json, cms_der_b64, cms_der_bytes, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                batch_id,
                CMS_SIGN_ALG,
                payload_bytes.decode("utf-8"),
                cms_der_b64,
                len(cms_der),
                batch_payload["created_at"],
            ),
        )
        conn.executemany(
            "UPDATE ordenes SET batch_id = ? WHERE end_to_end_id = ?",
            [(batch_id, o["end_to_end_id"]) for o in orders_list],
        )

    pacs_counts: dict[str, int] = {}
    for o in orders_list:
        pacs_counts[o["pacs_sig_alg"]] = pacs_counts.get(o["pacs_sig_alg"], 0) + 1

    return {
        "batch_id": batch_id,
        "cms_alg": CMS_SIGN_ALG,
        "cms_der_bytes": len(cms_der),
        "orders_count": len(orders_list),
        "pacs_algs_counts": pacs_counts,
        "net_positions": batch_payload["net_positions"],
        "cms_der_b64": cms_der_b64,
        "deliveries": delivery_results,
    }


@app.get("/api/v1/lotes/{batch_id}")
def get_batch(batch_id: str) -> dict[str, Any]:
    with _db() as conn:
        row = conn.execute("SELECT * FROM lotes WHERE batch_id = ?", (batch_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Lote no encontrado")
    return {
        "batch_id": row["batch_id"],
        "cms_alg": row["cms_alg"],
        "cms_der_bytes": row["cms_der_bytes"],
        "cms_der_b64": row["cms_der_b64"],
        "payload": json.loads(row["payload_json"]),
    }
