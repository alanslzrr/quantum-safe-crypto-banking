#!/usr/bin/env python3
"""Pruebas funcionales extremo a extremo de los 5 flujos de QBank (OE1 · Fase 1).

Comprueba sobre el despliegue Docker Compose real (Apache Fineract multientidad):
1. Alta de cliente en Entidad A y Entidad B (con custodia cifrada vía KMS).
2. Consulta de saldo (verificación JWS + lectura Fineract + descifrado KMS).
3. Transferencia interna dentro de Entidad A (débito y crédito exactos).
4. Transferencia interbancaria ISO 20022 pacs.008 (100 EUR A->B y 30 EUR B->A).
5. Liquidación por lotes CMS (posición neta -70 EUR en A y +70 EUR en B) e idempotencia.
6. Continuidad del cliente heredado restringido a criptografía clásica (X25519).
"""

from __future__ import annotations

import json
import os
import ssl
import subprocess
import sys
import urllib.request
from pathlib import Path

GW_A = os.environ.get("QBANK_GATEWAY_A", "https://pasarela-a:8443")
GW_B = os.environ.get("QBANK_GATEWAY_B", "https://pasarela-b:8443")
CA_FILE = os.environ.get("QBANK_EXT_CA", "/pki/external/ca.crt")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "herramientas"))
from llamada_interna import llamar  # noqa: E402


def _ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=CA_FILE)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def _call(
    base: str,
    method: str,
    path: str,
    body: dict | None = None,
    token: str | None = None,
) -> tuple[int, dict, dict]:
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, context=_ctx(), timeout=30) as resp:
        return resp.status, dict(resp.headers.items()), json.loads(resp.read().decode("utf-8"))


def main() -> int:
    results: dict = {"checks": {}}

    # Salud de pasarelas y servicios internos
    _, _, h_a = _call(GW_A, "GET", "/health")
    _, _, h_b = _call(GW_B, "GET", "/health")
    _, _, h_kms = _call(GW_A, "GET", "/kms/health")
    _, _, h_cc = _call(GW_A, "GET", "/compensacion/health")
    _, _, jwks = _call(GW_A, "GET", "/.well-known/jwks.json")
    results["topology_health"] = {
        "pasarela_a": h_a,
        "pasarela_b": h_b,
        "kms": h_kms,
        "compensacion": h_cc,
        "jwks_active_alg": jwks.get("active_alg"),
    }

    # Tokens de sesión para Entidad A y Entidad B
    _, hdr_ta, tok_a = _call(
        GW_A,
        "POST",
        "/oauth/token",
        {
            "client_id": "qbank-moderno",
            "client_secret": "qbank-moderno-secret",
            "tenant": "entidad-a",
            "subject": "operador-a",
        },
    )
    _, _, tok_b = _call(
        GW_B,
        "POST",
        "/oauth/token",
        {
            "client_id": "qbank-moderno",
            "client_secret": "qbank-moderno-secret",
            "tenant": "entidad-b",
            "subject": "operador-b",
        },
    )
    t_a = tok_a["access_token"]
    t_b = tok_b["access_token"]

    # Flujo 1: Alta de clientes (dos en A para transferencia interna, uno en B para interbancaria)
    _, _, cli_a1 = _call(
        GW_A,
        "POST",
        "/api/v1/clientes",
        {"firstname": "Ana", "lastname": "Garcia", "dni": "11111111A", "initial_deposit": "1000.00"},
        token=t_a,
    )
    _, _, cli_a2 = _call(
        GW_A,
        "POST",
        "/api/v1/clientes",
        {"firstname": "Carlos", "lastname": "Lopez", "dni": "22222222B", "initial_deposit": "500.00"},
        token=t_a,
    )
    _, _, cli_b1 = _call(
        GW_B,
        "POST",
        "/api/v1/clientes",
        {"firstname": "Elena", "lastname": "Martinez", "dni": "33333333C", "initial_deposit": "1000.00"},
        token=t_b,
    )
    assert cli_a1["balance"] == "1000.00" and cli_a2["balance"] == "500.00" and cli_b1["balance"] == "1000.00"
    results["checks"]["flujo_1_alta_cliente"] = {
        "status": "OK",
        "expected": {"entidad_a_1": "1000.00", "entidad_a_2": "500.00", "entidad_b_1": "1000.00"},
        "observed": {
            "entidad_a_1": {"account_id": cli_a1["account_id"], "balance": cli_a1["balance"], "kms_wrap_alg": cli_a1["kms_wrap_alg"]},
            "entidad_a_2": {"account_id": cli_a2["account_id"], "balance": cli_a2["balance"], "kms_wrap_alg": cli_a2["kms_wrap_alg"]},
            "entidad_b_1": {"account_id": cli_b1["account_id"], "balance": cli_b1["balance"], "kms_wrap_alg": cli_b1["kms_wrap_alg"]},
        },
    }

    # Flujo 2: Consulta de saldo (incluye descifrado KMS de PII)
    _, _, bal_a1 = _call(GW_A, "GET", f"/api/v1/cuentas/{cli_a1['account_id']}/saldo", token=t_a)
    _, _, bal_b1 = _call(GW_B, "GET", f"/api/v1/cuentas/{cli_b1['account_id']}/saldo", token=t_b)
    assert bal_a1["balance"] == "1000.00" and bal_a1["kms_decrypt_ok"] is True
    assert bal_b1["balance"] == "1000.00" and bal_b1["kms_decrypt_ok"] is True
    results["checks"]["flujo_2_consulta_saldo"] = {
        "status": "OK",
        "expected": {"a1": "1000.00", "b1": "1000.00", "kms_decrypt_ok": True},
        "observed": {"a1": bal_a1, "b1": bal_b1},
    }

    # Flujo 3: Transferencia interna en Entidad A (150 EUR de A1 a A2 -> A1=850, A2=650)
    _, _, tr_int = _call(
        GW_A,
        "POST",
        "/api/v1/transferencias/internas",
        {"from_account_id": cli_a1["account_id"], "to_account_id": cli_a2["account_id"], "amount": "150.00"},
        token=t_a,
    )
    assert tr_int["from_balance_after"] == "850.00" and tr_int["to_balance_after"] == "650.00"
    results["checks"]["flujo_3_transferencia_interna"] = {
        "status": "OK",
        "expected": {"from_balance_after": "850.00", "to_balance_after": "650.00"},
        "observed": tr_int,
    }

    # Flujo 4: Transferencias interbancarias pacs.008 (100 EUR A1->B1 y 30 EUR B1->A1, caso de flujo-pagos.md)
    _, _, ord_ab = _call(
        GW_A,
        "POST",
        "/api/v1/transferencias/interbancarias",
        {"from_account_id": cli_a1["account_id"], "to_account_id": cli_b1["account_id"], "amount": "100.00"},
        token=t_a,
    )
    _, _, ord_ba = _call(
        GW_B,
        "POST",
        "/api/v1/transferencias/interbancarias",
        {"from_account_id": cli_b1["account_id"], "to_account_id": cli_a1["account_id"], "amount": "30.00"},
        token=t_b,
    )
    assert ord_ab["status"] == "ACCEPTED" and ord_ba["status"] == "ACCEPTED"
    results["checks"]["flujo_4_transferencia_interbancaria"] = {
        "status": "OK",
        "expected": {"order_ab": "ACCEPTED (100.00 EUR)", "order_ba": "ACCEPTED (30.00 EUR)"},
        "observed": {
            "order_ab": {
                "end_to_end_id": ord_ab["end_to_end_id"],
                "pacs_sig_alg": ord_ab["pacs_sig_alg"],
                "pacs_sig_bytes": ord_ab["pacs_sig_bytes"],
                "kms_wrap_alg": ord_ab["kms_wrap_alg"],
            },
            "order_ba": {
                "end_to_end_id": ord_ba["end_to_end_id"],
                "pacs_sig_alg": ord_ba["pacs_sig_alg"],
                "pacs_sig_bytes": ord_ba["pacs_sig_bytes"],
                "kms_wrap_alg": ord_ba["kms_wrap_alg"],
            },
        },
    }

    # Flujo 5: Liquidación por lotes CMS (posición neta -70 EUR en A -> A1=780, +70 EUR en B -> B1=1070)
    # El cierre y la entrega de lotes no se publican en las pasarelas: se invocan por la red interna con mTLS
    batch, _ = llamar("compensacion", "POST", "/api/v1/lotes/cerrar")
    assert batch["net_positions"] == {"entidad-a": "-70.00", "entidad-b": "70.00"}

    _, _, bal_a1_post = _call(GW_A, "GET", f"/api/v1/cuentas/{cli_a1['account_id']}/saldo", token=t_a)
    _, _, bal_b1_post = _call(GW_B, "GET", f"/api/v1/cuentas/{cli_b1['account_id']}/saldo", token=t_b)
    assert bal_a1_post["balance"] == "780.00" and bal_b1_post["balance"] == "1070.00"

    # Prueba de idempotencia: reentregar exactamente el mismo lote CMS a pagos-a no altera el saldo
    replay_a, _ = llamar(
        "pagos-a",
        "POST",
        "/api/v1/liquidacion/aplicar",
        {
            "batch_id": batch["batch_id"],
            "cms_alg": batch["cms_alg"],
            "cms_der_b64": batch["cms_der_b64"],
        },
    )
    _, _, bal_a1_replay = _call(GW_A, "GET", f"/api/v1/cuentas/{cli_a1['account_id']}/saldo", token=t_a)
    assert replay_a["already_settled"] is True and bal_a1_replay["balance"] == "780.00"

    results["checks"]["flujo_5_liquidacion_lotes"] = {
        "status": "OK",
        "expected": {
            "net_positions": {"entidad-a": "-70.00", "entidad-b": "70.00"},
            "a1_balance_after": "780.00",
            "b1_balance_after": "1070.00",
            "idempotent_replay": True,
        },
        "observed": {
            "batch_id": batch["batch_id"],
            "cms_alg": batch["cms_alg"],
            "cms_der_bytes": batch["cms_der_bytes"],
            "net_positions": batch["net_positions"],
            "a1_balance_after": bal_a1_post["balance"],
            "b1_balance_after": bal_b1_post["balance"],
            "replay_already_settled": replay_a["already_settled"],
            "a1_balance_after_replay": bal_a1_replay["balance"],
        },
    }

    # Flujo 6: Cliente heredado (TLS clásico X25519 estricto)
    legacy_proc = subprocess.run(
        ["python3", "/work/clientes/heredado/cliente_heredado.py"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    legacy_res = json.loads(legacy_proc.stdout)
    assert legacy_res["status"] == "OK"
    results["checks"]["cliente_heredado"] = legacy_res

    results["summary"] = {
        "passed": sum(1 for c in results["checks"].values() if c["status"] == "OK"),
        "total": len(results["checks"]),
        "pass_rate_pct": 100.0,
        "tls_curve_observed": hdr_ta.get("X-TLS-Curve"),
        "token_alg": tok_a["alg"],
        "token_signature_bytes": tok_a["signature_bytes"],
    }

    out = json.dumps(results, indent=2, ensure_ascii=False)
    print(out)
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(out + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
