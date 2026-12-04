#!/usr/bin/env python3
"""Banco de pruebas y medición reproducible de QBank (OE4 · Clásico / Híbrido / Poscuántico).

Mide bajo una carga controlada fija (concurrencia, mezcla de operaciones y calentamiento):
- Tamaños en bytes de los activos criptográficos efectivos (certificados, CMS, JWS, pacs.008, KMS).
- Latencia mediana (p50) y percentil 95 (p95) en milisegundos por operación y global.
- Transferencias / operaciones completadas por segundo (TPS) y recuento de errores.

Reutilizable con los mismos parámetros en línea base clásica (Fase 1), estado híbrido
(Oleada 2) y estado poscuántico (Oleada 4).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import platform
import ssl
import statistics
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

GW_A = os.environ.get("QBANK_GATEWAY_A", "https://pasarela-a:8443")
GW_B = os.environ.get("QBANK_GATEWAY_B", "https://pasarela-b:8443")
CA_FILE = os.environ.get("QBANK_EXT_CA", "/pki/external/ca.crt")
OPENSSL_BIN = "/opt/openssl/bin/openssl"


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


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    if f == c:
        return s[f]
    return s[f] + (s[c] - s[f]) * (k - f)


def _cert_der_bytes(path: str) -> int | None:
    p = Path(path)
    if not p.exists():
        return None
    res = subprocess.run(
        [OPENSSL_BIN, "x509", "-in", str(p), "-outform", "DER"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return len(res.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description="Medición reproducible de rendimiento de QBank")
    parser.add_argument("--mode", default="clasico", choices=["clasico", "hibrido", "poscuantico"])
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--iterations", type=int, default=40)
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    # 1. Preparar cuentas de prueba con saldo holgado para la carga repetida
    _, hdr_tok, tok_a = _call(
        GW_A,
        "POST",
        "/oauth/token",
        {
            "client_id": "qbank-moderno",
            "client_secret": "qbank-moderno-secret",
            "tenant": "entidad-a",
            "subject": "bench-a",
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
            "subject": "bench-b",
        },
    )
    t_a, t_b = tok_a["access_token"], tok_b["access_token"]

    # 1. Preparar un juego independiente de cuentas por worker para evitar contención artificial
    #    sobre la misma fila de Fineract y aislar el coste criptográfico real en OE4.
    worker_accounts = []
    for w in range(args.workers):
        _, _, c_a1 = _call(
            GW_A,
            "POST",
            "/api/v1/clientes",
            {"firstname": f"BenchA1W{w}", "lastname": "QBank", "dni": f"9000{w}001A", "initial_deposit": "50000.00"},
            token=t_a,
        )
        _, _, c_a2 = _call(
            GW_A,
            "POST",
            "/api/v1/clientes",
            {"firstname": f"BenchA2W{w}", "lastname": "QBank", "dni": f"9000{w}002A", "initial_deposit": "50000.00"},
            token=t_a,
        )
        _, _, c_b1 = _call(
            GW_B,
            "POST",
            "/api/v1/clientes",
            {"firstname": f"BenchB1W{w}", "lastname": "QBank", "dni": f"9000{w}001B", "initial_deposit": "50000.00"},
            token=t_b,
        )
        worker_accounts.append((c_a1["account_id"], c_a2["account_id"], c_b1["account_id"]))

    _, _, kms_pub = _call(GW_A, "GET", "/kms/api/v1/keys/public")
    _, _, gw_health = _call(GW_A, "GET", "/health")

    # 2. Calentamiento (4 operaciones)
    w0_a1, _, w0_b1 = worker_accounts[0]
    for _ in range(2):
        _call(GW_A, "GET", f"/api/v1/cuentas/{w0_a1}/saldo", token=t_a)
        _call(
            GW_A,
            "POST",
            "/api/v1/transferencias/interbancarias",
            {"from_account_id": w0_a1, "to_account_id": w0_b1, "amount": "1.00"},
            token=t_a,
        )
    _call(GW_A, "POST", "/compensacion/api/v1/lotes/cerrar")

    # 3. Carga controlada: mezcla fija (40% saldo, 30% transferencia interna, 30% interbancaria pacs.008)
    #    repartida de forma determinista por worker, seguida de cierre de lote CMS
    mix: list[tuple[int, str]] = []
    for i in range(args.iterations):
        r = i % 10
        op = (
            "consulta_saldo"
            if r < 4
            else ("transferencia_interna" if r < 7 else "transferencia_interbancaria")
        )
        mix.append((i % args.workers, op))

    latencies_by_op: dict[str, list[float]] = {
        "consulta_saldo": [],
        "transferencia_interna": [],
        "transferencia_interbancaria": [],
    }
    sample_sizes: dict[str, int | str | None] = {
        "internal_cert_der_bytes": _cert_der_bytes("/pki/internal/pagos-a.crt"),
        "external_cert_der_bytes": _cert_der_bytes("/pki/external/pasarela-a.crt"),
        "jws_alg": tok_a["alg"],
        "jws_signature_bytes": tok_a["signature_bytes"],
        "jws_token_bytes": tok_a["token_bytes"],
        "kms_active_alg": kms_pub["active_alg"],
        "kms_public_key_bytes": kms_pub["keys"][kms_pub["active_key_id"]]["public_key_bytes"],
    }
    errors = 0

    def execute_worker_slice(worker_id: int) -> list[tuple[str, float, dict | None, str | None]]:
        a1, a2, b1 = worker_accounts[worker_id]
        out_rows = []
        for wid, op_name in mix:
            if wid != worker_id:
                continue
            t0 = time.perf_counter()
            try:
                if op_name == "consulta_saldo":
                    _, _, resp = _call(GW_A, "GET", f"/api/v1/cuentas/{a1}/saldo", token=t_a)
                elif op_name == "transferencia_interna":
                    _, _, resp = _call(
                        GW_A,
                        "POST",
                        "/api/v1/transferencias/internas",
                        {"from_account_id": a1, "to_account_id": a2, "amount": "1.00"},
                        token=t_a,
                    )
                else:
                    _, _, resp = _call(
                        GW_A,
                        "POST",
                        "/api/v1/transferencias/interbancarias",
                        {"from_account_id": a1, "to_account_id": b1, "amount": "1.00"},
                        token=t_a,
                    )
                dt_ms = (time.perf_counter() - t0) * 1000.0
                out_rows.append((op_name, dt_ms, resp, None))
            except Exception as exc:
                dt_ms = (time.perf_counter() - t0) * 1000.0
                out_rows.append((op_name, dt_ms, None, f"{type(exc).__name__}: {exc}"))
        return out_rows

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = [pool.submit(execute_worker_slice, w) for w in range(args.workers)]
        for fut in concurrent.futures.as_completed(futs):
            for op_name, dt_ms, resp, err in fut.result():
                if err:
                    errors += 1
                else:
                    latencies_by_op[op_name].append(dt_ms)
                    if op_name == "transferencia_interbancaria" and resp and "pacs_sig_bytes" not in sample_sizes:
                        sample_sizes["pacs_sig_alg"] = resp["pacs_sig_alg"]
                        sample_sizes["pacs_sig_bytes"] = resp["pacs_sig_bytes"]
                        sample_sizes["pacs_xml_bytes"] = resp["pacs_xml_bytes"]
    elapsed_s = time.perf_counter() - t_start

    # Cierre y liquidación del lote CMS generado durante la carga
    t_batch0 = time.perf_counter()
    _, _, batch = _call(GW_A, "POST", "/compensacion/api/v1/lotes/cerrar")
    batch_ms = (time.perf_counter() - t_batch0) * 1000.0
    sample_sizes["cms_alg"] = batch["cms_alg"]
    sample_sizes["cms_der_bytes"] = batch["cms_der_bytes"]

    all_lat = [v for vals in latencies_by_op.values() for v in vals]
    transfer_lat = (
        latencies_by_op["transferencia_interna"] + latencies_by_op["transferencia_interbancaria"]
    )
    completed_ops = len(all_lat)
    completed_transfers = len(transfer_lat)

    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode,
        "environment": {
            "arch": platform.machine(),
            "python_version": platform.python_version(),
            "gateway_health": gw_health,
            "tls_curve_client_observed": hdr_tok.get("X-TLS-Curve"),
        },
        "workload": {
            "workers": args.workers,
            "total_operations_planned": args.iterations,
            "mix": {"consulta_saldo": "40%", "transferencia_interna": "30%", "transferencia_interbancaria": "30%"},
            "elapsed_seconds": round(elapsed_s, 3),
            "completed_operations": completed_ops,
            "completed_transfers": completed_transfers,
            "errors": errors,
        },
        "throughput": {
            "operations_per_second": round(completed_ops / elapsed_s, 2) if elapsed_s > 0 else 0.0,
            "transfers_per_second": round(completed_transfers / elapsed_s, 2) if elapsed_s > 0 else 0.0,
        },
        "latency_ms": {
            "global": {
                "median": round(statistics.median(all_lat), 2) if all_lat else 0.0,
                "p95": round(_percentile(all_lat, 95), 2),
                "count": len(all_lat),
            },
            "by_operation": {
                op: {
                    "median": round(statistics.median(vals), 2) if vals else 0.0,
                    "p95": round(_percentile(vals, 95), 2),
                    "count": len(vals),
                }
                for op, vals in latencies_by_op.items()
            },
            "batch_settlement_cms": {
                "duration_ms": round(batch_ms, 2),
                "orders_settled": batch["orders_count"],
                "cms_alg": batch["cms_alg"],
            },
        },
        "artifact_sizes_bytes": sample_sizes,
    }

    output = json.dumps(report, indent=2, ensure_ascii=False)
    print(output)
    if args.out:
        Path(args.out).write_text(output + "\n", encoding="utf-8")
    return 0 if errors == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
