#!/usr/bin/env python3
"""Banco de pruebas y medición reproducible de QBank (OE4 · Clásico / Híbrido / Poscuántico).

Ejecuta la misma carga determinista en los tres modos:
1. Carga transaccional: 5 repeticiones × 1.000 operaciones (descartando 100 de calentamiento
   por ejecución), 4 workers con juegos independientes de cuentas y mezcla determinista
   (40 % saldo, 30 % transferencia interna, 30 % interbancaria pacs.008) con semilla fija.
2. Cierre de lotes CMS dedicado: 30 lotes de tamaño fijo (10 órdenes por lote), invocado por la red
   interna con mTLS. Las mediciones publicadas en docs/evidencias/ lo invocaban a través de pasarela-a.
3. Handshakes TLS 1.3 nuevos dedicados: 1.000 conexiones externas + 1.000 internas mTLS
   sin keep-alive ni reanudación de sesión mediante OpenSSL 3.6.5.
4. Tamaños exactos de artefactos y doble comparativa de firmas (ES256 64 B y RSA-2048 256 B).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import cryptography

from llamada_interna import llamar

GW_A = os.environ.get("QBANK_GATEWAY_A", "https://pasarela-a:8443")
GW_B = os.environ.get("QBANK_GATEWAY_B", "https://pasarela-b:8443")
CA_FILE = os.environ.get("QBANK_EXT_CA", "/pki/external/ca.crt")
OPENSSL_BIN = "/opt/openssl/bin/openssl"
NGINX_BIN = "/opt/nginx/sbin/nginx"
TLS_BENCH_SCRIPT = str(Path(__file__).resolve().parent / "medir_tls_handshakes.py")

_CLIENT_GROUPS: str | None = None
_TLS36_LOCAL = threading.local()


def _call(
    base: str,
    method: str,
    path: str,
    body: dict | None = None,
    token: str | None = None,
) -> tuple[int, dict, dict]:
    if _CLIENT_GROUPS:
        cli = getattr(_TLS36_LOCAL, "client", None)
        if cli is None:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from arnes_continuidad import OpenSSL36HTTPClient

            cli = OpenSSL36HTTPClient(CA_FILE, _CLIENT_GROUPS)
            _TLS36_LOCAL.client = cli
        parsed = urlparse(base)
        host = parsed.hostname or "pasarela-a"
        port = parsed.port or 8443
        return cli.request(host, port, method, path, body=body, token=token, timeout=60.0)

    import ssl
    import urllib.request

    ctx = ssl.create_default_context(cafile=CA_FILE)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:
        return resp.status, dict(resp.headers.items()), json.loads(resp.read().decode("utf-8"))


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] if f == c else s[f] + (s[c] - s[f]) * (k - f)


def _stats_summary(values: list[float], decimals: int = 2) -> dict[str, float]:
    if not values:
        return {"median": 0.0, "mean": 0.0, "stdev": 0.0, "min": 0.0, "max": 0.0}
    return {
        "median": round(statistics.median(values), decimals),
        "mean": round(statistics.mean(values), decimals),
        "stdev": round(statistics.stdev(values), decimals) if len(values) > 1 else 0.0,
        "min": round(min(values), decimals),
        "max": round(max(values), decimals),
    }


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


def _cmd_line(cmd: list[str], use_stderr: bool = False) -> str:
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    raw = res.stderr if use_stderr else res.stdout
    return raw.decode(errors="replace").splitlines()[0].strip() if raw else ""


def _build_seeded_mix(count: int, seed: int) -> list[str]:
    n_bal = int(round(count * 0.40))
    n_int = int(round(count * 0.30))
    n_ib = count - n_bal - n_int
    ops = (
        ["consulta_saldo"] * n_bal
        + ["transferencia_interna"] * n_int
        + ["transferencia_interbancaria"] * n_ib
    )
    rng = random.Random(seed)
    rng.shuffle(ops)
    return ops


def _drain_pending_orders() -> None:
    try:
        _, _, h_cc = _call(GW_A, "GET", "/compensacion/health")
        if h_cc.get("pending_orders", 0) > 0:
            llamar("compensacion", "POST", "/api/v1/lotes/cerrar")
    except Exception:
        pass


def _run_workload_phase(
    ops: list[str],
    workers: int,
    worker_accounts: list[tuple[int, int, int]],
    t_a: str,
) -> tuple[dict[str, list[float]], float, int, dict]:
    slices: list[list[str]] = [[] for _ in range(workers)]
    for idx, op in enumerate(ops):
        slices[idx % workers].append(op)

    latencies: dict[str, list[float]] = {
        "consulta_saldo": [],
        "transferencia_interna": [],
        "transferencia_interbancaria": [],
    }
    pacs_meta: dict = {}
    errors = 0

    def run_worker(wid: int) -> list[tuple[str, float, dict | None, str | None]]:
        a1, a2, b1 = worker_accounts[wid]
        rows = []
        for op_name in slices[wid]:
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
                rows.append((op_name, (time.perf_counter() - t0) * 1000.0, resp, None))
            except Exception as exc:
                rows.append((op_name, (time.perf_counter() - t0) * 1000.0, None, f"{type(exc).__name__}: {exc}"))
        return rows

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(run_worker, w) for w in range(workers)]
        for fut in concurrent.futures.as_completed(futs):
            for op_name, dt_ms, resp, err in fut.result():
                if err:
                    errors += 1
                else:
                    latencies[op_name].append(dt_ms)
                    if op_name == "transferencia_interbancaria" and resp and not pacs_meta:
                        pacs_meta = {
                            "pacs_sig_alg": resp["pacs_sig_alg"],
                            "pacs_sig_bytes": resp["pacs_sig_bytes"],
                            "pacs_xml_bytes": resp["pacs_xml_bytes"],
                        }
    elapsed_s = time.perf_counter() - t_start
    return latencies, elapsed_s, errors, pacs_meta


def _create_worker_accounts(
    workers: int,
    t_a: str,
    t_b: str,
    tag: str,
) -> list[tuple[int, int, int]]:
    """Crea cuentas limpias (0 movimientos previos) para aislar cada corrida del historial de Fineract."""
    accounts: list[tuple[int, int, int]] = []
    for w in range(workers):
        _, _, c_a1 = _call(
            GW_A,
            "POST",
            "/api/v1/clientes",
            {"firstname": f"{tag}A1W{w}", "lastname": "QBank", "dni": f"{tag}{w}A1", "initial_deposit": "100000.00"},
            token=t_a,
        )
        _, _, c_a2 = _call(
            GW_A,
            "POST",
            "/api/v1/clientes",
            {"firstname": f"{tag}A2W{w}", "lastname": "QBank", "dni": f"{tag}{w}A2", "initial_deposit": "100000.00"},
            token=t_a,
        )
        _, _, c_b1 = _call(
            GW_B,
            "POST",
            "/api/v1/clientes",
            {"firstname": f"{tag}B1W{w}", "lastname": "QBank", "dni": f"{tag}{w}B1", "initial_deposit": "100000.00"},
            token=t_b,
        )
        accounts.append((c_a1["account_id"], c_a2["account_id"], c_b1["account_id"]))
    return accounts


def main() -> int:
    parser = argparse.ArgumentParser(description="Medición reproducible OE4 de QBank")
    parser.add_argument("--mode", default="clasico", choices=["clasico", "hibrido", "poscuantico"])
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--warmup", type=int, default=100)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--seed", type=int, default=20261204)
    parser.add_argument("--cms-batches", type=int, default=30)
    parser.add_argument("--cms-batch-size", type=int, default=10)
    parser.add_argument("--tls-handshakes", type=int, default=1000)
    parser.add_argument("--tls-warmup", type=int, default=20)
    parser.add_argument("--git-commit", default=os.environ.get("QBANK_GIT_COMMIT", "unknown"))
    parser.add_argument("--host-cpus", default=os.environ.get("QBANK_HOST_CPUS", "unknown"))
    parser.add_argument("--host-mem-gib", default=os.environ.get("QBANK_HOST_MEM_GIB", "unknown"))
    parser.add_argument("--docker-version", default=os.environ.get("QBANK_DOCKER_VERSION", "unknown"))
    parser.add_argument("--client-groups", default="", help="Grupos TLS 1.3 OpenSSL 3.6.5 para el cliente de carga (p. ej. X25519MLKEM768)")
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    global _CLIENT_GROUPS
    _CLIENT_GROUPS = args.client_groups.strip() or None

    # 1. Autenticación y comprobación de estado inicial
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

    kms_pub, _ = llamar("kms", "GET", "/api/v1/keys/public")
    _, _, gw_health = _call(GW_A, "GET", "/health")
    _, _, cc_health = _call(GW_A, "GET", "/compensacion/health")
    _drain_pending_orders()

    # 2. Carga transaccional: args.runs repeticiones × args.iterations ops (descartando args.warmup por corrida)
    #    Cada corrida utiliza cuentas recién creadas (0 movimientos previos) para evitar deriva de Fineract.
    run_reports = []
    pooled_by_op: dict[str, list[float]] = {
        "consulta_saldo": [],
        "transferencia_interna": [],
        "transferencia_interbancaria": [],
    }
    pacs_meta: dict = {}
    total_errors = 0

    for run_idx in range(1, args.runs + 1):
        # Calentamiento descartado sobre cuentas dedicadas (JVM Fineract + cachés)
        warmup_accounts = _create_worker_accounts(args.workers, t_a, t_b, f"WU{run_idx}")
        warmup_ops = _build_seeded_mix(args.warmup, args.seed + 9000 + run_idx)
        _run_workload_phase(warmup_ops, args.workers, warmup_accounts, t_a)
        _drain_pending_orders()

        # Corrida medida sobre cuentas limpias con semilla fija por repetición
        run_accounts = _create_worker_accounts(args.workers, t_a, t_b, f"R{run_idx}")
        measured_ops = _build_seeded_mix(args.iterations, args.seed + run_idx)
        lat_map, elapsed_s, run_errors, meta = _run_workload_phase(
            measured_ops, args.workers, run_accounts, t_a
        )
        _drain_pending_orders()

        if meta and not pacs_meta:
            pacs_meta = meta
        total_errors += run_errors

        all_lat = [v for vals in lat_map.values() for v in vals]
        transfer_lat = lat_map["transferencia_interna"] + lat_map["transferencia_interbancaria"]
        for op_k, vals in lat_map.items():
            pooled_by_op[op_k].extend(vals)

        run_report = {
            "run": run_idx,
            "seed": args.seed + run_idx,
            "warmup_discarded": args.warmup,
            "completed_operations": len(all_lat),
            "completed_transfers": len(transfer_lat),
            "errors": run_errors,
            "elapsed_seconds": round(elapsed_s, 3),
            "operations_per_second": round(len(all_lat) / elapsed_s, 2) if elapsed_s > 0 else 0.0,
            "transfers_per_second": round(len(transfer_lat) / elapsed_s, 2) if elapsed_s > 0 else 0.0,
            "latency_ms": {
                "global": {
                    "median": round(statistics.median(all_lat), 2) if all_lat else 0.0,
                    "p95": round(_percentile(all_lat, 95), 2),
                },
                "by_operation": {
                    op: {
                        "median": round(statistics.median(vals), 2) if vals else 0.0,
                        "p95": round(_percentile(vals, 95), 2),
                        "count": len(vals),
                    }
                    for op, vals in lat_map.items()
                },
            },
        }
        run_reports.append(run_report)
        print(
            f"[run {run_idx}/{args.runs}] {run_report['operations_per_second']} ops/s | "
            f"{run_report['transfers_per_second']} TPS | "
            f"p50={run_report['latency_ms']['global']['median']}ms | "
            f"p95={run_report['latency_ms']['global']['p95']}ms | err={run_errors}",
            file=sys.stderr,
            flush=True,
        )

    # 3. Medición dedicada de cierres de lote CMS (30 lotes de tamaño fijo sobre cuentas limpias)
    cms_durations_ms: list[float] = []
    cms_der_sizes: list[int] = []
    cms_alg_observed = cc_health.get("cms_sign_alg")
    cms_errors = 0
    cms_accounts = _create_worker_accounts(1, t_a, t_b, "CMS")
    w0_a1, _, w0_b1 = cms_accounts[0]

    for b_idx in range(args.cms_batches):
        for _ in range(args.cms_batch_size):
            _call(
                GW_A,
                "POST",
                "/api/v1/transferencias/interbancarias",
                {"from_account_id": w0_a1, "to_account_id": w0_b1, "amount": "1.00"},
                token=t_a,
            )
        try:
            batch, dt_ms = llamar("compensacion", "POST", "/api/v1/lotes/cerrar")
            cms_durations_ms.append(dt_ms)
            cms_der_sizes.append(int(batch["cms_der_bytes"]))
            cms_alg_observed = batch["cms_alg"]
        except Exception:
            cms_errors += 1

    print(
        f"[cms] {len(cms_durations_ms)}/{args.cms_batches} lotes de {args.cms_batch_size} órdenes | "
        f"p50={round(statistics.median(cms_durations_ms), 2) if cms_durations_ms else 0}ms | "
        f"p95={round(_percentile(cms_durations_ms, 95), 2)}ms",
        file=sys.stderr,
        flush=True,
    )

    # 4. Medición dedicada de handshakes TLS 1.3 nuevos en subproceso limpio (sin ssl 3.0.22 precargado)
    ext_groups = gw_health.get("external_groups", "X25519").split(":")[0]
    int_groups = gw_health.get("internal_groups", "X25519").split(":")[0]
    hs_proc = subprocess.run(
        [
            sys.executable,
            TLS_BENCH_SCRIPT,
            "--count",
            str(args.tls_handshakes),
            "--warmup",
            str(args.tls_warmup),
            "--ext-groups",
            ext_groups,
            "--int-groups",
            int_groups,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    hs_report = json.loads(hs_proc.stdout)
    ext_hs = hs_report["external_tls"]
    int_hs = hs_report["internal_mtls"]
    print(
        f"[tls] ext={ext_hs['latency_ms']['median']}ms/{ext_hs['latency_ms']['p95']}ms ({ext_hs['handshakes_per_second']} hs/s) | "
        f"mtls={int_hs['latency_ms']['median']}ms/{int_hs['latency_ms']['p95']}ms ({int_hs['handshakes_per_second']} hs/s)",
        file=sys.stderr,
        flush=True,
    )

    # 5. Consolidación estadística y tamaños con doble comparativa (ES256 64 B y RSA-2048 256 B)
    all_pooled = [v for vals in pooled_by_op.values() for v in vals]
    pki_sig_bytes = 256 if "rsa" in (int_hs["negotiated"].get("peer_signature_type") or "").lower() else 3309
    cms_sig_bytes = 256 if cms_alg_observed == "RSA-2048" else (3309 if cms_alg_observed == "ML-DSA-65" else 17088)

    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode,
        "context": {
            "git_commit": args.git_commit,
            "arch": platform.machine(),
            "host_docker_cpus": args.host_cpus,
            "host_docker_mem_gib": args.host_mem_gib,
            "docker_version": args.docker_version,
            "openssl_version": _cmd_line([OPENSSL_BIN, "version"]),
            "nginx_version": _cmd_line([NGINX_BIN, "-v"], use_stderr=True),
            "python_version": platform.python_version(),
            "pyca_cryptography_version": cryptography.__version__,
            "fineract_image": "apache/fineract:1.12.1",
            "postgres_image": "postgres:16-alpine",
            "gateway_health": gw_health,
            "tls_curve_client_observed": hdr_tok.get("X-TLS-Curve") or hdr_tok.get("x-tls-curve"),
        },
        "workload_config": {
            "runs": args.runs,
            "iterations_per_run": args.iterations,
            "total_measured_operations": args.runs * args.iterations,
            "warmup_discarded_per_run": args.warmup,
            "workers": args.workers,
            "seed_base": args.seed,
            "mix": {"consulta_saldo": "40%", "transferencia_interna": "30%", "transferencia_interbancaria": "30%"},
            "cms_batches": args.cms_batches,
            "cms_batch_size": args.cms_batch_size,
            "tls_handshakes_per_channel": args.tls_handshakes,
            "tls_warmup_discarded": args.tls_warmup,
        },
        "runs": run_reports,
        "summary_across_runs": {
            "total_errors": total_errors,
            "operations_per_second": _stats_summary([r["operations_per_second"] for r in run_reports]),
            "transfers_per_second": _stats_summary([r["transfers_per_second"] for r in run_reports]),
            "global_median_ms": _stats_summary([r["latency_ms"]["global"]["median"] for r in run_reports]),
            "global_p95_ms": _stats_summary([r["latency_ms"]["global"]["p95"] for r in run_reports]),
            "by_operation_median_ms": {
                op: _stats_summary([r["latency_ms"]["by_operation"][op]["median"] for r in run_reports])
                for op in pooled_by_op
            },
            "by_operation_p95_ms": {
                op: _stats_summary([r["latency_ms"]["by_operation"][op]["p95"] for r in run_reports])
                for op in pooled_by_op
            },
        },
        "pooled_operations": {
            "global": {
                "count": len(all_pooled),
                "median_ms": round(statistics.median(all_pooled), 2) if all_pooled else 0.0,
                "p95_ms": round(_percentile(all_pooled, 95), 2),
            },
            "by_operation": {
                op: {
                    "count": len(vals),
                    "median_ms": round(statistics.median(vals), 2) if vals else 0.0,
                    "p95_ms": round(_percentile(vals, 95), 2),
                }
                for op, vals in pooled_by_op.items()
            },
        },
        "cms_batch_benchmark": {
            "batches_planned": args.cms_batches,
            "orders_per_batch": args.cms_batch_size,
            "completed": len(cms_durations_ms),
            "errors": cms_errors,
            "cms_alg": cms_alg_observed,
            "cms_der_bytes_median": int(statistics.median(cms_der_sizes)) if cms_der_sizes else 0,
            "duration_ms": {
                **_stats_summary(cms_durations_ms),
                "p95": round(_percentile(cms_durations_ms, 95), 2),
            },
        },
        "tls_handshake_benchmark": {
            "session_resumption": "disabled (SSL_SESS_CACHE_OFF | SSL_OP_NO_TICKET)",
            "external_tls": ext_hs,
            "internal_mtls": int_hs,
        },
        "artifact_sizes_bytes": {
            "internal_cert_der_bytes": _cert_der_bytes("/pki/internal/pagos-a.crt"),
            "external_cert_der_bytes": _cert_der_bytes("/pki/external/pasarela-a.crt"),
            "pki_internal_signature_bytes": pki_sig_bytes,
            "jws_alg": tok_a["alg"],
            "jws_signature_bytes": tok_a["signature_bytes"],
            "jws_token_bytes": tok_a["token_bytes"],
            **pacs_meta,
            "cms_alg": cms_alg_observed,
            "cms_signature_bytes": cms_sig_bytes,
            "cms_der_bytes_batch_10": int(statistics.median(cms_der_sizes)) if cms_der_sizes else 0,
            "kms_active_alg": kms_pub["active_alg"],
            "kms_public_key_bytes": kms_pub["keys"][kms_pub["active_key_id"]]["public_key_bytes"],
            "x25519_public_key_bytes": 32,
            "reference_size_ratios": {
                "mldsa65_3309B_vs_es256_64B_jws_and_pacs008": round(3309 / 64, 2),
                "mldsa65_3309B_vs_rsa2048_256B_pki_and_cms": round(3309 / 256, 2),
                "mlkem768_1184B_vs_x25519_32B_tls": round(1184 / 32, 2),
            },
        },
    }

    output = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)
    return 0 if (total_errors == 0 and cms_errors == 0 and ext_hs["errors"] == 0 and int_hs["errors"] == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
