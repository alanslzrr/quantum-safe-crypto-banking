#!/usr/bin/env python3
"""Microbenchmark criptográfico aislado para separar el coste matemático de firma/verificación
(ES256, RSA-2048, ML-DSA-65) del coste de subproceso OpenSSL CMS y de la capa bancaria (Fineract).
"""

from __future__ import annotations

import json
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa

OPENSSL_BIN = "/opt/openssl/bin/openssl"
CMS_PKI_DIR = Path("/pki/cms")


def _p95(vals: list[float]) -> float:
    s = sorted(vals)
    k = (len(s) - 1) * 0.95
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] if f == c else s[f] + (s[c] - s[f]) * (k - f)


def _stats(vals_ms: list[float]) -> dict[str, float]:
    return {
        "median_ms": round(statistics.median(vals_ms), 4),
        "p95_ms": round(_p95(vals_ms), 4),
        "mean_ms": round(statistics.mean(vals_ms), 4),
        "ops_per_sec": round(1000.0 / statistics.mean(vals_ms), 1) if vals_ms else 0.0,
    }


def bench_in_process(iters: int = 1000) -> dict:
    msg = b"QBank-ISO20022-pacs008-sample-payload-" + b"X" * 488  # 526 B (tamaño real pacs.008)

    # 1. ES256 (ECDSA P-256)
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_pub = ec_priv.public_key()
    ec_sign_ms, ec_ver_ms = [], []
    sig_ec = b""
    for _ in range(iters):
        t0 = time.perf_counter()
        sig_ec = ec_priv.sign(msg, ec.ECDSA(hashes.SHA256()))
        ec_sign_ms.append((time.perf_counter() - t0) * 1000.0)
        t0 = time.perf_counter()
        ec_pub.verify(sig_ec, msg, ec.ECDSA(hashes.SHA256()))
        ec_ver_ms.append((time.perf_counter() - t0) * 1000.0)

    # 2. RSA-2048 (PKCS1v15 + SHA-256)
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub = rsa_priv.public_key()
    rsa_sign_ms, rsa_ver_ms = [], []
    sig_rsa = b""
    for _ in range(iters):
        t0 = time.perf_counter()
        sig_rsa = rsa_priv.sign(msg, padding.PKCS1v15(), hashes.SHA256())
        rsa_sign_ms.append((time.perf_counter() - t0) * 1000.0)
        t0 = time.perf_counter()
        rsa_pub.verify(sig_rsa, msg, padding.PKCS1v15(), hashes.SHA256())
        rsa_ver_ms.append((time.perf_counter() - t0) * 1000.0)

    # 3. ML-DSA-65 (FIPS 204)
    ml_priv = mldsa.MLDSA65PrivateKey.generate()
    ml_pub = ml_priv.public_key()
    ml_sign_ms, ml_ver_ms = [], []
    sig_ml = b""
    for _ in range(iters):
        t0 = time.perf_counter()
        sig_ml = ml_priv.sign(msg)
        ml_sign_ms.append((time.perf_counter() - t0) * 1000.0)
        t0 = time.perf_counter()
        ml_pub.verify(sig_ml, msg)
        ml_ver_ms.append((time.perf_counter() - t0) * 1000.0)

    return {
        "iterations": iters,
        "payload_bytes": len(msg),
        "ES256": {
            "signature_bytes_raw": 64,
            "sign": _stats(ec_sign_ms),
            "verify": _stats(ec_ver_ms),
        },
        "RSA-2048": {
            "signature_bytes_raw": len(sig_rsa),
            "sign": _stats(rsa_sign_ms),
            "verify": _stats(rsa_ver_ms),
        },
        "ML-DSA-65": {
            "signature_bytes_raw": len(sig_ml),
            "sign": _stats(ml_sign_ms),
            "verify": _stats(ml_ver_ms),
        },
    }


def bench_openssl_cms_subprocess(iters: int = 50) -> dict:
    """Mide el coste real del subproceso 'openssl cms -sign' y 'openssl cms -verify'
    sobre un lote JSON representativo de 10 órdenes (~2.100 B)."""
    sample_batch = json.dumps(
        {
            "batch_id": "LOTE-BENCH-001",
            "currency": "EUR",
            "orders": [
                {
                    "end_to_end_id": f"E2E-BENCH-{i:03d}",
                    "source_entity": "entidad-a",
                    "target_entity": "entidad-b",
                    "source_account_id": 100,
                    "target_account_id": 200,
                    "amount": "1.00",
                    "currency": "EUR",
                    "pacs_sig_alg": "ML-DSA-65",
                }
                for i in range(10)
            ],
            "net_positions": {"entidad-a": "-10.00", "entidad-b": "10.00"},
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    out = {"iterations": iters, "batch_json_bytes": len(sample_batch)}
    for alg, slug, md in (("RSA-2048", "rsa-2048", "sha256"), ("ML-DSA-65", "ml-dsa-65", "sha512")):
        crt = str(CMS_PKI_DIR / f"compensacion-{slug}.crt")
        key = str(CMS_PKI_DIR / f"compensacion-{slug}.key")
        ca = str(CMS_PKI_DIR / f"ca-{slug}.crt")
        sign_ms, ver_ms = [], []
        der_len = 0
        with tempfile.TemporaryDirectory(prefix="qbank-cms-micro-") as tmp:
            in_f = Path(tmp) / "batch.json"
            p7s_f = Path(tmp) / "batch.p7s"
            out_f = Path(tmp) / "out.json"
            in_f.write_bytes(sample_batch)
            for _ in range(iters):
                t0 = time.perf_counter()
                subprocess.run(
                    [
                        OPENSSL_BIN, "cms", "-sign", "-in", str(in_f),
                        "-signer", crt, "-inkey", key, "-md", md,
                        "-outform", "DER", "-out", str(p7s_f), "-binary", "-nodetach",
                    ],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
                )
                sign_ms.append((time.perf_counter() - t0) * 1000.0)
                der_len = p7s_f.stat().st_size

                t0 = time.perf_counter()
                subprocess.run(
                    [
                        OPENSSL_BIN, "cms", "-verify", "-inform", "DER",
                        "-in", str(p7s_f), "-CAfile", ca, "-purpose", "any", "-out", str(out_f),
                    ],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
                )
                ver_ms.append((time.perf_counter() - t0) * 1000.0)

        # Cada cierre de lote hace 1 firma (compensacion) + 2 verificaciones (pagos-a y pagos-b)
        per_batch_crypto_ms = round(statistics.median(sign_ms) + 2.0 * statistics.median(ver_ms), 2)
        out[alg] = {
            "cms_der_bytes": der_len,
            "sign_subprocess": _stats(sign_ms),
            "verify_subprocess": _stats(ver_ms),
            "total_per_batch_1sign_2verify_median_ms": per_batch_crypto_ms,
        }
    return out


def main() -> int:
    result = {
        "in_process_pyca_cryptography": bench_in_process(1000),
        "openssl_cms_subprocess": bench_openssl_cms_subprocess(50),
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
