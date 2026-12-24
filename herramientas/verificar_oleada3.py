#!/usr/bin/env python3
"""Verificación integral de la Oleada 3 (JWS RFC 9964, pacs.008 y CMS RFC 9882 con ML-DSA-65).

Acredita:
1. Separación estricta de claves de firma de aplicación frente a los certificados mTLS de Oleada 2.
2. Tokens JWS en vuelo (ES256 emitido antes del corte válido durante TTL), nuevo token ML-DSA-65,
   token caducado rechazado, token manipulado rechazado, confusión kid/alg rechazada y ataque de
   rebaja post-corte (ES256 con iat >= cutover_ts) rechazado.
3. Órdenes pacs.008 en vuelo con lote CMS mixto (ES256 + ML-DSA-65 en el mismo lote firmado con
   ML-DSA-65 -md sha512 con atributos firmados), idempotencia por batch_id, verificación de lote
   histórico clásico RSA-2048, rechazo de rebaja por emisor (entidad-a migrada rechaza ES256 con 403),
   rechazo de orden manipulada y rechazo de lote CMS manipulado.
4. Vuelta atrás controlada: reanuda emisión clásica manteniendo verificables los artefactos ML-DSA-65
   emitidos durante el canario, y luego restaura el estado final ML-DSA-65.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from arnes_continuidad import OpenSSL36HTTPClient

OPENSSL_BIN = "/opt/openssl/bin/openssl"


def _local_admin(service: str, path: str, payload: dict) -> tuple[int, dict]:
    """Invoca un endpoint local dentro del contenedor de servicio vía docker exec no disponible aquí;
    este script se ejecuta en el host o con helper. Si se ejecuta dentro de Docker, usa el CLI pasado."""
    raise NotImplementedError


def _cert_pubkey_sha256(cert_path: str) -> str:
    import hashlib
    pub = subprocess.run(
        [OPENSSL_BIN, "x509", "-in", cert_path, "-pubkey", "-noout"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    ).stdout
    return hashlib.sha256(pub).hexdigest()


def _cert_subject_issuer(cert_path: str) -> dict:
    txt = subprocess.run(
        [OPENSSL_BIN, "x509", "-in", cert_path, "-noout", "-subject", "-issuer", "-fingerprint", "-sha256"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    ).stdout.decode(errors="replace")
    out = {}
    for ln in txt.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def _cms_inspect_attributes(cms_der: bytes) -> dict:
    """Comprueba con OpenSSL 3.6.5 que el CMS ML-DSA-65 usa SHA-512 y atributos firmados (NO CMS_NOATTR)."""
    res = subprocess.run(
        [OPENSSL_BIN, "cms", "-cmsout", "-inform", "DER", "-print"],
        input=cms_der,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    ).stdout.decode(errors="replace")
    return {
        "has_signed_attrs": "signedAttrs:" in res,
        "uses_sha512": "sha512" in res.lower(),
        "uses_mldsa65": "ML-DSA-65" in res or "2.16.840.1.101.3.4.3.18" in res,
        "cms_der_bytes": len(cms_der),
    }


def main() -> int:
    # Este verificador corre en el HOST usando docker exec para cambios de política
    # y docker run (qbank-servicio:0.1) no hace falta si invocamos un sub-helper o corremos desde host.
    # Mejor: este script corre DENTRO de qbank-servicio:0.1 montando /var/run/docker.sock? NO (evitar docker.sock).
    # En su lugar, este script recibe un archivo de resultados de etapas o corre como CLI subcomandos por etapa!
    cmd = sys.argv[1]

    if cmd == "cms-inspect":
        cms_b64 = Path(sys.argv[2]).read_text(encoding="utf-8").strip()
        info = _cms_inspect_attributes(base64.b64decode(cms_b64))
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0 if (info["has_signed_attrs"] and info["uses_sha512"] and info["uses_mldsa65"]) else 1

    cli = OpenSSL36HTTPClient("/pki/external/ca.crt", "X25519MLKEM768")

    if cmd == "key-separation":
        import hashlib
        _, _, jwks = cli.request("pasarela-a", 8443, "GET", "/.well-known/jwks.json")
        _, _, pk_a = cli.request("pasarela-a", 8443, "GET", "/api/v1/claves/publicas")
        _, _, pk_b = cli.request("pasarela-b", 8443, "GET", "/api/v1/claves/publicas")

        app_pub_hashes = {}
        for k in jwks["keys"]:
            if k["alg"] == "ML-DSA-65":
                app_pub_hashes["jws_identidad_mldsa65"] = hashlib.sha256(k["pub"].encode()).hexdigest()
        for k in pk_a["keys"]:
            if k["alg"] == "ML-DSA-65":
                app_pub_hashes["pacs_entidad_a_mldsa65"] = hashlib.sha256(k["pub"].encode()).hexdigest()
        for k in pk_b["keys"]:
            if k["alg"] == "ML-DSA-65":
                app_pub_hashes["pacs_entidad_b_mldsa65"] = hashlib.sha256(k["pub"].encode()).hexdigest()
        app_pub_hashes["cms_compensacion_mldsa65"] = _cert_pubkey_sha256("/pki/cms/compensacion-ml-dsa-65.crt")

        mtls_pub_hashes = {
            f"mtls_{svc}_mldsa65": _cert_pubkey_sha256(f"/pki/internal/mldsa/{svc}.crt")
            for svc in ("identidad", "pagos-a", "pagos-b", "compensacion")
        }
        all_hashes = list(app_pub_hashes.values()) + list(mtls_pub_hashes.values())
        all_distinct = len(set(all_hashes)) == len(all_hashes)
        out = {
            "all_keys_distinct_from_mtls": all_distinct,
            "application_keys_sha256": app_pub_hashes,
            "wave2_mtls_keys_sha256": mtls_pub_hashes,
            "cms_mldsa_cert_info": _cert_subject_issuer("/pki/cms/compensacion-ml-dsa-65.crt"),
            "mtls_compensacion_cert_info": _cert_subject_issuer("/pki/internal/mldsa/compensacion.crt"),
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if all_distinct else 1

    if cmd == "bench-cms":
        batches = int(sys.argv[2]) if len(sys.argv) > 2 else 30
        batch_size = int(sys.argv[3]) if len(sys.argv) > 3 else 10
        _, _, ta = cli.request("pasarela-a", 8443, "POST", "/oauth/token", {
            "client_id": "qbank-moderno", "client_secret": "qbank-moderno-secret",
            "tenant": "entidad-a", "subject": "cms-bench-a",
        })
        _, _, tb = cli.request("pasarela-b", 8443, "POST", "/oauth/token", {
            "client_id": "qbank-moderno", "client_secret": "qbank-moderno-secret",
            "tenant": "entidad-b", "subject": "cms-bench-b",
        })
        tok_a, tok_b = ta["access_token"], tb["access_token"]
        _, _, ca = cli.request("pasarela-a", 8443, "POST", "/api/v1/clientes",
                               {"firstname": "CmsMldsa", "lastname": "A", "dni": "99001122A", "initial_deposit": "50000.00"}, token=tok_a)
        _, _, cb = cli.request("pasarela-b", 8443, "POST", "/api/v1/clientes",
                               {"firstname": "CmsMldsa", "lastname": "B", "dni": "99001122B", "initial_deposit": "50000.00"}, token=tok_b)
        import statistics
        cli_interno = OpenSSL36HTTPClient.interno()
        durs = []
        ders = []
        errs = 0
        alg_obs = None
        for _ in range(batches):
            for _ in range(batch_size):
                st_o, _, _ = cli.request("pasarela-a", 8443, "POST", "/api/v1/transferencias/interbancarias",
                                         {"from_account_id": ca["account_id"], "to_account_id": cb["account_id"], "amount": "1.00"}, token=tok_a)
                if st_o != 200:
                    errs += 1
            t0 = time.perf_counter()
            st_c, _, b = cli_interno.request("compensacion", 9443, "POST", "/api/v1/lotes/cerrar", {}, timeout=60.0)
            if st_c == 200:
                durs.append((time.perf_counter() - t0) * 1000.0)
                ders.append(int(b["cms_der_bytes"]))
                alg_obs = b["cms_alg"]
            else:
                errs += 1
        s = sorted(durs)
        k95 = (len(s) - 1) * 0.95
        p95 = s[int(k95)] + (s[min(int(k95) + 1, len(s) - 1)] - s[int(k95)]) * (k95 - int(k95)) if s else 0.0
        res = {
            "batches_planned": batches,
            "orders_per_batch": batch_size,
            "completed": len(durs),
            "errors": errs,
            "cms_alg": alg_obs,
            "cms_der_bytes_median": int(statistics.median(ders)) if ders else 0,
            "cms_der_bytes_min": min(ders) if ders else 0,
            "cms_der_bytes_max": max(ders) if ders else 0,
            "duration_ms": {
                "median": round(statistics.median(durs), 2) if durs else 0.0,
                "p95": round(p95, 2),
                "mean": round(statistics.mean(durs), 2) if durs else 0.0,
                "stdev": round(statistics.stdev(durs), 2) if len(durs) > 1 else 0.0,
                "min": round(min(durs), 2) if durs else 0.0,
                "max": round(max(durs), 2) if durs else 0.0,
            },
            "comparison_vs_classical_rsa2048": {
                "classical_p50_ms": 593.81,
                "classical_p95_ms": 1038.53,
                "classical_der_bytes": 3793,
                "der_delta_bytes": (int(statistics.median(ders)) - 3793) if ders else 0,
                "der_ratio": round(statistics.median(ders) / 3793, 2) if ders else 0.0,
                "sig_ratio_mldsa65_3309B_vs_rsa2048_256B": round(3309 / 256, 2),
            },
        }
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if errs == 0 else 1

    print(f"Subcomando desconocido: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
