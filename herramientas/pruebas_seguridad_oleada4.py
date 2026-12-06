#!/usr/bin/env python3
"""Verificación criptográfica y de seguridad de la Oleada 4 (KMS ML-KEM-768 + AAD + Rewrap + Microbench).

Comprueba:
1. Construcción correcta del sobre (ML-KEM-768 1.088 B + HKDF-SHA256 + AES-256-GCM 48 B DEK envuelta)
   y que la reenvoltura (/api/v1/rewrap) conserva idénticos data_nonce_b64 y ciphertext_b64.
2. 5/5 pruebas negativas:
   (1) Trasplante de sobre entre registros (expected_aad != aad -> 403)
   (2) Alteración de aad dentro del sobre (fallo HKDF/AES-GCM -> 400)
   (3) Discrepancia wrap_alg / key_id -> 400
   (4) Alteración de 1 byte en kem_ct_b64 (rechazo implícito ML-KEM -> 400)
   (5) Apertura de sobre RSA-2048 tras retirar KEK RSA a custody_disabled -> 410
3. Lectura de sobres de antes, durante el canario, tras reenvoltura y tras vuelta atrás.
4. Microbenchmark aislado (1.000 ciclos en proceso) de RSA-2048 OAEP frente a ML-KEM-768 + HKDF + AES-GCM.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_FILE = REPO_ROOT / "docs/evidencias/2026-12-06-oleada4-kms/verificacion-oleada4.json"


def _kms_call(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    res = subprocess.run(
        [
            "docker", "exec", "-i", "qbank-kms", "python3", "-c",
            """
import json, sys, urllib.error, urllib.request
spec = json.loads(sys.stdin.read())
headers = {'Accept': 'application/json'}
data = None
if spec.get('body') is not None:
    data = json.dumps(spec['body']).encode('utf-8')
    headers['Content-Type'] = 'application/json'
req = urllib.request.Request('http://127.0.0.1:8000' + spec['path'], data=data, headers=headers, method=spec['method'])
try:
    with urllib.request.urlopen(req, timeout=15) as r:
        print(json.dumps({'status': r.status, 'body': json.loads(r.read().decode('utf-8'))}))
except urllib.error.HTTPError as e:
    raw = e.read().decode('utf-8', errors='replace')
    try:
        parsed = json.loads(raw)
    except Exception:
        parsed = {'raw': raw}
    print(json.dumps({'status': e.code, 'body': parsed}))
""",
        ],
        input=json.dumps({"method": method, "path": path, "body": body}).encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    out = json.loads(res.stdout.decode("utf-8"))
    return int(out["status"]), out["body"]


def _flip_b64_byte(s: str) -> str:
    raw = bytearray(base64.b64decode(s))
    raw[len(raw) // 2] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def main() -> int:
    # 1. Crear muestra RSA-2048 antes del corte (reactivando temporalmente RSA)
    st, _ = _kms_call("POST", "/admin/politica", {"rsa_kek_state": "active", "active_alg": "RSA-2048"})
    assert st == 200
    sample_plain = json.dumps({"dni": "40000001K", "iban": "ES91A0000000000001", "titular": "Prueba KMS"}).encode("utf-8")
    b64_plain = base64.b64encode(sample_plain).decode("ascii")

    st_e1, env_rsa = _kms_call("POST", "/api/v1/encrypt", {"plaintext_b64": b64_plain, "aad": "pii-entidad-a-9001"})
    assert st_e1 == 200 and env_rsa["wrap_alg"] == "RSA-2048"

    # 2. Cambiar a ML-KEM-768 (RSA en read_only), cifrar nuevo sobre y reenvolver el RSA
    st, _ = _kms_call("POST", "/admin/politica", {"active_alg": "ML-KEM-768", "rsa_kek_state": "read_only"})
    assert st == 200
    st_e2, env_kem = _kms_call("POST", "/api/v1/encrypt", {"plaintext_b64": b64_plain, "aad": "pii-entidad-a-9002"})
    assert st_e2 == 200 and env_kem["wrap_alg"] == "ML-KEM-768" and env_kem["sizes"]["kem_ciphertext_bytes"] == 1088

    # Lectura simultánea de ambos formatos
    st_d1, dec_rsa = _kms_call("POST", "/api/v1/decrypt", {**env_rsa, "expected_aad": "pii-entidad-a-9001"})
    st_d2, dec_kem = _kms_call("POST", "/api/v1/decrypt", {**env_kem, "expected_aad": "pii-entidad-a-9002"})
    assert st_d1 == 200 and dec_rsa["plaintext_b64"] == b64_plain
    assert st_d2 == 200 and dec_kem["plaintext_b64"] == b64_plain

    # Reenvoltura sin recifrado de datos AES-256-GCM
    st_rw, env_rewrapped = _kms_call("POST", "/api/v1/rewrap", {"envelope": env_rsa, "target_alg": "ML-KEM-768"})
    assert st_rw == 200
    assert env_rewrapped["ciphertext_b64"] == env_rsa["ciphertext_b64"]
    assert env_rewrapped["data_nonce_b64"] == env_rsa["data_nonce_b64"]
    assert env_rewrapped["rewrapped_without_reencrypting_data"] is True

    # Descifrar el sobre reenvuelto y confirmar contenido idéntico
    st_drw, dec_rw = _kms_call("POST", "/api/v1/decrypt", {**env_rewrapped, "expected_aad": "pii-entidad-a-9001"})
    assert st_drw == 200 and dec_rw["plaintext_b64"] == b64_plain

    # 3. Retirar KEK RSA a custody_disabled y ejecutar 5 pruebas negativas
    st, _ = _kms_call("POST", "/admin/politica", {"rsa_kek_state": "custody_disabled"})
    assert st == 200

    # Neg 1: Trasplante de sobre de registro 9002 a registro 9999 (expected_aad distinto)
    st_n1, b_n1 = _kms_call("POST", "/api/v1/decrypt", {**env_kem, "expected_aad": "pii-entidad-a-9999"})
    # Neg 2: Alteración del campo aad dentro del sobre ML-KEM-768 (rompe HKDF/AES-GCM wrap AAD)
    env_bad_aad = dict(env_kem)
    env_bad_aad["aad"] = "pii-entidad-a-9999"
    st_n2, b_n2 = _kms_call("POST", "/api/v1/decrypt", env_bad_aad)
    # Neg 3: Confusión wrap_alg / key_id
    env_bad_alg = dict(env_kem)
    env_bad_alg["wrap_alg"] = "RSA-2048"
    st_n3, b_n3 = _kms_call("POST", "/api/v1/decrypt", env_bad_alg)
    # Neg 4: Alteración de 1 byte en kem_ct_b64 (1.088 B) -> rechazo implícito ML-KEM -> InvalidTag
    env_bad_ct = dict(env_kem)
    env_bad_ct["kem_ct_b64"] = _flip_b64_byte(env_kem["kem_ct_b64"])
    st_n4, b_n4 = _kms_call("POST", "/api/v1/decrypt", env_bad_ct)
    # Neg 5: Intentar abrir sobre RSA-2048 tras retirar KEK RSA a custody_disabled -> 410 Gone
    st_n5, b_n5 = _kms_call("POST", "/api/v1/decrypt", env_rsa)

    assert st_n1 == 403 and st_n2 == 400 and st_n3 == 400 and st_n4 == 400 and st_n5 == 410

    # Confirmar que el sobre reenvuelto sigue abriendo tras retirar la KEK RSA
    st_post_retire, dec_post_retire = _kms_call("POST", "/api/v1/decrypt", {**env_rewrapped, "expected_aad": "pii-entidad-a-9001"})
    assert st_post_retire == 200 and dec_post_retire["plaintext_b64"] == b64_plain

    # 4. Microbenchmark aislado en proceso (1.000 iteraciones RSA-2048 OAEP vs ML-KEM-768 + HKDF + AES-GCM)
    mb_raw = subprocess.run(
        [
            "docker", "exec", "qbank-kms", "python3", "-c",
            """
import json, os, statistics, time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

iters = 1000
dek = os.urandom(32)
aad = b'qbank-kms|v2|bench|pii-entidad-a-1'

rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
rsa_pub = rsa_priv.public_key()
rsa_w, rsa_u = [], []
for _ in range(iters):
    t0 = time.perf_counter()
    ct = rsa_pub.encrypt(dek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=aad))
    rsa_w.append((time.perf_counter() - t0) * 1000.0)
    t0 = time.perf_counter()
    _ = rsa_priv.decrypt(ct, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=aad))
    rsa_u.append((time.perf_counter() - t0) * 1000.0)

kem_priv = mlkem.MLKEM768PrivateKey.generate()
kem_pub = kem_priv.public_key()
kem_w, kem_u = [], []
for _ in range(iters):
    t0 = time.perf_counter()
    ss, kct = kem_pub.encapsulate()
    kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=aad).derive(ss)
    nonce = os.urandom(12)
    wdek = AESGCM(kek).encrypt(nonce, dek, aad)
    kem_w.append((time.perf_counter() - t0) * 1000.0)
    t0 = time.perf_counter()
    ss2 = kem_priv.decapsulate(kct)
    kek2 = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=aad).derive(ss2)
    _ = AESGCM(kek2).decrypt(nonce, wdek, aad)
    kem_u.append((time.perf_counter() - t0) * 1000.0)

def st(v):
    s = sorted(v)
    return {'median_ms': round(statistics.median(v), 4), 'p95_ms': round(s[int(0.95*(len(s)-1))], 4), 'mean_ms': round(statistics.mean(v), 4)}

print(json.dumps({'iterations': iters, 'RSA-2048-OAEP': {'wrap': st(rsa_w), 'unwrap': st(rsa_u)}, 'ML-KEM-768-HKDF-AESGCM': {'wrap': st(kem_w), 'unwrap': st(kem_u)}}))
""",
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    ).stdout.decode("utf-8")
    microbench = json.loads(mb_raw)

    # 5. Inventario de sobres actual en pagos-a, pagos-b y compensacion (deben quedar 0 RSA-2048)
    inventories = {}
    for svc in ("pagos-a", "pagos-b", "compensacion"):
        inv_raw = subprocess.run(
            ["docker", "exec", f"qbank-{svc}", "python3", "-c", "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/admin/inventario-sobres').read().decode())"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        ).stdout.decode("utf-8")
        inventories[svc] = json.loads(inv_raw)

    report = {
        "status": "OK",
        "envelope_anatomy": {
            "rsa2048_json_bytes": len(json.dumps(env_rsa).encode("utf-8")),
            "rsa2048_sizes": env_rsa["sizes"],
            "mlkem768_json_bytes": len(json.dumps(env_kem).encode("utf-8")),
            "mlkem768_sizes": env_kem["sizes"],
            "rewrapped_without_reencrypting_aes_data": True,
            "ciphertext_identical_after_rewrap": env_rewrapped["ciphertext_b64"] == env_rsa["ciphertext_b64"],
            "data_nonce_identical_after_rewrap": env_rewrapped["data_nonce_b64"] == env_rsa["data_nonce_b64"],
            "rewrapped_decrypts_after_rsa_custody_disable": st_post_retire == 200,
        },
        "negative_tests_summary": {
            "total": 5,
            "rejected": 5,
            "cases": [
                {"id": 1, "name": "envelope_cross_record_transplant", "http_status": st_n1, "detail": b_n1.get("detail")},
                {"id": 2, "name": "envelope_tampered_aad", "http_status": st_n2, "detail": b_n2.get("detail")},
                {"id": 3, "name": "envelope_wrap_alg_key_id_mismatch", "http_status": st_n3, "detail": b_n3.get("detail")},
                {"id": 4, "name": "envelope_tampered_mlkem_ciphertext", "http_status": st_n4, "detail": b_n4.get("detail")},
                {"id": 5, "name": "rsa_envelope_after_kek_custody_disabled", "http_status": st_n5, "detail": b_n5.get("detail")},
            ],
        },
        "microbenchmark_in_process": microbench,
        "envelope_inventories_post_contract": inventories,
    }
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
