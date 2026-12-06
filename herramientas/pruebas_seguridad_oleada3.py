#!/usr/bin/env python3
"""Ejecuta desde el host la suite completa de pruebas criptográficas, anti-rebaja,
manipulación, lote CMS mixto, lote histórico RSA-2048 y vuelta atrás de la Oleada 3.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_FILE = REPO_ROOT / "docs/evidencias/2026-12-06-oleada3-firmas/verificacion-oleada3.json"


def _exec_py(container: str, code: str, stdin_obj: dict | None = None) -> dict:
    raw_in = json.dumps(stdin_obj).encode("utf-8") if stdin_obj is not None else b""
    res = subprocess.run(
        ["docker", "exec", "-i", container, "python3", "-c", code],
        input=raw_in,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return json.loads(res.stdout.decode("utf-8"))


def _admin_policy(svc: str, payload: dict) -> dict:
    return _exec_py(
        f"qbank-{svc}",
        """
import json, sys, urllib.request
data = sys.stdin.read().encode('utf-8')
req = urllib.request.Request('http://127.0.0.1:8000/admin/politica', data=data, headers={'Content-Type':'application/json'}, method='POST')
with urllib.request.urlopen(req, timeout=15) as r:
    print(r.read().decode('utf-8'))
""",
        payload,
    )


def _local_http(svc: str, method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    out = _exec_py(
        f"qbank-{svc}",
        """
import json, sys, urllib.error, urllib.request
spec = json.loads(sys.stdin.read())
headers = {'Accept': 'application/json'}
data = None
if spec.get('body') is not None:
    data = json.dumps(spec['body']).encode('utf-8')
    headers['Content-Type'] = 'application/json'
if spec.get('token'):
    headers['Authorization'] = 'Bearer ' + spec['token']
req = urllib.request.Request('http://127.0.0.1:8000' + spec['path'], data=data, headers=headers, method=spec['method'])
try:
    with urllib.request.urlopen(req, timeout=30) as r:
        print(json.dumps({'status': r.status, 'body': json.loads(r.read().decode('utf-8'))}))
except urllib.error.HTTPError as e:
    raw = e.read().decode('utf-8', errors='replace')
    try:
        parsed = json.loads(raw)
    except Exception:
        parsed = {'raw': raw}
    print(json.dumps({'status': e.code, 'body': parsed}))
""",
        {"method": method, "path": path, "body": body, "token": token},
    )
    return int(out["status"]), out["body"]


def _gw_http(gateway: str, method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    res = subprocess.run(
        [
            "docker", "run", "--rm", "-i",
            "--network", "quantum-safe-crypto-banking_qbank_net",
            "-v", f"{REPO_ROOT}:/work:ro",
            "-v", "quantum-safe-crypto-banking_qbank_pki:/pki:ro",
            "qbank-servicio:0.1", "python3", "-c",
            """
import json, sys
sys.path.insert(0, '/work/herramientas')
from arnes_continuidad import OpenSSL36HTTPClient
spec = json.loads(sys.stdin.read())
cli = OpenSSL36HTTPClient('/pki/external/ca.crt', 'X25519MLKEM768')
st, hdrs, data = cli.request(spec['gw'], 8443, spec['method'], spec['path'], body=spec.get('body'), token=spec.get('token'), timeout=30.0)
print(json.dumps({'status': st, 'body': data}))
""",
        ],
        input=json.dumps({"gw": gateway, "method": method, "path": path, "body": body, "token": token}).encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    out = json.loads(res.stdout.decode("utf-8"))
    return int(out["status"]), out["body"]


def _flip_b64_byte(b64_str: str) -> str:
    raw = bytearray(base64.b64decode(b64_str))
    raw[len(raw) // 2] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def main() -> int:
    report: dict = {}

    # 1. Separación de claves de aplicación frente a certificados mTLS (Oleada 2)
    sep_res = subprocess.run(
        [
            "docker", "run", "--rm",
            "--network", "quantum-safe-crypto-banking_qbank_net",
            "-v", f"{REPO_ROOT}:/work:ro",
            "-v", "quantum-safe-crypto-banking_qbank_pki:/pki:ro",
            "qbank-servicio:0.1", "python3", "/work/herramientas/verificar_oleada3.py", "key-separation",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    report["key_separation"] = json.loads(sep_res.stdout.decode("utf-8"))
    assert report["key_separation"]["all_keys_distinct_from_mtls"] is True

    # 2. Preparar estado clásico inicial (con verificadores duales) para probar JWS y órdenes en vuelo
    _admin_policy("identidad", {"jws_sign_alg": "ES256", "jws_verify_algs": ["ES256", "ML-DSA-65"], "clear_cutover": True})
    _admin_policy("pagos-a", {"pacs_sign_alg": "ES256", "pacs_verify_algs": ["ES256", "ML-DSA-65"], "pacs_issuer_policy": {}, "jws_verify_algs": ["ES256", "ML-DSA-65"], "flush_jwks_cache": True})
    _admin_policy("pagos-b", {"pacs_sign_alg": "ES256", "pacs_verify_algs": ["ES256", "ML-DSA-65"], "pacs_issuer_policy": {}, "jws_verify_algs": ["ES256", "ML-DSA-65"], "flush_jwks_cache": True})
    _admin_policy("compensacion", {"cms_sign_alg": "RSA-2048"})

    # Emitir token ES256 pre-corte (vigente) y token ES256 caducado (ttl = -10)
    _, tok_es256_pre = _gw_http("pasarela-a", "POST", "/oauth/token", {
        "client_id": "qbank-moderno", "client_secret": "qbank-moderno-secret",
        "tenant": "entidad-a", "subject": "op-pre-corte", "ttl_seconds": 3600,
    })
    _, tok_b_es256 = _gw_http("pasarela-b", "POST", "/oauth/token", {
        "client_id": "qbank-moderno", "client_secret": "qbank-moderno-secret",
        "tenant": "entidad-b", "subject": "op-b-pre", "ttl_seconds": 3600,
    })
    _, tok_es256_expired = _gw_http("pasarela-a", "POST", "/oauth/token", {
        "client_id": "qbank-moderno", "client_secret": "qbank-moderno-secret",
        "tenant": "entidad-a", "subject": "op-caducado", "ttl_seconds": -10,
    })

    # Crear cuentas limpias para la prueba de lote histórico RSA y lote mixto ML-DSA-65
    _, cli_a = _gw_http("pasarela-a", "POST", "/api/v1/clientes", {
        "firstname": "Oleada3", "lastname": "EntA", "dni": "30000001A", "initial_deposit": "1000.00",
    }, token=tok_es256_pre["access_token"])
    _, cli_b = _gw_http("pasarela-b", "POST", "/api/v1/clientes", {
        "firstname": "Oleada3", "lastname": "EntB", "dni": "30000002B", "initial_deposit": "1000.00",
    }, token=tok_b_es256["access_token"])
    acc_a, acc_b = cli_a["account_id"], cli_b["account_id"]

    # Lote histórico clásico RSA-2048 (10 EUR A->B -> A=990, B=1010)
    st_o0, o0 = _gw_http("pasarela-a", "POST", "/api/v1/transferencias/interbancarias", {
        "from_account_id": acc_a, "to_account_id": acc_b, "amount": "10.00",
    }, token=tok_es256_pre["access_token"])
    assert st_o0 == 200 and o0["pacs_sig_alg"] == "ES256"
    st_hist, batch_hist_rsa = _gw_http("pasarela-a", "POST", "/compensacion/api/v1/lotes/cerrar", {})
    assert st_hist == 200 and batch_hist_rsa["cms_alg"] == "RSA-2048"

    # Orden en vuelo #1 (ES256, 40 EUR A->B) que quedará pendiente hasta liquidar con ML-DSA-65
    st_o1, o1 = _gw_http("pasarela-a", "POST", "/api/v1/transferencias/interbancarias", {
        "from_account_id": acc_a, "to_account_id": acc_b, "amount": "40.00",
    }, token=tok_es256_pre["access_token"])
    assert st_o1 == 200 and o1["pacs_sig_alg"] == "ES256"

    # 3. Migrar identidad a ML-DSA-65 (con cutover_ts = ahora + 1 s de margen respecto a tok_es256_pre)
    time.sleep(1.5)
    _admin_policy("identidad", {"jws_sign_alg": "ML-DSA-65", "jws_verify_algs": ["ES256", "ML-DSA-65"], "set_cutover_now": True})
    _admin_policy("pagos-a", {"flush_jwks_cache": True})
    _admin_policy("pagos-b", {"flush_jwks_cache": True})

    _, jwks_dual = _gw_http("pasarela-a", "GET", "/.well-known/jwks.json")
    _, tok_mldsa = _gw_http("pasarela-a", "POST", "/oauth/token", {
        "client_id": "qbank-moderno", "client_secret": "qbank-moderno-secret",
        "tenant": "entidad-a", "subject": "op-mldsa", "ttl_seconds": 3600,
    })
    _, tok_b_mldsa = _gw_http("pasarela-b", "POST", "/oauth/token", {
        "client_id": "qbank-moderno", "client_secret": "qbank-moderno-secret",
        "tenant": "entidad-b", "subject": "op-b-mldsa", "ttl_seconds": 3600,
    })
    assert tok_mldsa["alg"] == "ML-DSA-65" and tok_mldsa["signature_bytes"] == 3309

    # Pruebas JWS (válidos + negativos)
    st_jws_pre, b_jws_pre = _gw_http("pasarela-a", "GET", f"/api/v1/cuentas/{acc_a}/saldo", token=tok_es256_pre["access_token"])
    st_jws_new, b_jws_new = _gw_http("pasarela-a", "GET", f"/api/v1/cuentas/{acc_a}/saldo", token=tok_mldsa["access_token"])
    st_jws_exp, b_jws_exp = _gw_http("pasarela-a", "GET", f"/api/v1/cuentas/{acc_a}/saldo", token=tok_es256_expired["access_token"])

    # Manipulación criptográfica del payload del token ML-DSA-65 (JSON válido con sujeto alterado -> debe fallar firma)
    p0, p1, p2 = tok_mldsa["access_token"].split(".")
    pl_obj = json.loads(base64.urlsafe_b64decode(p1 + "=" * (-len(p1) % 4)).decode("utf-8"))
    pl_obj["sub"] = "atacante-suplantado"
    tampered_p1 = base64.urlsafe_b64encode(json.dumps(pl_obj, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")
    tok_tampered = f"{p0}.{tampered_p1}.{p2}"
    st_jws_tamp, b_jws_tamp = _gw_http("pasarela-a", "GET", f"/api/v1/cuentas/{acc_a}/saldo", token=tok_tampered)

    # Confusión kid/alg (alg=ES256 con kid=id-mldsa65-v1)
    _, tok_conf = _local_http("identidad", "POST", "/oauth/token", {
        "client_id": "qbank-moderno", "client_secret": "qbank-moderno-secret",
        "tenant": "entidad-a", "subject": "ataque-kid", "force_alg": "ES256", "force_kid": "id-mldsa65-v1",
    })
    st_jws_conf, b_jws_conf = _gw_http("pasarela-a", "GET", f"/api/v1/cuentas/{acc_a}/saldo", token=tok_conf["access_token"])

    # Ataque de rebaja JWS post-corte (token ES256 con iat >= cutover_ts)
    _, tok_downgrade = _local_http("identidad", "POST", "/oauth/token", {
        "client_id": "qbank-moderno", "client_secret": "qbank-moderno-secret",
        "tenant": "entidad-a", "subject": "ataque-rebaja", "force_alg": "ES256", "force_iat": int(time.time()) + 1,
    })
    st_jws_down, b_jws_down = _gw_http("pasarela-a", "GET", f"/api/v1/cuentas/{acc_a}/saldo", token=tok_downgrade["access_token"])

    assert st_jws_pre == 200 and st_jws_new == 200
    assert st_jws_exp == 401 and st_jws_tamp == 401 and st_jws_conf == 401 and st_jws_down == 401

    report["jws_checks"] = {
        "jwks_dual_kids": [k["kid"] for k in jwks_dual["keys"]],
        "es256_signature_bytes": tok_es256_pre["signature_bytes"],
        "es256_token_bytes": tok_es256_pre["token_bytes"],
        "mldsa65_signature_bytes": tok_mldsa["signature_bytes"],
        "mldsa65_token_bytes": tok_mldsa["token_bytes"],
        "sig_ratio_vs_es256": round(tok_mldsa["signature_bytes"] / tok_es256_pre["signature_bytes"], 2),
        "pre_cutover_es256_still_valid": {"http_status": st_jws_pre, "jws_alg": b_jws_pre.get("jws_alg")},
        "new_mldsa65_valid": {"http_status": st_jws_new, "jws_alg": b_jws_new.get("jws_alg")},
        "expired_token_rejected": {"http_status": st_jws_exp, "detail": b_jws_exp.get("detail")},
        "tampered_mldsa65_rejected": {"http_status": st_jws_tamp, "detail": b_jws_tamp.get("detail")},
        "kid_alg_confusion_rejected": {"http_status": st_jws_conf, "detail": b_jws_conf.get("detail")},
        "post_cutover_downgrade_rejected": {"http_status": st_jws_down, "detail": b_jws_down.get("detail")},
    }

    # 4. Canario en pagos-a (ML-DSA-65) + política anti-rebaja por emisor en pagos-b
    _admin_policy("pagos-a", {"pacs_sign_alg": "ML-DSA-65"})
    _admin_policy("pagos-b", {"pacs_issuer_policy": {"entidad-a": ["ML-DSA-65"], "entidad-b": ["ES256", "ML-DSA-65"]}})

    # Orden #2 (ML-DSA-65, 25 EUR A->B desde canario pagos-a)
    st_o2, o2 = _gw_http("pasarela-a", "POST", "/api/v1/transferencias/interbancarias", {
        "from_account_id": acc_a, "to_account_id": acc_b, "amount": "25.00",
    }, token=tok_mldsa["access_token"])
    assert st_o2 == 200 and o2["pacs_sig_alg"] == "ML-DSA-65" and o2["pacs_sig_bytes"] == 3309

    # Orden #3 (ES256, 15 EUR B->A desde pagos-b aún clásico durante canario)
    st_o3, o3 = _gw_http("pasarela-b", "POST", "/api/v1/transferencias/interbancarias", {
        "from_account_id": acc_b, "to_account_id": acc_a, "amount": "15.00",
    }, token=tok_b_mldsa["access_token"])
    assert st_o3 == 200 and o3["pacs_sig_alg"] == "ES256"

    # Prueba negativa anti-rebaja por emisor en pacs.008: firma ES256 genuina de entidad-a (claves vivas) enviada a pagos-b
    st_mk1, forged_es256_pacs = _local_http("pagos-a", "POST", "/admin/firmar-pacs-muestra", {
        "end_to_end_id": "E2E-DOWNGRADE-TEST-01",
        "from_account_id": acc_a,
        "to_account_id": acc_b,
        "amount": "5.00",
        "alg": "ES256",
        "tamper_xml": False,
    })
    assert st_mk1 == 200
    st_pacs_down, b_pacs_down = _local_http("pagos-b", "POST", "/api/v1/pacs008/recibir", forged_es256_pacs)
    assert st_pacs_down == 403, f"Esperaba 403 en rebaja pacs.008, obtenido {st_pacs_down}: {b_pacs_down}"

    # Prueba negativa de manipulación de XML pacs.008 ML-DSA-65 (firma genuina ML-DSA-65 con importe alterado en el XML)
    st_mk2, tampered_mldsa_pacs = _local_http("pagos-a", "POST", "/admin/firmar-pacs-muestra", {
        "end_to_end_id": "E2E-TAMPER-TEST-01",
        "from_account_id": acc_a,
        "to_account_id": acc_b,
        "amount": "5.00",
        "alg": "ML-DSA-65",
        "tamper_xml": True,
    })
    assert st_mk2 == 200
    st_pacs_tamp, b_pacs_tamp = _local_http("pagos-b", "POST", "/api/v1/pacs008/recibir", tampered_mldsa_pacs)
    assert st_pacs_tamp == 400, f"Esperaba 400 en manipulación pacs.008, obtenido {st_pacs_tamp}: {b_pacs_tamp}"

    # 5. Extender pagos-b y compensación a ML-DSA-65 y cerrar lote MIXTO (2 ES256 + 2 ML-DSA-65)
    _admin_policy("pagos-b", {"pacs_sign_alg": "ML-DSA-65"})
    _admin_policy("pagos-a", {"pacs_issuer_policy": {"entidad-a": ["ML-DSA-65"], "entidad-b": ["ML-DSA-65"]}})
    _admin_policy("pagos-b", {"pacs_issuer_policy": {"entidad-a": ["ML-DSA-65"], "entidad-b": ["ML-DSA-65"]}})
    _admin_policy("compensacion", {"cms_sign_alg": "ML-DSA-65"})

    # Orden #4 (ML-DSA-65, 10 EUR B->A)
    st_o4, o4 = _gw_http("pasarela-b", "POST", "/api/v1/transferencias/interbancarias", {
        "from_account_id": acc_b, "to_account_id": acc_a, "amount": "10.00",
    }, token=tok_b_mldsa["access_token"])
    assert st_o4 == 200 and o4["pacs_sig_alg"] == "ML-DSA-65"

    # Cierre del lote MIXTO (órdenes: 40 A->B [ES256], 25 A->B [ML-DSA-65], 15 B->A [ES256], 10 B->A [ML-DSA-65] -> neto A=-40, B=+40)
    st_mix, batch_mix_mldsa = _gw_http("pasarela-a", "POST", "/compensacion/api/v1/lotes/cerrar", {})
    assert st_mix == 200 and batch_mix_mldsa["cms_alg"] == "ML-DSA-65"
    assert batch_mix_mldsa["pacs_algs_counts"] == {"ES256": 2, "ML-DSA-65": 2}
    assert batch_mix_mldsa["net_positions"] == {"entidad-a": "-40.00", "entidad-b": "40.00"}

    # Comprobar saldos exactos en Fineract (1000 - 10 - 40 = 950 en A; 1000 + 10 + 40 = 1050 en B)
    _, bal_a = _gw_http("pasarela-a", "GET", f"/api/v1/cuentas/{acc_a}/saldo", token=tok_mldsa["access_token"])
    _, bal_b = _gw_http("pasarela-b", "GET", f"/api/v1/cuentas/{acc_b}/saldo", token=tok_b_mldsa["access_token"])
    assert bal_a["balance"] == "950.00" and bal_b["balance"] == "1050.00"

    # Inspección OpenSSL del lote CMS ML-DSA-65 (-md sha512 y signedAttrs presentes, NO CMS_NOATTR)
    cms_b64_tmp = Path("/tmp/qbank-cms-mix.b64")
    cms_b64_tmp.write_text(batch_mix_mldsa["cms_der_b64"], encoding="utf-8")
    cms_insp = json.loads(
        subprocess.run(
            [
                "docker", "run", "--rm",
                "-v", f"{REPO_ROOT}:/work:ro",
                "-v", "/tmp/qbank-cms-mix.b64:/tmp/cms.b64:ro",
                "qbank-servicio:0.1", "python3", "/work/herramientas/verificar_oleada3.py", "cms-inspect", "/tmp/cms.b64",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        ).stdout.decode("utf-8")
    )
    cms_b64_tmp.unlink(missing_ok=True)
    assert cms_insp["has_signed_attrs"] and cms_insp["uses_sha512"] and cms_insp["uses_mldsa65"]

    # Idempotencia por batch_id sobre el lote mixto ML-DSA-65
    st_idem, b_idem = _gw_http("pasarela-a", "POST", "/api/v1/liquidacion/aplicar", {
        "batch_id": batch_mix_mldsa["batch_id"],
        "cms_alg": "ML-DSA-65",
        "cms_der_b64": batch_mix_mldsa["cms_der_b64"],
    })
    assert st_idem == 200 and b_idem["already_settled"] is True and b_idem["applied_movements"] == 0

    # Verificación de lote histórico clásico RSA-2048 después de migrar a ML-DSA-65
    st_hist_ver, b_hist_ver = _gw_http("pasarela-a", "POST", "/api/v1/liquidacion/aplicar", {
        "batch_id": batch_hist_rsa["batch_id"],
        "cms_alg": "RSA-2048",
        "cms_der_b64": batch_hist_rsa["cms_der_b64"],
    })
    assert st_hist_ver == 200 and b_hist_ver["already_settled"] is True

    # Prueba negativa de manipulación de 1 byte del lote CMS ML-DSA-65
    st_cms_tamp, b_cms_tamp = _gw_http("pasarela-a", "POST", "/api/v1/liquidacion/aplicar", {
        "batch_id": batch_mix_mldsa["batch_id"],
        "cms_alg": "ML-DSA-65",
        "cms_der_b64": _flip_b64_byte(batch_mix_mldsa["cms_der_b64"]),
    })
    assert st_cms_tamp == 400

    report["pacs_and_cms_checks"] = {
        "pacs_es256_sig_bytes": o1["pacs_sig_bytes"],
        "pacs_mldsa65_sig_bytes": o2["pacs_sig_bytes"],
        "pacs_sig_ratio_vs_es256": round(o2["pacs_sig_bytes"] / o1["pacs_sig_bytes"], 2),
        "pacs_per_issuer_downgrade_rejected": {"http_status": st_pacs_down, "detail": b_pacs_down.get("detail")},
        "pacs_tampered_xml_rejected": {"http_status": st_pacs_tamp, "detail": b_pacs_tamp.get("detail")},
        "mixed_cms_batch": {
            "batch_id": batch_mix_mldsa["batch_id"],
            "cms_alg": batch_mix_mldsa["cms_alg"],
            "orders_count": batch_mix_mldsa["orders_count"],
            "pacs_algs_counts": batch_mix_mldsa["pacs_algs_counts"],
            "net_positions": batch_mix_mldsa["net_positions"],
            "cms_der_bytes": batch_mix_mldsa["cms_der_bytes"],
            "openssl_inspection": cms_insp,
            "fineract_balances_after": {"entidad_a": bal_a["balance"], "entidad_b": bal_b["balance"]},
            "idempotent_replay_ok": b_idem["already_settled"] and b_idem["applied_movements"] == 0,
        },
        "historical_rsa2048_cms_still_verifies": {
            "batch_id": batch_hist_rsa["batch_id"],
            "cms_der_bytes": batch_hist_rsa["cms_der_bytes"],
            "http_status": st_hist_ver,
            "already_settled": b_hist_ver["already_settled"],
        },
        "cms_tampered_der_rejected": {"http_status": st_cms_tamp, "detail": b_cms_tamp.get("detail", "")[:140]},
    }

    # 6. Prueba de vuelta atrás controlada: reanudar emisión clásica manteniendo verificables los artefactos ML-DSA-65
    _admin_policy("pagos-a", {"pacs_issuer_policy": {}})
    _admin_policy("pagos-b", {"pacs_issuer_policy": {}})
    _admin_policy("identidad", {"jws_sign_alg": "ES256", "jws_verify_algs": ["ES256", "ML-DSA-65"], "clear_cutover": True})
    _admin_policy("pagos-a", {"pacs_sign_alg": "ES256", "flush_jwks_cache": True})
    _admin_policy("pagos-b", {"pacs_sign_alg": "ES256", "flush_jwks_cache": True})
    _admin_policy("compensacion", {"cms_sign_alg": "RSA-2048"})

    # (a) Nuevas emisiones clásicas OK tras reversión
    _, tok_rb_es256 = _gw_http("pasarela-a", "POST", "/oauth/token", {
        "client_id": "qbank-moderno", "client_secret": "qbank-moderno-secret",
        "tenant": "entidad-a", "subject": "op-rb", "ttl_seconds": 3600,
    })
    st_rb_ord, rb_ord = _gw_http("pasarela-a", "POST", "/api/v1/transferencias/interbancarias", {
        "from_account_id": acc_a, "to_account_id": acc_b, "amount": "5.00",
    }, token=tok_rb_es256["access_token"])
    st_rb_cms, rb_cms = _gw_http("pasarela-a", "POST", "/compensacion/api/v1/lotes/cerrar", {})

    # (b) Artefactos ML-DSA-65 emitidos durante el canario siguen verificando tras la vuelta atrás
    st_rb_mldsa_tok, _ = _gw_http("pasarela-a", "GET", f"/api/v1/cuentas/{acc_a}/saldo", token=tok_mldsa["access_token"])
    st_rb_mldsa_cms, b_rb_mldsa_cms = _gw_http("pasarela-a", "POST", "/api/v1/liquidacion/aplicar", {
        "batch_id": batch_mix_mldsa["batch_id"],
        "cms_alg": "ML-DSA-65",
        "cms_der_b64": batch_mix_mldsa["cms_der_b64"],
    })
    assert tok_rb_es256["alg"] == "ES256" and st_rb_ord == 200 and rb_ord["pacs_sig_alg"] == "ES256"
    assert st_rb_cms == 200 and rb_cms["cms_alg"] == "RSA-2048"
    assert st_rb_mldsa_tok == 200 and st_rb_mldsa_cms == 200 and b_rb_mldsa_cms["already_settled"] is True

    report["rollback_verification"] = {
        "new_es256_token_ok": tok_rb_es256["alg"] == "ES256",
        "new_es256_pacs_ok": st_rb_ord == 200 and rb_ord["pacs_sig_alg"] == "ES256",
        "new_rsa2048_cms_ok": st_rb_cms == 200 and rb_cms["cms_alg"] == "RSA-2048",
        "canary_mldsa65_token_still_verifies": st_rb_mldsa_tok == 200,
        "canary_mldsa65_cms_still_verifies": st_rb_mldsa_cms == 200 and b_rb_mldsa_cms["already_settled"],
    }

    # 7. Restaurar estado final validado de Oleada 3 (todo en ML-DSA-65 + política anti-rebaja estricta)
    _admin_policy("identidad", {"jws_sign_alg": "ML-DSA-65", "jws_verify_algs": ["ES256", "ML-DSA-65"], "set_cutover_now": True})
    _admin_policy("pagos-a", {"pacs_sign_alg": "ML-DSA-65", "pacs_issuer_policy": {"entidad-a": ["ML-DSA-65"], "entidad-b": ["ML-DSA-65"]}, "flush_jwks_cache": True})
    _admin_policy("pagos-b", {"pacs_sign_alg": "ML-DSA-65", "pacs_issuer_policy": {"entidad-a": ["ML-DSA-65"], "entidad-b": ["ML-DSA-65"]}, "flush_jwks_cache": True})
    _admin_policy("compensacion", {"cms_sign_alg": "ML-DSA-65"})

    report["negative_tests_summary"] = {
        "total": 7,
        "rejected": 7,
        "cases": [
            {"id": 1, "name": "jws_expired_token", "http_status": st_jws_exp},
            {"id": 2, "name": "jws_tampered_payload", "http_status": st_jws_tamp},
            {"id": 3, "name": "jws_kid_alg_confusion", "http_status": st_jws_conf},
            {"id": 4, "name": "jws_post_cutover_downgrade", "http_status": st_jws_down},
            {"id": 5, "name": "pacs008_per_issuer_downgrade", "http_status": st_pacs_down},
            {"id": 6, "name": "pacs008_tampered_xml", "http_status": st_pacs_tamp},
            {"id": 7, "name": "cms_tampered_der", "http_status": st_cms_tamp},
        ],
    }

    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"status": "OK", **report}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
