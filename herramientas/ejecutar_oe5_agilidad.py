#!/usr/bin/env python3
"""Ejecuta y documenta las pruebas de cripto-agilidad OE5 (Fase 7 · Issue #9).

Verifica los cambios de algoritmo puramente por configuración/operación con
0 líneas modificadas en el código de negocio (`servicios/`), midiendo ventana
de cambio, canal/objeto efectivo, pruebas funcionales (5 flujos + heredado)
y vuelta verificada al estado poscuántico de referencia tras cada ensayo:

  - 1  : ML-KEM-768 -> ML-KEM-1024 (SecP384r1MLKEM1024) en TLS externo e interno
  - 2  : ML-KEM-768 -> ML-KEM-1024 en el KMS (coexistencia + reenvoltura CAS)
  - 3a : ML-DSA-65 -> SLH-DSA-SHA2-128f (RFC 9814) en CMS (JWS sigue ML-DSA-65)
  - 3b : ML-DSA-65 -> SLH-DSA-SHA2-128f como CA raíz PKI mTLS (+ hojas ML-DSA-65)
         y documentación empírica del límite de hoja TLS 1.3 SLH-DSA en OpenSSL 3.6.5
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs/evidencias/2026-12-06-oe5-agilidad"
DOCKER_NET = "quantum-safe-crypto-banking_qbank_net"
PKI_VOL = "quantum-safe-crypto-banking_qbank_pki"
# Árbol Git de servicios/ que los ensayos no deben modificar (git rev-parse HEAD:servicios). Identifica el
# contenido y no depende del historial. La evidencia publicada se obtuvo sobre 9c55673; desde entonces solo
# cambió identidad/app.py, que ahora exige las credenciales de cliente.
SERVICIOS_TREE = "abbcb6a040c43912e010ba7bc9da162a28ec2af2"

GATEWAYS = ["pasarela-a", "pasarela-b"]
SIDECARS = ["kms", "identidad", "compensacion", "pagos-a", "pagos-b"]
ALL_NODES = SIDECARS + GATEWAYS


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def run_cmd(cmd: list[str], *, check: bool = True, input_bytes: bytes | None = None, timeout: int = 240) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
        timeout=timeout,
    )


def verify_zero_business_code_diff() -> dict:
    head = run_cmd(["git", "rev-parse", "HEAD"]).stdout.decode().strip()
    head_tree = run_cmd(["git", "rev-parse", "HEAD:servicios"]).stdout.decode().strip()
    # Si el árbol de HEAD es el de referencia, el diff contra HEAD es el diff contra la referencia
    diff_out = run_cmd(["git", "diff", "HEAD", "--", "servicios/"]).stdout.decode()
    status_svc = run_cmd(["git", "status", "--porcelain", "--", "servicios/"]).stdout.decode().strip()
    return {
        "baseline_tree": SERVICIOS_TREE,
        "head_tree": head_tree,
        "head_commit": head,
        "servicios_diff_lines": len(diff_out.splitlines()) if diff_out else 0,
        "servicios_working_tree_clean": status_svc == "",
        "zero_business_lines_modified": (head_tree == SERVICIOS_TREE and status_svc == ""),
    }


def run_functional_flows(out_json_name: str | None = None, internal_identity: str = "/pki/internal/compensacion") -> dict:
    """Ejecuta pruebas/test_flujos_linea_base.py (5 flujos + cliente heredado) sobre la pila activa."""
    cmd = [
        "docker", "run", "--rm",
        "--network", DOCKER_NET,
        "-e", f"QBANK_IDENTIDAD_INTERNA={internal_identity}",
        "-v", f"{PKI_VOL}:/pki:ro",
        "-v", f"{ROOT}:/work:ro",
        "qbank-servicio:0.1",
        "python3", "/work/pruebas/test_flujos_linea_base.py",
    ]
    res = run_cmd(cmd, timeout=180)
    data = json.loads(res.stdout.decode("utf-8"))
    if out_json_name:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        (OUT_DIR / out_json_name).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return data


def probe_tls_wire(host: str, port: int, *, mtls: bool, groups: str, ca_file: str | None = None,
                   cert_file: str | None = None, key_file: str | None = None, path: str = "/health") -> dict:
    """Inspecciona en el cable TLS 1.3 (ClientHello/ServerHello/key_share/cabeceras) usando OpenSSL 3.6.5."""
    ca = ca_file or ("/pki/internal/trust-bundle.crt" if mtls else "/pki/external/ca.crt")
    c_crt = cert_file or "/pki/internal/pasarela-a.crt"
    c_key = key_file or "/pki/internal/pasarela-a.key"
    py_probe = f"""
import json, re, subprocess, time
req = b"GET {path} HTTP/1.1\\r\\nHost: {host}\\r\\nConnection: close\\r\\n\\r\\n"
cmd = [
    "/opt/openssl/bin/openssl", "s_client",
    "-connect", "{host}:{port}", "-servername", "{host}",
    "-tls1_3", "-groups", "{groups}", "-CAfile", "{ca}",
    "-msg", "-ign_eof",
]
if {mtls!r}:
    cmd.extend(["-cert", "{c_crt}", "-key", "{c_key}"])
t0 = time.perf_counter()
p = subprocess.run(cmd, input=req, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
dt_ms = (time.perf_counter() - t0) * 1000.0
txt = p.stdout.decode(errors="replace") + "\\n" + p.stderr.decode(errors="replace")

def find(pat):
    m = re.search(pat, txt, re.MULTILINE)
    return m.group(1).strip() if m else None

# ClientHello / ServerHello / total handshake bytes from -msg
ch_m = re.search(r">>> TLS 1\\.3, Handshake \\[length ([0-9a-f]+)\\], ClientHello", txt)
sh_blocks = re.findall(
    r"<<< TLS 1\\.3, Handshake \\[length ([0-9a-f]+)\\], ServerHello\\s*\\n((?:\\s+[0-9a-f]{{2}}(?:\\s+[0-9a-f]{{2}})*\\s*\\n)+)",
    txt,
)
hrr = 0
sh_len = None
ks_hex = None
ks_bytes = None
for hexlen, blk in sh_blocks:
    raw = bytes.fromhex(" ".join(blk.split()))
    if len(raw) >= 38 and raw[6:38] == bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"):
        hrr += 1
        continue
    sh_len = int(hexlen, 16)
    pos = 38
    sid_len = raw[pos]; pos += 1 + sid_len + 2 + 1
    ext_total = int.from_bytes(raw[pos:pos+2], "big"); pos += 2
    end = min(len(raw), pos + ext_total)
    while pos + 4 <= end:
        et = int.from_bytes(raw[pos:pos+2], "big")
        el = int.from_bytes(raw[pos+2:pos+4], "big")
        ed = raw[pos+4:pos+4+el]; pos += 4 + el
        if et == 0x0033 and len(ed) >= 4:
            ks_hex = f"0x{{int.from_bytes(ed[0:2], 'big'):04x}}"
            ks_bytes = int.from_bytes(ed[2:4], "big")

# Sum handshake messages excluding NewSessionTicket
hs_msgs = re.findall(r"(?:>>>|<<<) TLS 1\\.3, Handshake \\[length ([0-9a-f]+)\\], (\\w+)", txt)
total_hs_no_tickets = sum(int(l, 16) for l, kind in hs_msgs if kind != "NewSessionTicket")
total_hs_with_tickets = sum(int(l, 16) for l, _ in hs_msgs)

print(json.dumps({{
    "target": "{host}:{port}",
    "mtls": {mtls!r},
    "offered_groups": "{groups}",
    "rc": p.returncode,
    "protocol": find(r"^\\s*Protocol\\s*:\\s*(.+)$"),
    "cipher": find(r"^\\s*Cipher\\s*:\\s*(.+)$"),
    "negotiated_group": find(r"(?:Negotiated TLS1\\.3 group|Peer Temp Key|Server Temp Key):\\s*(.+)$"),
    "peer_signature_type": find(r"^\\s*Peer signature type:\\s*(.+)$"),
    "verify": find(r"Verify return code:\\s*(.+)$"),
    "http_status": find(r"^(HTTP/1\\.1\\s+\\d+[^\\r\\n]*)$"),
    "x_tls_curve_header": find(r"^X-TLS-Curve:\\s*([^\\r\\n]+)$"),
    "client_hello_bytes": int(ch_m.group(1), 16) if ch_m else None,
    "server_hello_bytes": sh_len,
    "server_key_share_hex": ks_hex,
    "server_key_exchange_bytes": ks_bytes,
    "hello_retry_requests": hrr,
    "handshake_bytes_no_tickets": total_hs_no_tickets,
    "handshake_bytes_with_tickets": total_hs_with_tickets,
    "single_probe_ms": round(dt_ms, 2),
}}))
"""
    res = run_cmd([
        "docker", "run", "--rm",
        "--network", DOCKER_NET,
        "-v", f"{PKI_VOL}:/pki:ro",
        "qbank-referencia:0.1",
        "python3", "-c", py_probe,
    ], timeout=40)
    return json.loads(res.stdout.decode("utf-8"))


def bench_handshakes(host: str, port: int, *, mtls: bool, groups: str, count: int = 200, warmup: int = 20) -> dict:
    """Mide latencia de handshakes frescos TLS 1.3 (sin reanudación) vía OpenSSL 3.6.5 ctypes."""
    py_bench = f"""
import json, sys
sys.path.insert(0, "/work/herramientas")
from medir_tls_handshakes import benchmark_handshakes
res = benchmark_handshakes(
    host="{host}", port={port},
    cafile="/pki/internal/trust-bundle.crt" if {mtls!r} else "/pki/external/ca.crt",
    certfile="/pki/internal/pasarela-a.crt" if {mtls!r} else None,
    keyfile="/pki/internal/pasarela-a.key" if {mtls!r} else None,
    groups="{groups}",
    count={count}, warmup={warmup},
)
print(json.dumps(res))
"""
    res = run_cmd([
        "docker", "run", "--rm",
        "--network", DOCKER_NET,
        "-v", f"{PKI_VOL}:/pki:ro",
        "-v", f"{ROOT}:/work:ro",
        "qbank-referencia:0.1",
        "python3", "-c", py_bench,
    ], timeout=120)
    return json.loads(res.stdout.decode("utf-8"))


def docker_exec_http(container: str, method: str, url: str, body: dict | None = None) -> tuple[int, dict]:
    payload = json.dumps(body) if body is not None else ""
    py = f"""
import json, urllib.request, urllib.error
data = {payload!r}.encode("utf-8") if {body is not None!r} else None
headers = {{"Content-Type": "application/json"}} if data is not None else {{}}
req = urllib.request.Request({url!r}, data=data, headers=headers, method={method!r})
try:
    with urllib.request.urlopen(req, timeout=30) as r:
        print(json.dumps({{"status": r.status, "body": json.loads(r.read().decode())}}))
except urllib.error.HTTPError as e:
    print(json.dumps({{"status": e.code, "body": e.read().decode(errors="replace")}}))
"""
    res = run_cmd(["docker", "exec", "-i", container, "python3", "-c", py], timeout=60)
    out = json.loads(res.stdout.decode("utf-8"))
    return out["status"], out["body"]


def apply_tls_all(ext_groups: str, int_groups: str) -> None:
    for sc in SIDECARS:
        run_cmd(["bash", "herramientas/aplicar_tls_vivo.sh", "sidecar", sc, int_groups, int_groups])
    for gw in GATEWAYS:
        run_cmd(["bash", "herramientas/aplicar_tls_vivo.sh", "gateway", gw, ext_groups, int_groups])


# ---------------------------------------------------------------------------
# ENSAYO 1 · ML-KEM-768 -> ML-KEM-1024 (SecP384r1MLKEM1024) en TLS ext e int
# ---------------------------------------------------------------------------
def run_trial_1_tls_mlkem1024() -> dict:
    print("\n=== [OE5 · Ensayo 1] ML-KEM-768 -> SecP384r1MLKEM1024 en TLS externo e interno ===")
    before_ext = probe_tls_wire("pasarela-a", 8443, mtls=False, groups="X25519MLKEM768")
    before_int = probe_tls_wire("kms", 9443, mtls=True, groups="X25519MLKEM768")
    before_bench_ext = bench_handshakes("pasarela-a", 8443, mtls=False, groups="X25519MLKEM768", count=200, warmup=20)
    before_bench_int = bench_handshakes("kms", 9443, mtls=True, groups="X25519MLKEM768", count=200, warmup=20)

    win_start = utc_now()
    t0 = time.perf_counter()
    # Cambio en vivo por configuración nginx (-s reload), 0 reinicios
    apply_tls_all("SecP384r1MLKEM1024:X25519", "SecP384r1MLKEM1024")
    apply_sec = round(time.perf_counter() - t0, 3)

    probes_after = []
    for gw in GATEWAYS:
        probes_after.append(probe_tls_wire(gw, 8443, mtls=False, groups="SecP384r1MLKEM1024"))
    probes_after.append(probe_tls_wire("pasarela-a", 8443, mtls=False, groups="X25519"))
    for sc in SIDECARS:
        probes_after.append(probe_tls_wire(sc, 9443, mtls=True, groups="SecP384r1MLKEM1024"))

    # Verificar también que un cliente X25519MLKEM768 antiguo es rechazado en mTLS interno estricto SecP384r1MLKEM1024
    neg_old_group = probe_tls_wire("kms", 9443, mtls=True, groups="X25519MLKEM768")

    after_bench_ext = bench_handshakes("pasarela-a", 8443, mtls=False, groups="SecP384r1MLKEM1024", count=200, warmup=20)
    after_bench_int = bench_handshakes("kms", 9443, mtls=True, groups="SecP384r1MLKEM1024", count=200, warmup=20)

    # Flujos funcionales completos (5 flujos bancarios + cliente heredado)
    flows_during = run_functional_flows("flujos-oe5-1-tls-mlkem1024.json")

    win_end = utc_now()
    win_total_sec = round(time.perf_counter() - t0, 3)

    # Restaurar estado de referencia (X25519MLKEM768)
    t_rest = time.perf_counter()
    apply_tls_all("X25519MLKEM768:X25519", "X25519MLKEM768")
    restore_sec = round(time.perf_counter() - t_rest, 3)
    restored_ext = probe_tls_wire("pasarela-a", 8443, mtls=False, groups="X25519MLKEM768")
    restored_int = probe_tls_wire("kms", 9443, mtls=True, groups="X25519MLKEM768")

    # Assertions
    for p in probes_after:
        if p["offered_groups"] == "SecP384r1MLKEM1024":
            assert p["negotiated_group"] == "SecP384r1MLKEM1024", f"Fallo grupo en {p}"
            assert p["server_key_share_hex"] == "0x11ed", f"Fallo key_share hex en {p}"
            assert p["hello_retry_requests"] == 0, f"HRR inesperado en {p}"
            assert "0 (ok)" in (p["verify"] or ""), f"Verify fallo en {p}"
        else:
            assert (p["negotiated_group"] or "").startswith("X25519") and p["server_key_share_hex"] == "0x001d", f"Fallo heredado X25519 en {p}"
    assert neg_old_group["rc"] != 0 or neg_old_group["negotiated_group"] is None, "mTLS estricto debia rechazar X25519MLKEM768"
    assert flows_during["summary"]["passed"] == flows_during["summary"]["total"] == 6, "Flujos funcionales fallaron en Ensayo 1"
    assert restored_ext["negotiated_group"] == "X25519MLKEM768" and restored_int["negotiated_group"] == "X25519MLKEM768"

    result = {
        "trial": "1_tls_mlkem1024",
        "title": "ML-KEM-768 -> ML-KEM-1024 (SecP384r1MLKEM1024) en TLS externo e interno",
        "config_before": {"external_groups": "X25519MLKEM768:X25519", "internal_groups": "X25519MLKEM768"},
        "config_after": {"external_groups": "SecP384r1MLKEM1024:X25519", "internal_groups": "SecP384r1MLKEM1024"},
        "operational_scope": "Recarga en caliente de 7 configuraciones nginx (nginx -s reload); 0 reinicios, 0 cambios de claves/certificados, 0 líneas de negocio.",
        "window": {
            "start_utc": win_start,
            "end_utc": win_end,
            "config_apply_seconds": apply_sec,
            "total_trial_seconds": win_total_sec,
            "restore_seconds": restore_sec,
        },
        "wire_before": {"external": before_ext, "internal_mtls": before_int},
        "wire_after_all_endpoints": probes_after,
        "negative_control_old_group_rejected_on_strict_mtls": {
            "offered_groups": "X25519MLKEM768",
            "rejected": neg_old_group["rc"] != 0 or neg_old_group["negotiated_group"] is None,
            "rc": neg_old_group["rc"],
        },
        "handshake_benchmark_200": {
            "external_x25519mlkem768": before_bench_ext,
            "external_secp384r1mlkem1024": after_bench_ext,
            "internal_mtls_x25519mlkem768": before_bench_int,
            "internal_mtls_secp384r1mlkem1024": after_bench_int,
        },
        "functional_flows_during_trial": {
            "summary": flows_during["summary"],
            "checks": list(flows_during["checks"].keys()),
            "jwks_active_alg": flows_during["topology_health"]["jwks_active_alg"],
            "pasarela_a_external_groups": flows_during["topology_health"]["pasarela_a"]["external_groups"],
            "pasarela_a_internal_groups": flows_during["topology_health"]["pasarela_a"]["internal_groups"],
        },
        "restored_reference_verified": {
            "external_group": restored_ext["negotiated_group"],
            "internal_group": restored_int["negotiated_group"],
        },
    }
    print(f"  OK · apply={apply_sec}s, ext_key_exch={probes_after[0]['server_key_exchange_bytes']}B (0x11ed), mTLS_p50={after_bench_int['latency_ms']['median']}ms, flows=6/6")
    return result


# ---------------------------------------------------------------------------
# ENSAYO 2 · ML-KEM-768 -> ML-KEM-1024 en el KMS
# ---------------------------------------------------------------------------
def run_trial_2_kms_mlkem1024() -> dict:
    print("\n=== [OE5 · Ensayo 2] ML-KEM-768 -> ML-KEM-1024 en el KMS ===")
    st0, health_before = docker_exec_http("qbank-kms", "GET", "http://127.0.0.1:8000/health")
    assert st0 == 200 and health_before["active_alg"] == "ML-KEM-768"

    # Crear dato de control previo cifrado con ML-KEM-768
    sample_old_plain = "OE5-KMS-PRE-MLKEM768|ES9121000418450200051332|Titular Prueba"
    st_e1, env_old_768 = docker_exec_http(
        "qbank-kms", "POST", "http://127.0.0.1:8000/api/v1/encrypt",
        {"plaintext_b64": base64.b64encode(sample_old_plain.encode()).decode(), "aad": "oe5:pre-mlkem768"},
    )
    assert st_e1 == 200 and env_old_768["wrap_alg"] == "ML-KEM-768"
    env_old_768_bytes = len(json.dumps(env_old_768).encode("utf-8"))
    kem_ct_768_bytes = len(base64.b64decode(env_old_768["kem_ct_b64"]))

    win_start = utc_now()
    t0 = time.perf_counter()
    # Conmutar política activa del KMS en caliente a ML-KEM-1024 (0 reinicios)
    st_p1, pol_1024 = docker_exec_http(
        "qbank-kms", "POST", "http://127.0.0.1:8000/admin/politica",
        {"active_alg": "ML-KEM-1024"},
    )
    assert st_p1 == 200 and pol_1024["active_alg"] == "ML-KEM-1024"
    apply_sec = round(time.perf_counter() - t0, 3)

    # 1. Cifrar dato nuevo bajo ML-KEM-1024
    sample_new_plain = "OE5-KMS-NEW-MLKEM1024|ES7600491500051234567892|Titular Nivel 5"
    st_e2, env_new_1024 = docker_exec_http(
        "qbank-kms", "POST", "http://127.0.0.1:8000/api/v1/encrypt",
        {"plaintext_b64": base64.b64encode(sample_new_plain.encode()).decode(), "aad": "oe5:new-mlkem1024"},
    )
    assert st_e2 == 200 and env_new_1024["wrap_alg"] == "ML-KEM-1024" and env_new_1024["key_id"] == "kek-mlkem1024-v1"
    env_new_1024_bytes = len(json.dumps(env_new_1024).encode("utf-8"))
    kem_ct_1024_bytes = len(base64.b64decode(env_new_1024["kem_ct_b64"]))

    # 2. Recuperar dato antiguo (ML-KEM-768) y dato nuevo (ML-KEM-1024) coexistiendo
    st_d_old, dec_old = docker_exec_http(
        "qbank-kms", "POST", "http://127.0.0.1:8000/api/v1/decrypt",
        {**env_old_768, "expected_aad": env_old_768["aad"]},
    )
    st_d_new, dec_new = docker_exec_http(
        "qbank-kms", "POST", "http://127.0.0.1:8000/api/v1/decrypt",
        {**env_new_1024, "expected_aad": env_new_1024["aad"]},
    )
    assert st_d_old == 200 and base64.b64decode(dec_old["plaintext_b64"]).decode() == sample_old_plain
    assert st_d_new == 200 and base64.b64decode(dec_new["plaintext_b64"]).decode() == sample_new_plain

    # 3. Reenvolver el sobre antiguo ML-KEM-768 -> ML-KEM-1024 sin recifrar ciphertext_b64
    st_rw, env_rw_1024 = docker_exec_http(
        "qbank-kms", "POST", "http://127.0.0.1:8000/api/v1/rewrap",
        {"envelope": {**env_old_768, "expected_aad": env_old_768["aad"]}, "target_alg": "ML-KEM-1024"},
    )
    assert st_rw == 200 and env_rw_1024["wrap_alg"] == "ML-KEM-1024"
    assert env_rw_1024["ciphertext_b64"] == env_old_768["ciphertext_b64"]
    assert env_rw_1024["data_nonce_b64"] == env_old_768["data_nonce_b64"]
    st_d_rw, dec_rw = docker_exec_http(
        "qbank-kms", "POST", "http://127.0.0.1:8000/api/v1/decrypt",
        {**env_rw_1024, "expected_aad": env_rw_1024["aad"]},
    )
    assert st_d_rw == 200 and base64.b64decode(dec_rw["plaintext_b64"]).decode() == sample_old_plain

    # 4. Ejecutar los 5 flujos bancarios + cliente heredado con KMS en ML-KEM-1024
    flows_during = run_functional_flows("flujos-oe5-2-kms-mlkem1024.json")
    assert flows_during["summary"]["passed"] == flows_during["summary"]["total"] == 6
    assert flows_during["topology_health"]["kms"]["active_alg"] == "ML-KEM-1024"

    # Verificar inventario de sobres en pagos-a (deben aparecer nuevos sobres ML-KEM-1024 junto a los ML-KEM-768)
    _, inv_pagos_a = docker_exec_http("qbank-pagos-a", "GET", "http://127.0.0.1:8000/admin/inventario-sobres")

    # 5. Microbenchmark en proceso ML-KEM-768 vs ML-KEM-1024 (1.000 iter)
    micro_py = """
import json, os, statistics, time
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

out = {}
for name, cls in [("ML-KEM-768", mlkem.MLKEM768PrivateKey), ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey)]:
    priv = cls.generate(); pub = priv.public_key()
    dek = os.urandom(32); aad = f"qbank-kms|v2|{name}|test".encode()
    tw, tu = [], []
    ct_len = 0
    for _ in range(1000):
        t0 = time.perf_counter()
        ss, ct = pub.encapsulate()
        kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=aad).derive(ss)
        nonce = os.urandom(12)
        w = AESGCM(kek).encrypt(nonce, dek, aad)
        tw.append((time.perf_counter() - t0) * 1000.0)
        ct_len = len(ct)
        t1 = time.perf_counter()
        ss2 = priv.decapsulate(ct)
        kek2 = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=aad).derive(ss2)
        assert AESGCM(kek2).decrypt(nonce, w, aad) == dek
        tu.append((time.perf_counter() - t1) * 1000.0)
    out[name] = {
        "kem_ct_bytes": ct_len,
        "wrap_ms_median": round(statistics.median(tw), 4),
        "unwrap_ms_median": round(statistics.median(tu), 4),
    }
print(json.dumps(out))
"""
    micro = json.loads(run_cmd(["docker", "exec", "-i", "qbank-kms", "python3", "-c", micro_py]).stdout.decode())

    win_end = utc_now()
    win_total_sec = round(time.perf_counter() - t0, 3)

    # Restaurar política de referencia (ML-KEM-768) y verificar lectura de sobres creados en ML-KEM-1024
    t_rest = time.perf_counter()
    st_p2, pol_768 = docker_exec_http(
        "qbank-kms", "POST", "http://127.0.0.1:8000/admin/politica",
        {"active_alg": "ML-KEM-768"},
    )
    assert st_p2 == 200 and pol_768["active_alg"] == "ML-KEM-768"
    restore_sec = round(time.perf_counter() - t_rest, 3)

    # Confirmar que tras restaurar a ML-KEM-768 los sobres ML-KEM-1024 creados durante el ensayo siguen abriéndose
    st_d_post, dec_post = docker_exec_http(
        "qbank-kms", "POST", "http://127.0.0.1:8000/api/v1/decrypt",
        {**env_new_1024, "expected_aad": env_new_1024["aad"]},
    )
    assert st_d_post == 200 and base64.b64decode(dec_post["plaintext_b64"]).decode() == sample_new_plain

    # También reenvolver los sobres temporales ML-KEM-1024 de BD de vuelta a ML-KEM-768 para dejar estado limpio de referencia
    rewrap_back = {}
    for svc in ("qbank-pagos-a", "qbank-pagos-b", "qbank-compensacion"):
        _, rb = docker_exec_http(svc, "POST", "http://127.0.0.1:8000/admin/revolver-sobres", {"target_alg": "ML-KEM-768", "batch_size": 200})
        rewrap_back[svc] = {"rewrapped": rb.get("rewrapped"), "inventory_after": rb.get("inventory_after")}

    result = {
        "trial": "2_kms_mlkem1024",
        "title": "ML-KEM-768 -> ML-KEM-1024 en el KMS",
        "config_before": {"active_alg": "ML-KEM-768", "key_id": "kek-mlkem768-v1"},
        "config_after": {"active_alg": "ML-KEM-1024", "key_id": "kek-mlkem1024-v1"},
        "operational_scope": "Cambio de política en caliente vía POST /admin/politica en KMS; 0 reinicios, 0 recifrado de datos AES-256-GCM, 0 líneas de negocio.",
        "window": {
            "start_utc": win_start,
            "end_utc": win_end,
            "config_apply_seconds": apply_sec,
            "total_trial_seconds": win_total_sec,
            "restore_seconds": restore_sec,
        },
        "envelope_comparison": {
            "mlkem768_kem_ct_bytes": kem_ct_768_bytes,
            "mlkem1024_kem_ct_bytes": kem_ct_1024_bytes,
            "kem_ct_delta_bytes": kem_ct_1024_bytes - kem_ct_768_bytes,
            "mlkem768_json_bytes": env_old_768_bytes,
            "mlkem1024_json_bytes": env_new_1024_bytes,
            "json_delta_bytes": env_new_1024_bytes - env_old_768_bytes,
            "json_ratio": round(env_new_1024_bytes / env_old_768_bytes, 2),
        },
        "interoperability_checks": {
            "read_previous_mlkem768_under_mlkem1024": True,
            "read_new_mlkem1024_under_mlkem1024": True,
            "rewrap_768_to_1024_ciphertext_byte_identical": True,
            "read_mlkem1024_after_restore_to_mlkem768": True,
        },
        "pagos_a_inventory_during_trial": inv_pagos_a,
        "microbenchmark_1000_iter": micro,
        "functional_flows_during_trial": {
            "summary": flows_during["summary"],
            "kms_active_alg_observed": flows_during["topology_health"]["kms"]["active_alg"],
            "jwks_active_alg": flows_during["topology_health"]["jwks_active_alg"],
        },
        "restored_reference_verified": {
            "active_alg": pol_768["active_alg"],
            "rewrap_back_to_768": rewrap_back,
        },
    }
    print(f"  OK · apply={apply_sec}s, kem_ct={kem_ct_768_bytes}->{kem_ct_1024_bytes}B, json={env_old_768_bytes}->{env_new_1024_bytes}B, flows=6/6")
    return result


# ---------------------------------------------------------------------------
# ENSAYO 3a · ML-DSA-65 -> SLH-DSA-SHA2-128f (RFC 9814) en CMS (JWS en ML-DSA-65)
# ---------------------------------------------------------------------------
def run_trial_3a_cms_slhdsa() -> dict:
    print("\n=== [OE5 · Ensayo 3a] ML-DSA-65 -> SLH-DSA-SHA2-128f en CMS (JWS conservado en ML-DSA-65) ===")
    st0, cc_before = docker_exec_http("qbank-compensacion", "GET", "http://127.0.0.1:8000/health")
    assert st0 == 200 and cc_before["cms_sign_alg"] == "ML-DSA-65"

    win_start = utc_now()
    t0 = time.perf_counter()
    # Cambiar CMS_SIGN_ALG en caliente vía política administrativa (0 reinicios)
    st_p, pol_slh = docker_exec_http(
        "qbank-compensacion", "POST", "http://127.0.0.1:8000/admin/politica",
        {"cms_sign_alg": "SLH-DSA-SHA2-128f"},
    )
    assert st_p == 200 and pol_slh["cms_sign_alg"] == "SLH-DSA-SHA2-128f"
    apply_sec = round(time.perf_counter() - t0, 3)

    # Ejecutar los 5 flujos bancarios completos + cliente heredado (genera y liquida un lote CMS SLH-DSA-SHA2-128f)
    flows_during = run_functional_flows("flujos-oe5-3a-cms-slhdsa.json")
    assert flows_during["summary"]["passed"] == flows_during["summary"]["total"] == 6
    assert flows_during["topology_health"]["compensacion"]["cms_sign_alg"] == "SLH-DSA-SHA2-128f"
    assert flows_during["topology_health"]["jwks_active_alg"] == "ML-DSA-65"
    f5_obs = flows_during["checks"]["flujo_5_liquidacion_lotes"]["observed"]
    batch_id = f5_obs["batch_id"]
    cms_alg_observed = f5_obs["cms_alg"]
    assert cms_alg_observed == "SLH-DSA-SHA2-128f"

    # Recuperar el CMS DER real del lote e inspeccionarlo con OpenSSL 3.6.5 (cms -cmsout -print y -verify)
    st_b, batch_doc = docker_exec_http("qbank-compensacion", "GET", f"http://127.0.0.1:8000/api/v1/lotes/{batch_id}")
    assert st_b == 200
    cms_der_b64 = batch_doc["cms_der_b64"]
    cms_der_bytes = len(base64.b64decode(cms_der_b64))

    inspect_py = f"""
import base64, json, re, subprocess, tempfile
der = base64.b64decode({cms_der_b64!r})
with tempfile.NamedTemporaryFile(suffix=".der") as f:
    f.write(der); f.flush()
    p_out = subprocess.run(
        ["/opt/openssl/bin/openssl", "cms", "-cmsout", "-inform", "DER", "-in", f.name, "-print"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    ).stdout.decode(errors="replace")
    p_ver = subprocess.run(
        ["/opt/openssl/bin/openssl", "cms", "-verify", "-inform", "DER", "-in", f.name,
         "-CAfile", "/pki/cms/ca-slh-dsa-sha2-128f.crt", "-out", "/dev/null"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    # También prueba negativa de manipulación de 1 byte
    bad = bytearray(der); bad[-10] ^= 0xFF
    with tempfile.NamedTemporaryFile(suffix=".der") as fb:
        fb.write(bytes(bad)); fb.flush()
        p_tamper = subprocess.run(
            ["/opt/openssl/bin/openssl", "cms", "-verify", "-inform", "DER", "-in", fb.name,
             "-CAfile", "/pki/cms/ca-slh-dsa-sha2-128f.crt", "-out", "/dev/null"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
sig_algs = sorted(set(re.findall(r"algorithm:\\s*([^\\n(]+)", p_out)))
print(json.dumps({{
    "cms_der_bytes": len(der),
    "algorithms_in_cms_structure": [a.strip() for a in sig_algs],
    "slhdsa_oid_present": any("SLH-DSA-SHA2-128f" in a for a in sig_algs),
    "sha256_digest_present": any("sha256" in a.lower() for a in sig_algs),
    "openssl_verify_ok": p_ver.returncode == 0,
    "openssl_verify_msg": p_ver.stderr.decode(errors="replace").strip(),
    "tamper_1byte_rejected": p_tamper.returncode != 0,
}}))
"""
    cms_inspect = json.loads(run_cmd(["docker", "exec", "-i", "qbank-compensacion", "python3", "-c", inspect_py]).stdout.decode())
    assert cms_inspect["slhdsa_oid_present"] and cms_inspect["openssl_verify_ok"] and cms_inspect["tamper_1byte_rejected"]

    # Microbenchmark aislado firma + verificación CMS (20 iter. SLH-DSA-SHA2-128f vs ML-DSA-65 vs RSA-2048)
    bench_cms_py = """
import json, statistics, subprocess, tempfile, time
payload = b'{"batch_id":"bench","orders":10,"net":{"entidad-a":-70.0,"entidad-b":70.0}}' * 4
profiles = [
    ("RSA-2048", "rsa-2048", "sha256"),
    ("ML-DSA-65", "ml-dsa-65", "sha512"),
    ("SLH-DSA-SHA2-128f", "slh-dsa-sha2-128f", "sha256"),
]
out = {}
with tempfile.TemporaryDirectory() as td:
    pin = f"{td}/in.json"
    open(pin, "wb").write(payload)
    for name, slug, md in profiles:
        ts, tv = [], []
        der_len = 0
        for _ in range(15):
            pout = f"{td}/out.der"
            t0 = time.perf_counter()
            subprocess.run([
                "/opt/openssl/bin/openssl", "cms", "-sign", "-in", pin, "-out", pout, "-outform", "DER",
                "-signer", f"/pki/cms/compensacion-{slug}.crt", "-inkey", f"/pki/cms/compensacion-{slug}.key",
                "-md", md, "-binary", "-nodetach",
            ], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            ts.append((time.perf_counter() - t0) * 1000.0)
            der_len = len(open(pout, "rb").read())
            t1 = time.perf_counter()
            subprocess.run([
                "/opt/openssl/bin/openssl", "cms", "-verify", "-inform", "DER", "-in", pout,
                "-CAfile", f"/pki/cms/ca-{slug}.crt", "-out", "/dev/null",
            ], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            tv.append((time.perf_counter() - t1) * 1000.0)
        out[name] = {
            "md": md,
            "der_bytes": der_len,
            "sign_ms_median": round(statistics.median(ts), 2),
            "verify_ms_median": round(statistics.median(tv), 2),
        }
print(json.dumps(out))
"""
    cms_bench = json.loads(run_cmd(["docker", "exec", "-i", "qbank-compensacion", "python3", "-c", bench_cms_py]).stdout.decode())

    win_end = utc_now()
    win_total_sec = round(time.perf_counter() - t0, 3)

    # Restaurar CMS_SIGN_ALG = ML-DSA-65 y verificar que el lote SLH-DSA histórico sigue siendo verificable
    t_rest = time.perf_counter()
    st_r, pol_mldsa = docker_exec_http(
        "qbank-compensacion", "POST", "http://127.0.0.1:8000/admin/politica",
        {"cms_sign_alg": "ML-DSA-65"},
    )
    assert st_r == 200 and pol_mldsa["cms_sign_alg"] == "ML-DSA-65"
    restore_sec = round(time.perf_counter() - t_rest, 3)

    st_v_post, ver_post = docker_exec_http(
        "qbank-compensacion", "GET", f"http://127.0.0.1:8000/api/v1/lotes/{batch_id}",
    )
    assert st_v_post == 200 and ver_post["cms_alg"] == "SLH-DSA-SHA2-128f"
    # Re-verificar lote histórico SLH-DSA contra pagos-a (verificador multi-algoritmo)
    st_vp, vp_res = docker_exec_http(
        "qbank-pagos-a", "POST", "http://127.0.0.1:8000/api/v1/liquidacion/aplicar",
        {"batch_id": batch_id, "cms_alg": "SLH-DSA-SHA2-128f", "cms_der_b64": cms_der_b64},
    )
    assert st_vp == 200 and vp_res["cms_alg"] == "SLH-DSA-SHA2-128f" and vp_res.get("already_settled") is True

    result = {
        "trial": "3a_cms_slhdsa",
        "title": "ML-DSA-65 -> SLH-DSA-SHA2-128f (RFC 9814) en CMS conservando ML-DSA-65 en JWS",
        "config_before": {"cms_sign_alg": "ML-DSA-65", "jws_active_alg": "ML-DSA-65"},
        "config_after": {"cms_sign_alg": "SLH-DSA-SHA2-128f", "jws_active_alg": "ML-DSA-65"},
        "operational_scope": "Cambio de política CMS en caliente vía POST /admin/politica + credenciales dedicadas /pki/cms/*-slh-dsa-sha2-128f.{crt,key}; 0 reinicios, JWS intacto en ML-DSA-65, 0 líneas de negocio.",
        "window": {
            "start_utc": win_start,
            "end_utc": win_end,
            "config_apply_seconds": apply_sec,
            "total_trial_seconds": win_total_sec,
            "restore_seconds": restore_sec,
        },
        "batch_observed": {
            "batch_id": batch_id,
            "cms_alg": cms_alg_observed,
            "cms_der_bytes": cms_der_bytes,
            "openssl_inspection": cms_inspect,
        },
        "cms_microbenchmark_15_iter": cms_bench,
        "functional_flows_during_trial": {
            "summary": flows_during["summary"],
            "jwks_active_alg_preserved": flows_during["topology_health"]["jwks_active_alg"],
            "cms_alg_observed": cms_alg_observed,
            "liquidacion_idempotencia_ok": f5_obs["replay_already_settled"],
        },
        "restored_reference_verified": {
            "cms_sign_alg": pol_mldsa["cms_sign_alg"],
            "historical_slhdsa_batch_still_verifiable_in_pagos_a": True,
            "pagos_a_idempotent_replay_already_settled": vp_res.get("already_settled"),
        },
    }
    print(f"  OK · apply={apply_sec}s, batch={batch_id}, CMS_DER={cms_der_bytes}B (SLH-DSA-SHA2-128f + SHA-256), JWS=ML-DSA-65, flows=6/6")
    return result


# ---------------------------------------------------------------------------
# ENSAYO 3b · SLH-DSA-SHA2-128f en PKI interna mTLS (CA raíz + hojas ML-DSA-65)
#             + registro empírico del límite de hoja TLS 1.3 SLH-DSA en OpenSSL 3.6.5
# ---------------------------------------------------------------------------
def run_trial_3b_pki_slhdsa() -> dict:
    print("\n=== [OE5 · Ensayo 3b] PKI interna CA raíz SLH-DSA-SHA2-128f + hojas ML-DSA-65 (y límite hoja TLS) ===")

    # 1. Prueba empírica del límite: hoja TLS 1.3 firmada con clave pública SLH-DSA-SHA2-128f en OpenSSL 3.6.5
    leaf_limit_py = """
import json, subprocess, tempfile
with tempfile.TemporaryDirectory() as td:
    subprocess.run(["/opt/openssl/bin/openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-128f", "-out", f"{td}/ca.key"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["/opt/openssl/bin/openssl", "req", "-x509", "-new", "-key", f"{td}/ca.key", "-subj", "/O=QBank/CN=Test-SLH-CA", "-days", "5", "-out", f"{td}/ca.crt"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["/opt/openssl/bin/openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-128f", "-out", f"{td}/leaf.key"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["/opt/openssl/bin/openssl", "req", "-new", "-key", f"{td}/leaf.key", "-subj", "/O=QBank/CN=leaf.local", "-out", f"{td}/leaf.csr"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["/opt/openssl/bin/openssl", "x509", "-req", "-in", f"{td}/leaf.csr", "-CA", f"{td}/ca.crt", "-CAkey", f"{td}/ca.key", "-CAcreateserial", "-days", "5", "-out", f"{td}/leaf.crt"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p = subprocess.run(["/opt/openssl/bin/openssl", "s_server", "-accept", "127.0.0.1:0", "-cert", f"{td}/leaf.crt", "-key", f"{td}/leaf.key", "-tls1_3"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    print(json.dumps({
        "x509_slhdsa_leaf_issued": True,
        "tls13_s_server_rc": p.returncode,
        "tls13_s_server_error": (p.stderr.decode(errors="replace") + p.stdout.decode(errors="replace")).strip()[:500],
    }))
"""
    leaf_limit = json.loads(run_cmd([
        "docker", "run", "--rm", "qbank-referencia:0.1", "python3", "-c", leaf_limit_py
    ], timeout=60).stdout.decode())
    assert leaf_limit["tls13_s_server_rc"] != 0

    # 2. Emitir perfil PKI interna SLH-DSA-CA-ML-DSA-LEAF en /pki/internal/slhdsa/ + bundles dual/slhdsa
    gen_slh_cmd = """
set -euo pipefail
OPENSSL=/opt/openssl/bin/openssl
OUT=/pki/internal/slhdsa
mkdir -p "$OUT"
"$OPENSSL" genpkey -algorithm SLH-DSA-SHA2-128f -out "$OUT/ca.key"
"$OPENSSL" req -x509 -new -key "$OUT/ca.key" \
  -subj "/O=QBank/CN=QBank-Internal-CA-SLH-DSA-CA-ML-DSA-LEAF" \
  -days 30 -out "$OUT/ca.crt"
for svc in pasarela-a pasarela-b identidad pagos-a pagos-b compensacion kms; do
  cat > /tmp/ext.cnf <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:${svc},DNS:${svc}.qbank.local,DNS:localhost,IP:127.0.0.1
EOF
  "$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$OUT/${svc}.key"
  "$OPENSSL" req -new -key "$OUT/${svc}.key" -subj "/O=QBank/CN=${svc}.qbank.local" -out "/tmp/${svc}.csr"
  "$OPENSSL" x509 -req -in "/tmp/${svc}.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial \
    -days 30 -extfile /tmp/ext.cnf -out "$OUT/${svc}.crt"
  rm -f "/tmp/${svc}.csr" /tmp/ext.cnf
done
cat /pki/internal/mldsa/ca.crt "$OUT/ca.crt" > /pki/internal/trust-dual-slhdsa.crt
cp "$OUT/ca.crt" /pki/internal/trust-slhdsa.crt
chmod -R a+r /pki/internal/slhdsa /pki/internal/trust-dual-slhdsa.crt /pki/internal/trust-slhdsa.crt
"""
    win_start = utc_now()
    t0 = time.perf_counter()
    run_cmd(["docker", "run", "--rm", "-v", f"{PKI_VOL}:/pki", "qbank-referencia:0.1", "bash", "-c", gen_slh_cmd], timeout=120)
    pki_gen_sec = round(time.perf_counter() - t0, 3)

    # Rotación dual en vivo sin corte (expandir -> conmutar -> contraer) sobre los 7 nodos
    t_rot = time.perf_counter()
    run_cmd(["bash", "herramientas/aplicar_pki_vivo.sh", "trust", "dual-slhdsa"])
    for node in ALL_NODES:
        run_cmd(["bash", "herramientas/aplicar_pki_vivo.sh", "cert", node, "slhdsa"])
    run_cmd(["bash", "herramientas/aplicar_pki_vivo.sh", "trust", "slhdsa"])
    rotate_sec = round(time.perf_counter() - t_rot, 3)

    # Inspeccionar certificados CA y hoja (algoritmos y tamaño DER)
    cert_inspect_py = """
import json, re, subprocess
def info(p):
    txt = subprocess.run(["/opt/openssl/bin/openssl", "x509", "-in", p, "-noout", "-text"], stdout=subprocess.PIPE, check=True).stdout.decode()
    der = subprocess.run(["/opt/openssl/bin/openssl", "x509", "-in", p, "-outform", "DER"], stdout=subprocess.PIPE, check=True).stdout
    def f(pat):
        m = re.search(pat, txt, re.MULTILINE)
        return m.group(1).strip() if m else None
    return {
        "path": p,
        "subject": f(r"^\\s*Subject:\\s*(.+)$"),
        "issuer": f(r"^\\s*Issuer:\\s*(.+)$"),
        "signature_algorithm": f(r"^\\s*Signature Algorithm:\\s*(.+)$"),
        "public_key_algorithm": f(r"^\\s*Public Key Algorithm:\\s*(.+)$"),
        "der_bytes": len(der),
    }
print(json.dumps({
    "mldsa_ca": info("/pki/internal/mldsa/ca.crt"),
    "mldsa_leaf_kms": info("/pki/internal/mldsa/kms.crt"),
    "slhdsa_ca": info("/pki/internal/slhdsa/ca.crt"),
    "slhdsa_signed_leaf_kms": info("/pki/internal/slhdsa/kms.crt"),
}))
"""
    cert_info = json.loads(run_cmd([
        "docker", "run", "--rm", "-v", f"{PKI_VOL}:/pki:ro", "qbank-referencia:0.1", "python3", "-c", cert_inspect_py
    ]).stdout.decode())

    # Verificar mTLS bidireccional contra los 5 sidecars internos usando hoja firmada por CA SLH-DSA
    mtls_probes = []
    for sc in SIDECARS:
        mtls_probes.append(probe_tls_wire(
            sc, 9443, mtls=True, groups="X25519MLKEM768",
            ca_file="/pki/internal/trust-bundle.crt",
            cert_file="/pki/internal/slhdsa/pasarela-a.crt",
            key_file="/pki/internal/slhdsa/pasarela-a.key",
        ))
    # Control negativo: hoja antigua ML-DSA-65 (emitida por CA ML-DSA-65 retirada) debe ser rechazada
    neg_old_ca = probe_tls_wire(
        "kms", 9443, mtls=True, groups="X25519MLKEM768",
        ca_file="/pki/internal/trust-bundle.crt",
        cert_file="/pki/internal/mldsa/pasarela-a.crt",
        key_file="/pki/internal/mldsa/pasarela-a.key",
    )

    # Benchmark 200 handshakes mTLS frescos con CA raíz SLH-DSA + hoja ML-DSA-65
    py_bench_slh = """
import json, sys
sys.path.insert(0, "/work/herramientas")
from medir_tls_handshakes import benchmark_handshakes
res = benchmark_handshakes(
    host="kms", port=9443,
    cafile="/pki/internal/trust-bundle.crt",
    certfile="/pki/internal/slhdsa/pasarela-a.crt",
    keyfile="/pki/internal/slhdsa/pasarela-a.key",
    groups="X25519MLKEM768", count=200, warmup=20,
)
print(json.dumps(res))
"""
    bench_slh_mtls = json.loads(run_cmd([
        "docker", "run", "--rm", "--network", DOCKER_NET,
        "-v", f"{PKI_VOL}:/pki:ro", "-v", f"{ROOT}:/work:ro",
        "qbank-referencia:0.1", "python3", "-c", py_bench_slh,
    ], timeout=120).stdout.decode())

    # Ejecutar los 5 flujos bancarios completos + cliente heredado sobre la nueva CA raíz SLH-DSA
    flows_during = run_functional_flows("flujos-oe5-3b-pki-slhdsa.json", "/pki/internal/slhdsa/compensacion")

    win_end = utc_now()
    win_total_sec = round(time.perf_counter() - t0, 3)

    # Restaurar PKI interna de referencia (ML-DSA-65) mediante rotación dual y verificar
    t_rest = time.perf_counter()
    run_cmd(["bash", "herramientas/aplicar_pki_vivo.sh", "trust", "dual-slhdsa"])
    for node in ALL_NODES:
        run_cmd(["bash", "herramientas/aplicar_pki_vivo.sh", "cert", node, "mldsa"])
    run_cmd(["bash", "herramientas/aplicar_pki_vivo.sh", "trust", "mldsa"])
    restore_sec = round(time.perf_counter() - t_rest, 3)

    restored_mtls = probe_tls_wire(
        "kms", 9443, mtls=True, groups="X25519MLKEM768",
        ca_file="/pki/internal/trust-bundle.crt",
        cert_file="/pki/internal/mldsa/pasarela-a.crt",
        key_file="/pki/internal/mldsa/pasarela-a.key",
    )

    for p in mtls_probes:
        assert "0 (ok)" in (p["verify"] or ""), f"Fallo mTLS SLH-DSA CA en {p}"
        assert p["peer_signature_type"] == "mldsa65"
    assert neg_old_ca["rc"] != 0 or ("0 (ok)" not in (neg_old_ca["verify"] or "")) or (neg_old_ca["http_status"] is None), f"Old CA cert should fail: {neg_old_ca}"
    assert flows_during["summary"]["passed"] == flows_during["summary"]["total"] == 6
    assert flows_during["topology_health"]["jwks_active_alg"] == "ML-DSA-65"
    assert "0 (ok)" in (restored_mtls["verify"] or "")

    result = {
        "trial": "3b_pki_slhdsa_root",
        "title": "ML-DSA-65 -> SLH-DSA-SHA2-128f como CA raíz PKI interna (+ hojas ML-DSA-65) y límite de hoja TLS 1.3",
        "config_before": {"internal_pki_ca": "ML-DSA-65", "internal_pki_leaf": "ML-DSA-65", "jws_active_alg": "ML-DSA-65"},
        "config_after": {"internal_pki_ca": "SLH-DSA-SHA2-128f", "internal_pki_leaf": "ML-DSA-65", "jws_active_alg": "ML-DSA-65"},
        "operational_scope": "Emisión de CA raíz SLH-DSA-SHA2-128f + 7 hojas ML-DSA-65 y rotación dual en caliente (21 recargas nginx -s reload); 0 reinicios, JWS en ML-DSA-65, 0 líneas de negocio.",
        "tls13_slhdsa_leaf_limitation": leaf_limit,
        "window": {
            "start_utc": win_start,
            "end_utc": win_end,
            "pki_generation_seconds": pki_gen_sec,
            "dual_rotation_21_reloads_seconds": rotate_sec,
            "total_trial_seconds": win_total_sec,
            "restore_dual_rotation_seconds": restore_sec,
        },
        "certificate_comparison": cert_info,
        "mtls_wire_probes_all_5_sidecars": mtls_probes,
        "negative_control_retired_mldsa_ca_rejected": {
            "rc": neg_old_ca["rc"],
            "http_status": neg_old_ca["http_status"],
            "rejected": neg_old_ca["http_status"] is None,
        },
        "mtls_handshake_benchmark_200": bench_slh_mtls,
        "functional_flows_during_trial": {
            "summary": flows_during["summary"],
            "jwks_active_alg_preserved": flows_during["topology_health"]["jwks_active_alg"],
        },
        "restored_reference_verified": {
            "mtls_verify": restored_mtls["verify"],
            "handshake_bytes_no_tickets": restored_mtls["handshake_bytes_no_tickets"],
        },
    }
    print(
        f"  OK · gen={pki_gen_sec}s, rot21={rotate_sec}s, leaf_DER={cert_info['mldsa_leaf_kms']['der_bytes']}->{cert_info['slhdsa_signed_leaf_kms']['der_bytes']}B, "
        f"mTLS_bytes={mtls_probes[0]['handshake_bytes_no_tickets']}B, p50={bench_slh_mtls['latency_ms']['median']}ms, flows=6/6"
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", default="1,2,3a,3b", help="Lista separada por comas de ensayos a ejecutar")
    args = parser.parse_args()
    selected = {s.strip() for s in args.only.split(",") if s.strip()}

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    code_check_before = verify_zero_business_code_diff()
    assert code_check_before["zero_business_lines_modified"], (
        f"servicios/ no es la versión de referencia: se espera el árbol {SERVICIOS_TREE} sin cambios locales; "
        f"HEAD contiene {code_check_before['head_tree']} y la copia de trabajo "
        f"{'no tiene' if code_check_before['servicios_working_tree_clean'] else 'tiene'} cambios. "
        "Si el cambio es intencionado, actualiza SERVICIOS_TREE con 'git rev-parse HEAD:servicios'."
    )

    summary_path = OUT_DIR / "ensayos-oe5-qbank.json"
    report = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {"trials": {}}
    report["generated_utc"] = utc_now()
    report["business_code_verification"] = code_check_before

    if "1" in selected:
        report["trials"]["1_tls_mlkem1024"] = run_trial_1_tls_mlkem1024()
    if "2" in selected:
        report["trials"]["2_kms_mlkem1024"] = run_trial_2_kms_mlkem1024()
    if "3a" in selected:
        report["trials"]["3a_cms_slhdsa"] = run_trial_3a_cms_slhdsa()
    if "3b" in selected:
        report["trials"]["3b_pki_slhdsa_root"] = run_trial_3b_pki_slhdsa()

    # Verificación final del estado de referencia y de los 5 flujos + heredado
    final_flows = run_functional_flows("flujos-oe5-restaurado.json")
    assert final_flows["summary"]["passed"] == final_flows["summary"]["total"] == 6
    report["final_reference_state"] = {
        "summary": final_flows["summary"],
        "topology_health": final_flows["topology_health"],
        "business_code_verification_after": verify_zero_business_code_diff(),
    }
    assert report["final_reference_state"]["business_code_verification_after"]["zero_business_lines_modified"]

    summary_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\n[OE5] Evidencia escrita en {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
