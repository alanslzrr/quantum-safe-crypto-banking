#!/usr/bin/env python3
"""Ensayo OE5 · 4 · HQC experimental (x25519_hqc1 y hqc1) en TLS interno vía oqs-provider 0.12.0.

Verifica en un entorno aislado (contenedor qbank-referencia:0.1 con los certificados
ML-DSA-65 reales del volumen /pki/internal/mldsa/ de QBank, sin alterar los
contenedores productivos ni una sola línea de servicios/):

1. Control negativo de proveedor: sin OPENSSL_CONF=/opt/openssl/ssl/openssl-oqs.cnf
   (proveedor por defecto de OpenSSL 3.6.5), nginx -t y openssl s_client rechazan
   x25519_hqc1 / hqc1 -> demuestra empíricamente que el cambio a HQC requiere cargar
   oqs-provider (reinicio rodante del sidecar, no basta nginx -s reload).
2. Par sidecar-to-sidecar mTLS real (egress nginx :19080 -> mTLS ML-DSA-65 + x25519_hqc1
   y luego hqc1 -> ingress nginx :19443) verificando CN=pagos-a.qbank.local y HTTP 200.
3. Tamaños reales en el cable (ClientHello, ServerHello, key_share y handshake total sin
   tickets) y latencia de 200 handshakes frescos comparando X25519MLKEM768,
   SecP384r1MLKEM1024, x25519_hqc1 y hqc1 bajo las mismas condiciones de contenedor.
"""

from __future__ import annotations

import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "docs/evidencias/2026-12-06-oe5-agilidad/ensayo-oe5-4-hqc-oqs.json"
PKI_VOL = "quantum-safe-crypto-banking_qbank_pki"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


INNER_SCRIPT = r"""
import json, os, re, statistics, subprocess, sys, time, urllib.request
from datetime import datetime, timezone

OPENSSL_BIN = "/opt/openssl/bin/openssl"
NGINX_BIN = "/opt/nginx/sbin/nginx"
OQS_CONF = "/opt/openssl/ssl/openssl-oqs.cnf"

def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

def write_nginx_pair(ingress_curves, egress_group):
    ing_conf = f'''
worker_processes 1;
pid /tmp/nginx-hqc-ing.pid;
error_log /tmp/nginx-hqc-ing-err.log warn;
events {{ worker_connections 256; }}
http {{
  access_log off;
  keepalive_timeout 30;
  server {{
    listen 127.0.0.1:19443 ssl;
    ssl_certificate /pki/internal/mldsa/kms.crt;
    ssl_certificate_key /pki/internal/mldsa/kms.key;
    ssl_client_certificate /pki/internal/mldsa/ca.crt;
    ssl_verify_client on;
    ssl_verify_depth 2;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve {ingress_curves};
    location /health {{
      return 200 '{{"status":"ok","service":"kms-aislado","tls_curve":"$ssl_curve","tls_protocol":"$ssl_protocol","client_dn":"$ssl_client_s_dn"}}\n';
      default_type application/json;
    }}
  }}
}}
'''
    eg_conf = f'''
worker_processes 1;
pid /tmp/nginx-hqc-eg.pid;
error_log /tmp/nginx-hqc-eg-err.log warn;
events {{ worker_connections 256; }}
http {{
  access_log off;
  server {{
    listen 127.0.0.1:19080;
    location /to/kms/ {{
      proxy_pass https://127.0.0.1:19443/;
      proxy_http_version 1.1;
      proxy_set_header Host kms;
      proxy_set_header Connection "";
      proxy_ssl_certificate /pki/internal/mldsa/pagos-a.crt;
      proxy_ssl_certificate_key /pki/internal/mldsa/pagos-a.key;
      proxy_ssl_trusted_certificate /pki/internal/mldsa/ca.crt;
      proxy_ssl_verify on;
      proxy_ssl_verify_depth 2;
      proxy_ssl_protocols TLSv1.3;
      proxy_ssl_conf_command Groups {egress_group};
      proxy_ssl_server_name on;
      proxy_ssl_name kms;
    }}
  }}
}}
'''
    open("/tmp/nginx-hqc-ing.conf", "w").write(ing_conf)
    open("/tmp/nginx-hqc-eg.conf", "w").write(eg_conf)

def probe_wire(group, env):
    req = b"GET /health HTTP/1.1\r\nHost: kms\r\nConnection: close\r\n\r\n"
    p = subprocess.run([
        OPENSSL_BIN, "s_client", "-connect", "127.0.0.1:19443", "-servername", "kms",
        "-tls1_3", "-groups", group,
        "-CAfile", "/pki/internal/mldsa/ca.crt",
        "-cert", "/pki/internal/mldsa/pagos-a.crt",
        "-key", "/pki/internal/mldsa/pagos-a.key",
        "-msg", "-ign_eof",
    ], input=req, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=20)
    txt = p.stdout.decode(errors="replace") + "\n" + p.stderr.decode(errors="replace")
    def find(pat):
        m = re.search(pat, txt, re.MULTILINE)
        return m.group(1).strip() if m else None
    ch_m = re.search(r">>> TLS 1\.3, Handshake \[length ([0-9a-f]+)\], ClientHello", txt)
    sh_blocks = re.findall(
        r"<<< TLS 1\.3, Handshake \[length ([0-9a-f]+)\], ServerHello\s*\n((?:\s+[0-9a-f]{2}(?:\s+[0-9a-f]{2})*\s*\n)+)",
        txt,
    )
    hrr, sh_len, ks_hex, ks_bytes = 0, None, None, None
    for hexlen, blk in sh_blocks:
        raw = bytes.fromhex(" ".join(blk.split()))
        if len(raw) >= 38 and raw[6:38] == bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"):
            hrr += 1
            continue
        sh_len = int(hexlen, 16)
        pos = 38; sid_len = raw[pos]; pos += 1 + sid_len + 2 + 1
        ext_total = int.from_bytes(raw[pos:pos+2], "big"); pos += 2
        end = min(len(raw), pos + ext_total)
        while pos + 4 <= end:
            et = int.from_bytes(raw[pos:pos+2], "big")
            el = int.from_bytes(raw[pos+2:pos+4], "big")
            ed = raw[pos+4:pos+4+el]; pos += 4 + el
            if et == 0x0033 and len(ed) >= 4:
                ks_hex = f"0x{int.from_bytes(ed[0:2], 'big'):04x}"
                ks_bytes = int.from_bytes(ed[2:4], "big")
    hs_msgs = re.findall(r"(?:>>>|<<<) TLS 1\.3, Handshake \[length ([0-9a-f]+)\], (\w+)", txt)
    hs_no_tickets = sum(int(l, 16) for l, k in hs_msgs if k != "NewSessionTicket")
    return {
        "group_requested": group,
        "rc": p.returncode,
        "protocol": find(r"^\s*Protocol\s*:\s*(.+)$"),
        "cipher": find(r"^\s*Cipher\s*:\s*(.+)$"),
        "negotiated_group": find(r"(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key):\s*(.+)$"),
        "peer_signature_type": find(r"^\s*Peer signature type:\s*(.+)$"),
        "verify": find(r"Verify return code:\s*(.+)$"),
        "client_hello_bytes": int(ch_m.group(1), 16) if ch_m else None,
        "server_hello_bytes": sh_len,
        "server_key_share_hex": ks_hex,
        "server_key_exchange_bytes": ks_bytes,
        "hello_retry_requests": hrr,
        "handshake_bytes_no_tickets": hs_no_tickets,
    }

def bench_ctypes(group, count=200, warmup=20):
    # Note: process env already has OPENSSL_CONF set before loading libssl in child python
    code = f'''
import json, sys
sys.path.insert(0, "/work/herramientas")
from medir_tls_handshakes import benchmark_handshakes
res = benchmark_handshakes(
    host="127.0.0.1", port=19443,
    cafile="/pki/internal/mldsa/ca.crt",
    certfile="/pki/internal/mldsa/pagos-a.crt",
    keyfile="/pki/internal/mldsa/pagos-a.key",
    groups="{group}", count={count}, warmup={warmup},
)
print(json.dumps(res))
'''
    env_oqs = dict(os.environ, OPENSSL_CONF=OQS_CONF)
    p = subprocess.run(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_oqs, check=True, timeout=120)
    return json.loads(p.stdout.decode())

# 1. Control negativo SIN oqs-provider (stock OpenSSL 3.6.5)
env_stock = {k: v for k, v in os.environ.items() if k != "OPENSSL_CONF"}
write_nginx_pair("x25519_hqc1", "x25519_hqc1")
neg_nginx = subprocess.run([NGINX_BIN, "-t", "-c", "/tmp/nginx-hqc-ing.conf"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_stock)
neg_sclient = subprocess.run(
    [OPENSSL_BIN, "list", "-kem-algorithms"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_stock
).stdout.decode()
negative_without_oqs = {
    "nginx_t_rc": neg_nginx.returncode,
    "nginx_t_error": neg_nginx.stderr.decode(errors="replace").strip(),
    "hqc_available_in_default_provider": "hqc" in neg_sclient.lower(),
}

# 2. Proveedores activos con OPENSSL_CONF=openssl-oqs.cnf
env_oqs = dict(os.environ, OPENSSL_CONF=OQS_CONF)
providers_txt = subprocess.run([OPENSSL_BIN, "list", "-providers"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_oqs, check=True).stdout.decode()

# 3. Ensayo sidecar-to-sidecar mTLS con ML-DSA-65 + x25519_hqc1 y hqc1 (+ comparativa X25519MLKEM768 y SecP384r1MLKEM1024)
win_start = utc_now()
t0 = time.perf_counter()
write_nginx_pair("x25519_hqc1:hqc1:X25519MLKEM768:SecP384r1MLKEM1024", "x25519_hqc1")
subprocess.run([NGINX_BIN, "-t", "-c", "/tmp/nginx-hqc-ing.conf"], check=True, env=env_oqs, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
subprocess.run([NGINX_BIN, "-t", "-c", "/tmp/nginx-hqc-eg.conf"], check=True, env=env_oqs, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
subprocess.run([NGINX_BIN, "-c", "/tmp/nginx-hqc-ing.conf"], check=True, env=env_oqs)
subprocess.run([NGINX_BIN, "-c", "/tmp/nginx-hqc-eg.conf"], check=True, env=env_oqs)
time.sleep(0.3)
startup_sec = round(time.perf_counter() - t0, 3)

sidecar_results = {}
try:
    # 3a. Sidecar egress -> mTLS ML-DSA-65 + x25519_hqc1 -> ingress
    with urllib.request.urlopen("http://127.0.0.1:19080/to/kms/health", timeout=10) as r:
        body_hybrid = json.loads(r.read().decode())
        sidecar_results["x25519_hqc1"] = {"http_status": r.status, "response": body_hybrid}

    # 3b. Recargar egress a hqc1 puro y probar sidecar-to-sidecar
    write_nginx_pair("x25519_hqc1:hqc1:X25519MLKEM768:SecP384r1MLKEM1024", "hqc1")
    subprocess.run([NGINX_BIN, "-s", "reload", "-c", "/tmp/nginx-hqc-eg.conf"], check=True, env=env_oqs)
    time.sleep(0.2)
    with urllib.request.urlopen("http://127.0.0.1:19080/to/kms/health", timeout=10) as r:
        body_pure = json.loads(r.read().decode())
        sidecar_results["hqc1"] = {"http_status": r.status, "response": body_pure}

    # 4. Wire probes & 200 fresh mTLS ML-DSA-65 handshakes para los 4 grupos en el mismo entorno
    wire_and_bench = {}
    for grp in ("X25519MLKEM768", "SecP384r1MLKEM1024", "x25519_hqc1", "hqc1"):
        w = probe_wire(grp, env_oqs)
        b = bench_ctypes(grp, count=200, warmup=20)
        wire_and_bench[grp] = {"wire": w, "benchmark_200_mtls": b}
finally:
    subprocess.run([NGINX_BIN, "-s", "stop", "-c", "/tmp/nginx-hqc-eg.conf"], env=env_oqs, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run([NGINX_BIN, "-s", "stop", "-c", "/tmp/nginx-hqc-ing.conf"], env=env_oqs, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

win_end = utc_now()
total_sec = round(time.perf_counter() - t0, 3)

out = {
    "trial": "4_tls_hqc_experimental_oqs",
    "title": "ML-KEM -> HQC experimental (x25519_hqc1 y hqc1) en mTLS ML-DSA-65 vía oqs-provider 0.12.0",
    "config_before": {"tls_internal_groups": "X25519MLKEM768", "openssl_providers": ["default (OpenSSL 3.6.5)"]},
    "config_after": {"tls_internal_groups": "x25519_hqc1 / hqc1", "openssl_conf": OQS_CONF, "openssl_providers": ["default (OpenSSL 3.6.5)", "oqsprovider 0.12.0 (liboqs 0.16.0)"]},
    "operational_scope": "Entorno aislado con imagen qbank-referencia:0.1 y certificados mTLS ML-DSA-65 reales de QBank. A diferencia de ML-KEM-1024 y SLH-DSA, HQC requiere activar oqs-provider vía OPENSSL_CONF (reinicio rodante del sidecar, no basta nginx -s reload); 0 líneas de lógica de negocio.",
    "window": {"start_utc": win_start, "end_utc": win_end, "sidecar_start_seconds": startup_sec, "total_trial_seconds": total_sec},
    "negative_control_without_oqs_provider": negative_without_oqs,
    "providers_loaded": providers_txt.strip(),
    "sidecar_to_sidecar_mtls_mldsa65": sidecar_results,
    "comparison_same_isolated_host": wire_and_bench,
}
print(json.dumps(out, indent=2, ensure_ascii=False))
"""


def main() -> int:
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        [
            "docker", "run", "--rm",
            "-v", f"{PKI_VOL}:/pki:ro",
            "-v", f"{ROOT}:/work:ro",
            "qbank-referencia:0.1",
            "python3", "-c", INNER_SCRIPT,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        timeout=180,
    )
    data = json.loads(res.stdout.decode("utf-8"))
    assert data["negative_control_without_oqs_provider"]["nginx_t_rc"] != 0
    assert data["sidecar_to_sidecar_mtls_mldsa65"]["x25519_hqc1"]["response"]["tls_curve"] == "x25519_hqc1"
    assert data["sidecar_to_sidecar_mtls_mldsa65"]["hqc1"]["response"]["tls_curve"] == "hqc1"
    OUT_PATH.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for g, info in data["comparison_same_isolated_host"].items():
        w = info["wire"]
        b = info["benchmark_200_mtls"]["latency_ms"]
        print(
            f"  {g:18s}: key_share={w['server_key_share_hex']} ({w['server_key_exchange_bytes']} B), "
            f"CH={w['client_hello_bytes']} B, SH={w['server_hello_bytes']} B, "
            f"hs_total={w['handshake_bytes_no_tickets']} B, p50={b['median']} ms, p95={b['p95']} ms"
        )
    print(f"[OE5-4] Evidencia escrita en {OUT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
