#!/usr/bin/env python3
"""Medición dedicada de handshakes TLS 1.3 / mTLS nuevos con OpenSSL 3.6.5 (OE4).

Invoca directamente /opt/openssl/lib/libssl.so.3 mediante ctypes en el mismo
proceso (sin sobrecoste de fork/exec), desactivando reanudación de sesión y
tickets (SSL_SESS_CACHE_OFF | SSL_OP_NO_TICKET) para medir el coste real de
cada handshake completo (TCP + intercambio KEM + verificación de certificados).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import socket
import statistics
import subprocess
import time
from pathlib import Path

OPENSSL_BIN = "/opt/openssl/bin/openssl"
LIBCRYPTO_PATH = "/opt/openssl/lib/libcrypto.so.3"
LIBSSL_PATH = "/opt/openssl/lib/libssl.so.3"

# Constantes ABI de OpenSSL 3.x (include/openssl/ssl.h y tls1.h)
TLS1_3_VERSION = 0x0304
SSL_FILETYPE_PEM = 1
SSL_VERIFY_PEER = 0x01
SSL_SESS_CACHE_OFF = 0x0000
SSL_OP_NO_TICKET = 0x00004000
SSL_CTRL_SET_SESS_CACHE_MODE = 44
SSL_CTRL_SET_TLSEXT_HOSTNAME = 55
SSL_CTRL_SET_GROUPS_LIST = 92
SSL_CTRL_SET_MIN_PROTO_VERSION = 123
TLSEXT_NAMETYPE_HOST_NAME = 0


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] if f == c else s[f] + (s[c] - s[f]) * (k - f)


def _load_openssl() -> tuple[ctypes.CDLL, ctypes.CDLL]:
    libcrypto = ctypes.CDLL(LIBCRYPTO_PATH, mode=ctypes.RTLD_GLOBAL)
    libssl = ctypes.CDLL(LIBSSL_PATH, mode=ctypes.RTLD_GLOBAL)

    libssl.TLS_client_method.restype = ctypes.c_void_p
    libssl.SSL_CTX_new.argtypes = [ctypes.c_void_p]
    libssl.SSL_CTX_new.restype = ctypes.c_void_p
    libssl.SSL_CTX_free.argtypes = [ctypes.c_void_p]

    libssl.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
    libssl.SSL_CTX_ctrl.restype = ctypes.c_long
    libssl.SSL_CTX_set_options.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    libssl.SSL_CTX_set_options.restype = ctypes.c_uint64

    libssl.SSL_CTX_load_verify_locations.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    libssl.SSL_CTX_load_verify_locations.restype = ctypes.c_int
    libssl.SSL_CTX_set_verify.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
    libssl.SSL_CTX_use_certificate_chain_file.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    libssl.SSL_CTX_use_certificate_chain_file.restype = ctypes.c_int
    libssl.SSL_CTX_use_PrivateKey_file.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    libssl.SSL_CTX_use_PrivateKey_file.restype = ctypes.c_int

    libssl.SSL_new.argtypes = [ctypes.c_void_p]
    libssl.SSL_new.restype = ctypes.c_void_p
    libssl.SSL_free.argtypes = [ctypes.c_void_p]
    libssl.SSL_set_fd.argtypes = [ctypes.c_void_p, ctypes.c_int]
    libssl.SSL_set_fd.restype = ctypes.c_int
    libssl.SSL_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
    libssl.SSL_ctrl.restype = ctypes.c_long
    libssl.SSL_connect.argtypes = [ctypes.c_void_p]
    libssl.SSL_connect.restype = ctypes.c_int
    libssl.SSL_shutdown.argtypes = [ctypes.c_void_p]
    libssl.SSL_shutdown.restype = ctypes.c_int
    libssl.SSL_get_verify_result.argtypes = [ctypes.c_void_p]
    libssl.SSL_get_verify_result.restype = ctypes.c_long

    libcrypto.ERR_get_error.restype = ctypes.c_ulong
    libcrypto.ERR_error_string_n.argtypes = [ctypes.c_ulong, ctypes.c_char_p, ctypes.c_size_t]
    return libcrypto, libssl


def _probe_negotiation(
    host: str,
    port: int,
    cafile: str,
    groups: str,
    certfile: str | None = None,
    keyfile: str | None = None,
) -> dict[str, str | None]:
    cmd = [
        OPENSSL_BIN,
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        "-tls1_3",
        "-groups",
        groups,
        "-CAfile",
        cafile,
    ]
    if certfile and keyfile:
        cmd.extend(["-cert", certfile, "-key", keyfile])
    res = subprocess.run(cmd, input=b"Q\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    text = res.stdout.decode(errors="replace") + "\n" + res.stderr.decode(errors="replace")

    def find(pattern: str) -> str | None:
        m = re.search(pattern, text, re.MULTILINE)
        return m.group(1).strip() if m else None

    return {
        "protocol": find(r"Protocol\s*:\s*(.+)"),
        "cipher": find(r"Cipher\s*:\s*(.+)") or find(r"Cipher is\s+([^\s,]+)"),
        "negotiated_group": find(r"Negotiated TLS1\.3 group:\s*(.+)") or groups.split(":")[0],
        "peer_signature_type": find(r"Peer signature type:\s*(.+)"),
        "verify_return_code": find(r"Verify return code:\s*(.+)"),
    }


def benchmark_handshakes(
    *,
    host: str,
    port: int,
    cafile: str,
    groups: str,
    count: int = 1000,
    warmup: int = 20,
    certfile: str | None = None,
    keyfile: str | None = None,
) -> dict:
    libcrypto, libssl = _load_openssl()
    ctx = libssl.SSL_CTX_new(libssl.TLS_client_method())
    if not ctx:
        raise RuntimeError("No se pudo inicializar SSL_CTX en OpenSSL 3.6.5")

    try:
        if libssl.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_3_VERSION, None) != 1:
            raise RuntimeError("Error fijando TLS 1.3 mínimo")
        libssl.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_SESS_CACHE_MODE, SSL_SESS_CACHE_OFF, None)
        libssl.SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET)

        groups_buf = ctypes.create_string_buffer(groups.encode("ascii"))
        if libssl.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_GROUPS_LIST, 0, ctypes.cast(groups_buf, ctypes.c_void_p)) != 1:
            raise RuntimeError(f"Error fijando grupos TLS: {groups}")

        if libssl.SSL_CTX_load_verify_locations(ctx, cafile.encode("utf-8"), None) != 1:
            raise RuntimeError(f"Error cargando CAfile: {cafile}")
        libssl.SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, None)

        if certfile and keyfile:
            if libssl.SSL_CTX_use_certificate_chain_file(ctx, certfile.encode("utf-8")) != 1:
                raise RuntimeError(f"Error cargando certificado cliente: {certfile}")
            if libssl.SSL_CTX_use_PrivateKey_file(ctx, keyfile.encode("utf-8"), SSL_FILETYPE_PEM) != 1:
                raise RuntimeError(f"Error cargando clave cliente: {keyfile}")

        probe = _probe_negotiation(host, port, cafile, groups, certfile, keyfile)
        sni_buf = ctypes.create_string_buffer(host.encode("ascii"))
        addr = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)[0][4]

        def single_handshake() -> float:
            t0 = time.perf_counter()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ssl_obj = None
            try:
                sock.settimeout(5.0)
                sock.connect(addr)
                # OpenSSL SSL_connect requiere socket en modo bloqueante (settimeout activa O_NONBLOCK en Python)
                sock.setblocking(True)
                ssl_obj = libssl.SSL_new(ctx)
                libssl.SSL_ctrl(
                    ssl_obj,
                    SSL_CTRL_SET_TLSEXT_HOSTNAME,
                    TLSEXT_NAMETYPE_HOST_NAME,
                    ctypes.cast(sni_buf, ctypes.c_void_p),
                )
                libssl.SSL_set_fd(ssl_obj, sock.fileno())
                rc = libssl.SSL_connect(ssl_obj)
                if rc != 1:
                    err_code = libcrypto.ERR_get_error()
                    buf = ctypes.create_string_buffer(256)
                    libcrypto.ERR_error_string_n(err_code, buf, 256)
                    raise RuntimeError(f"SSL_connect falló (rc={rc}): {buf.value.decode(errors='replace')}")
                vrc = libssl.SSL_get_verify_result(ssl_obj)
                if vrc != 0:
                    raise RuntimeError(f"Verificación de certificado falló: code={vrc}")
                dt_ms = (time.perf_counter() - t0) * 1000.0
                libssl.SSL_shutdown(ssl_obj)
                return dt_ms
            finally:
                if ssl_obj:
                    libssl.SSL_free(ssl_obj)
                sock.close()

        # Calentamiento descartado
        for _ in range(warmup):
            single_handshake()

        latencies_ms: list[float] = []
        errors = 0
        t_start = time.perf_counter()
        for _ in range(count):
            try:
                latencies_ms.append(single_handshake())
            except Exception:
                errors += 1
        elapsed_s = time.perf_counter() - t_start

        return {
            "target": f"{host}:{port}",
            "mtls": bool(certfile and keyfile),
            "groups_requested": groups,
            "negotiated": probe,
            "warmup_discarded": warmup,
            "count_planned": count,
            "completed": len(latencies_ms),
            "errors": errors,
            "elapsed_seconds": round(elapsed_s, 3),
            "handshakes_per_second": round(len(latencies_ms) / elapsed_s, 2) if elapsed_s > 0 else 0.0,
            "latency_ms": {
                "median": round(statistics.median(latencies_ms), 3) if latencies_ms else 0.0,
                "p95": round(_percentile(latencies_ms, 95), 3),
                "mean": round(statistics.mean(latencies_ms), 3) if latencies_ms else 0.0,
                "min": round(min(latencies_ms), 3) if latencies_ms else 0.0,
                "max": round(max(latencies_ms), 3) if latencies_ms else 0.0,
            },
        }
    finally:
        libssl.SSL_CTX_free(ctx)


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark de handshakes TLS 1.3 / mTLS con OpenSSL 3.6.5")
    parser.add_argument("--count", type=int, default=1000)
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--ext-groups", default=os.environ.get("TLS_EXTERNAL_GROUPS", "X25519"))
    parser.add_argument("--int-groups", default=os.environ.get("TLS_INTERNAL_GROUPS", "X25519"))
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    ext_res = benchmark_handshakes(
        host="pasarela-a",
        port=8443,
        cafile="/pki/external/ca.crt",
        groups=args.ext_groups,
        count=args.count,
        warmup=args.warmup,
    )
    int_res = benchmark_handshakes(
        host="pagos-a",
        port=9443,
        cafile="/pki/internal/trust-bundle.crt",
        groups=args.int_groups,
        count=args.count,
        warmup=args.warmup,
        certfile="/pki/internal/pasarela-a.crt",
        keyfile="/pki/internal/pasarela-a.key",
    )

    report = {
        "session_resumption": "disabled (SSL_SESS_CACHE_OFF | SSL_OP_NO_TICKET)",
        "external_tls": ext_res,
        "internal_mtls": int_res,
    }
    output = json.dumps(report, indent=2, ensure_ascii=False)
    print(output)
    if args.out:
        Path(args.out).write_text(output + "\n", encoding="utf-8")
    return 0 if (ext_res["errors"] == 0 and int_res["errors"] == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
