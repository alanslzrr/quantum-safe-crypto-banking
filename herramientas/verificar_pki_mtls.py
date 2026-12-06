#!/usr/bin/env python3
"""Verifica la PKI interna (openssl x509), la autenticación mutua mTLS en ambos sentidos,
los bytes exactos del handshake TLS 1.3 (ClientHello, ServerHello, certificados y total)
y los controles negativos (identidad no confiable y certificado RSA retirado).
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

OPENSSL_BIN = "/opt/openssl/bin/openssl"
KNOWN_GROUPS = {
    0x001D: "X25519",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}


def inspect_cert(cert_path: str, ca_path: str | None = None) -> dict:
    p = Path(cert_path)
    if not p.exists():
        return {"path": cert_path, "exists": False}

    txt = subprocess.run(
        [OPENSSL_BIN, "x509", "-in", cert_path, "-noout", "-text"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    ).stdout.decode(errors="replace")
    der = subprocess.run(
        [OPENSSL_BIN, "x509", "-in", cert_path, "-outform", "DER"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    ).stdout
    fp = subprocess.run(
        [OPENSSL_BIN, "x509", "-in", cert_path, "-noout", "-fingerprint", "-sha256"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    ).stdout.decode(errors="replace").strip()

    def find(pattern: str) -> str | None:
        m = re.search(pattern, txt, re.MULTILINE)
        return m.group(1).strip() if m else None

    verify_ok = None
    verify_out = None
    if ca_path and Path(ca_path).exists():
        vr = subprocess.run(
            [OPENSSL_BIN, "verify", "-CAfile", ca_path, cert_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        verify_ok = vr.returncode == 0
        verify_out = (vr.stdout.decode(errors="replace") + vr.stderr.decode(errors="replace")).strip()

    return {
        "path": cert_path,
        "exists": True,
        "subject": find(r"^\s*Subject:\s*(.+)$"),
        "issuer": find(r"^\s*Issuer:\s*(.+)$"),
        "signature_algorithm": find(r"^\s*Signature Algorithm:\s*(.+)$"),
        "public_key_algorithm": find(r"^\s*Public Key Algorithm:\s*(.+)$"),
        "der_bytes": len(der),
        "pem_bytes": p.stat().st_size,
        "sha256_fingerprint": fp.split("=", 1)[-1] if "=" in fp else fp,
        "verify_against_ca": verify_ok,
        "verify_detail": verify_out,
    }


def _parse_tls13_msg_sizes(msg_output: str) -> dict:
    """Extrae el tamaño real de cada mensaje TLS 1.3 Handshake enviado (>>>) y recibido (<<<)."""
    matches = re.findall(
        r"(>>>|<<<) TLS 1\.3, Handshake \[length ([0-9a-f]+)\], ([A-Za-z0-9_]+)",
        msg_output,
    )
    client_to_server = 0
    server_to_client = 0
    by_message: dict[str, int] = {}
    for direction, hex_len, msg_name in matches:
        length = int(hex_len, 16)
        key = f"{'client' if direction == '>>>' else 'server'}_{msg_name}"
        by_message[key] = by_message.get(key, 0) + length
        if direction == ">>>":
            client_to_server += length
        else:
            server_to_client += length

    # También extraer grupo ServerHello key_share
    blocks = re.findall(
        r"<<< TLS 1\.3, Handshake \[length [0-9a-f]+\], ServerHello\s*\n((?:\s+[0-9a-f]{2}(?:\s+[0-9a-f]{2})*\s*\n)+)",
        msg_output,
    )
    group_hex = None
    group_name = None
    kex_bytes = None
    hrr_magic = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
    hrr_count = 0
    for blk in blocks:
        raw = bytes.fromhex(" ".join(blk.split()))
        if len(raw) < 44 or raw[0] != 0x02:
            continue
        if raw[6:38] == hrr_magic:
            hrr_count += 1
            continue
        pos = 38
        pos += 1 + raw[pos] + 2 + 1
        if pos + 2 > len(raw):
            continue
        ext_total = int.from_bytes(raw[pos : pos + 2], "big")
        pos += 2
        end = min(len(raw), pos + ext_total)
        while pos + 4 <= end:
            et = int.from_bytes(raw[pos : pos + 2], "big")
            el = int.from_bytes(raw[pos + 2 : pos + 4], "big")
            ed = raw[pos + 4 : pos + 4 + el]
            pos += 4 + el
            if et == 0x0033 and len(ed) >= 4:
                gid = int.from_bytes(ed[0:2], "big")
                group_hex = f"0x{gid:04x}"
                group_name = KNOWN_GROUPS.get(gid, group_hex)
                kex_bytes = int.from_bytes(ed[2:4], "big")

    return {
        "client_to_server_handshake_bytes": client_to_server,
        "server_to_client_handshake_bytes": server_to_client,
        "total_handshake_bytes": client_to_server + server_to_client,
        "messages_bytes": by_message,
        "server_key_share_group_hex": group_hex,
        "server_key_share_group": group_name,
        "server_key_exchange_bytes": kex_bytes,
        "hello_retry_requests": hrr_count,
    }


def probe_mtls(
    label: str,
    host: str,
    port: int,
    cafile: str,
    groups: str,
    certfile: str | None = None,
    keyfile: str | None = None,
    http_path: str | None = None,
) -> dict:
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
        "-msg",
        "-ign_eof",
    ]
    if certfile and keyfile:
        cmd.extend(["-cert", certfile, "-key", keyfile])

    req_bytes = (
        f"GET {http_path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
        if http_path
        else b"GET /health HTTP/1.1\r\nHost: " + host.encode("ascii") + b"\r\nConnection: close\r\n\r\n"
    )
    res = subprocess.run(cmd, input=req_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    combined = res.stdout.decode(errors="replace") + "\n" + res.stderr.decode(errors="replace")

    def find(pattern: str) -> str | None:
        m = re.search(pattern, combined, re.MULTILINE)
        return m.group(1).strip() if m else None

    sizes = _parse_tls13_msg_sizes(combined)
    protocol = find(r"^\s*Protocol\s*:\s*(.+)$")
    cipher = find(r"^\s*Cipher\s*:\s*(.+)$")
    peer_sig = find(r"^\s*Peer signature type:\s*(.+)$")
    peer_subj = find(r"^subject=(.+)$")
    peer_issuer = find(r"^issuer=(.+)$")
    verify_rc = find(r"Verify return code:\s*(.+)$")
    http_status = find(r"^HTTP/1\.[01]\s+(\d+\s+.+)$")
    alert = find(r"TLS 1\.3, Alert, (.+)$") or find(r"alert ([a-z0-9_ ]+)")

    # En TLS 1.3 mTLS, el rechazo del certificado de cliente llega en un Alert post-handshake
    # (certificate required / unknown ca / bad certificate) al leer la respuesta HTTP.
    rejected_by_alert = bool(
        re.search(r"Alert.*fatal|alert (unknown ca|bad certificate|certificate required|decrypt error)", combined, re.I)
    )
    handshake_and_app_ok = (
        protocol == "TLSv1.3"
        and verify_rc == "0 (ok)"
        and not rejected_by_alert
        and http_status is not None
        and not http_status.startswith("400")
    )

    return {
        "label": label,
        "target": f"{host}:{port}",
        "client_cert": certfile,
        "handshake_and_mtls_ok": handshake_and_app_ok,
        "protocol": protocol,
        "cipher": cipher,
        "peer_subject": peer_subj,
        "peer_issuer": peer_issuer,
        "peer_signature_type": peer_sig,
        "verify_return_code": verify_rc,
        "http_status": http_status,
        "tls_alert": alert,
        **sizes,
    }


def main() -> int:
    profile = sys.argv[1] if len(sys.argv) > 1 else "mldsa"
    # profile: "rsa" (antes/rollback) | "canary" | "mldsa" (despues)
    ca_file = "/pki/internal/trust-bundle.crt"

    if profile == "rsa":
        client_cert_a = "/pki/internal/rsa/pasarela-a.crt"
        client_key_a = "/pki/internal/rsa/pasarela-a.key"
        client_cert_b = "/pki/internal/rsa/pagos-b.crt"
        client_key_b = "/pki/internal/rsa/pagos-b.key"
        client_cert_pa = "/pki/internal/rsa/pagos-a.crt"
        client_key_pa = "/pki/internal/rsa/pagos-a.key"
    elif profile == "canary":
        # En canario: pasarela-a y pagos-a son ML-DSA-65; pagos-b, identidad, compensacion y kms son RSA-2048
        client_cert_a = "/pki/internal/mldsa/pasarela-a.crt"
        client_key_a = "/pki/internal/mldsa/pasarela-a.key"
        client_cert_b = "/pki/internal/rsa/pagos-b.crt"
        client_key_b = "/pki/internal/rsa/pagos-b.key"
        client_cert_pa = "/pki/internal/mldsa/pagos-a.crt"
        client_key_pa = "/pki/internal/mldsa/pagos-a.key"
    else:
        client_cert_a = "/pki/internal/mldsa/pasarela-a.crt"
        client_key_a = "/pki/internal/mldsa/pasarela-a.key"
        client_cert_b = "/pki/internal/mldsa/pagos-b.crt"
        client_key_b = "/pki/internal/mldsa/pagos-b.key"
        client_cert_pa = "/pki/internal/mldsa/pagos-a.crt"
        client_key_pa = "/pki/internal/mldsa/pagos-a.key"

    report: dict = {
        "profile_checked": profile,
        "certificates": {
            "external_pasarela_a_rsa": inspect_cert("/pki/external/pasarela-a.crt", "/pki/external/ca.crt"),
            "internal_ca_rsa": inspect_cert("/pki/internal/rsa/ca.crt", "/pki/internal/rsa/ca.crt"),
            "internal_leaf_pagos_a_rsa": inspect_cert("/pki/internal/rsa/pagos-a.crt", "/pki/internal/rsa/ca.crt"),
            "internal_ca_mldsa": inspect_cert("/pki/internal/mldsa/ca.crt", "/pki/internal/mldsa/ca.crt"),
            "internal_leaf_pagos_a_mldsa": inspect_cert("/pki/internal/mldsa/pagos-a.crt", "/pki/internal/mldsa/ca.crt"),
            "internal_leaf_pasarela_a_mldsa": inspect_cert("/pki/internal/mldsa/pasarela-a.crt", "/pki/internal/mldsa/ca.crt"),
        },
        "mtls_probes": [],
        "negative_controls": [],
    }

    # 1) Pasarela-a -> los 5 servicios internos (incluye ambos sentidos pagos-a <-> pagos-b y pagos-a -> kms/compensacion)
    targets = [
        ("pasarela-a -> identidad:9443", "identidad", 9443, client_cert_a, client_key_a, "/.well-known/jwks.json"),
        ("pasarela-a -> pagos-a:9443", "pagos-a", 9443, client_cert_a, client_key_a, "/health"),
        ("pasarela-a -> pagos-b:9443", "pagos-b", 9443, client_cert_a, client_key_a, "/health"),
        ("pasarela-a -> compensacion:9443", "compensacion", 9443, client_cert_a, client_key_a, "/health"),
        ("pasarela-a -> kms:9443", "kms", 9443, client_cert_a, client_key_a, "/health"),
        # Sentido mutuo inter-entidad e interno
        ("pagos-b -> pagos-a:9443 (inverso)", "pagos-a", 9443, client_cert_b, client_key_b, "/health"),
        ("pagos-a -> pagos-b:9443 (directo)", "pagos-b", 9443, client_cert_pa, client_key_pa, "/health"),
        ("pagos-a -> kms:9443", "kms", 9443, client_cert_pa, client_key_pa, "/health"),
    ]
    for label, host, port, certf, keyf, path in targets:
        report["mtls_probes"].append(
            probe_mtls(label, host, port, ca_file, "X25519MLKEM768", certfile=certf, keyfile=keyf, http_path=path)
        )

    # Pasarela externa (debe conservar RSA-2048)
    report["external_gateway_check"] = probe_mtls(
        "externo -> pasarela-a:8443 (moderno)",
        "pasarela-a",
        8443,
        "/pki/external/ca.crt",
        "X25519MLKEM768:X25519",
        http_path="/health",
    )

    # Controles negativos fuera del tráfico de negocio
    if profile == "mldsa":
        report["negative_controls"].append(
            probe_mtls(
                "control_negativo_identidad_no_confiable (rogue CA)",
                "pagos-a",
                9443,
                ca_file,
                "X25519MLKEM768",
                certfile="/pki/internal/rogue/rogue.crt",
                keyfile="/pki/internal/rogue/rogue.key",
                http_path="/health",
            )
        )
        report["negative_controls"].append(
            probe_mtls(
                "control_negativo_certificado_rsa_retirado",
                "pagos-a",
                9443,
                ca_file,
                "X25519MLKEM768",
                certfile="/pki/internal/rsa/pasarela-a.crt",
                keyfile="/pki/internal/rsa/pasarela-a.key",
                http_path="/health",
            )
        )

    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
