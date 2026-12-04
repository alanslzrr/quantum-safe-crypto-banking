#!/usr/bin/env python3
"""Verifica a nivel de cable (TLS 1.3 ServerHello key_share) el grupo negociado.

Inspecciona el mensaje ServerHello real devuelto por el servidor (extensión 0x0033
key_share: identificador de grupo de 2 bytes + longitud del key_exchange) además del
resumen de OpenSSL 3.6.5 y la cabecera HTTP X-TLS-Curve devuelta por nginx.
De este modo acredita el grupo efectivamente seleccionado por el servidor (y no solo
los grupos anunciados por el cliente) y detecta si hubo HelloRetryRequest.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys

OPENSSL_BIN = "/opt/openssl/bin/openssl"
KNOWN_GROUPS = {
    0x001D: "X25519",
    0x0017: "P-256",
    0x0018: "P-384",
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}


def _parse_server_hello_key_share(msg_output: str) -> dict:
    """Extrae todos los bloques ServerHello key_share (extensión 0x0033) del volcado -msg."""
    # Capturar todos los bloques <<< TLS 1.3, Handshake [length xxxx], ServerHello ...
    blocks = re.findall(
        r"<<< TLS 1\.3, Handshake \[length [0-9a-f]+\], ServerHello\s*\n((?:\s+[0-9a-f]{2}(?:\s+[0-9a-f]{2})*\s*\n)+)",
        msg_output,
    )
    hrr_count = 0
    selected_group_hex = None
    selected_group_name = None
    key_exchange_bytes = None
    server_hello_len = None

    for blk in blocks:
        raw = bytes.fromhex(" ".join(blk.split()))
        # Estructura TLS 1.3 ServerHello (RFC 8446 §4.1.3):
        # 1B type (0x02) + 3B len + 2B legacy_version + 32B random + 1B sid_len + sid
        # + 2B cipher + 1B comp + 2B ext_len + extensions...
        if len(raw) < 44 or raw[0] != 0x02:
            continue
        random_bytes = raw[6:38]
        # HelloRetryRequest magic random (RFC 8446 §4.1.3)
        hrr_magic = bytes.fromhex(
            "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
        )
        is_hrr = random_bytes == hrr_magic
        if is_hrr:
            hrr_count += 1
            continue

        server_hello_len = len(raw)
        pos = 38
        sid_len = raw[pos]
        pos += 1 + sid_len + 2 + 1  # session_id + cipher_suite + compression
        if pos + 2 > len(raw):
            continue
        ext_total = int.from_bytes(raw[pos : pos + 2], "big")
        pos += 2
        end = min(len(raw), pos + ext_total)
        while pos + 4 <= end:
            ext_type = int.from_bytes(raw[pos : pos + 2], "big")
            ext_len = int.from_bytes(raw[pos + 2 : pos + 4], "big")
            ext_data = raw[pos + 4 : pos + 4 + ext_len]
            pos += 4 + ext_len
            if ext_type == 0x0033 and len(ext_data) >= 4:
                group_id = int.from_bytes(ext_data[0:2], "big")
                kex_len = int.from_bytes(ext_data[2:4], "big")
                selected_group_hex = f"0x{group_id:04x}"
                selected_group_name = KNOWN_GROUPS.get(group_id, f"unknown({selected_group_hex})")
                key_exchange_bytes = kex_len

    return {
        "hello_retry_requests": hrr_count,
        "server_hello_bytes": server_hello_len,
        "server_key_share_group_hex": selected_group_hex,
        "server_key_share_group": selected_group_name,
        "server_key_exchange_bytes": key_exchange_bytes,
    }


def probe_endpoint(
    label: str,
    host: str,
    port: int,
    cafile: str,
    client_groups: str,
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
        client_groups,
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
        else b"Q\n"
    )
    res = subprocess.run(cmd, input=req_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    out = res.stdout.decode(errors="replace")
    err = res.stderr.decode(errors="replace")
    combined = out + "\n" + err

    def find(pattern: str) -> str | None:
        m = re.search(pattern, combined, re.MULTILINE)
        return m.group(1).strip() if m else None

    sh = _parse_server_hello_key_share(combined)
    curve_hdr = find(r"^X-TLS-Curve:\s*(.+)$")
    http_status = find(r"^HTTP/1\.[01]\s+(\d+\s+.+)$")
    negotiated_group = find(r"(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key):\s*(.+)$")
    protocol = find(r"^\s*Protocol\s*:\s*(.+)$")
    cipher = find(r"^\s*Cipher\s*:\s*(.+)$")
    verify_rc = find(r"Verify return code:\s*(.+)$")

    connected = protocol == "TLSv1.3" and sh["server_key_share_group"] is not None
    return {
        "label": label,
        "target": f"{host}:{port}",
        "client_offered_groups": client_groups,
        "mtls": bool(certfile),
        "handshake_ok": connected,
        "protocol": protocol,
        "cipher": cipher,
        "openssl_negotiated_group": negotiated_group,
        "nginx_x_tls_curve": curve_hdr,
        "http_status": http_status,
        "verify_return_code": verify_rc,
        **sh,
    }


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "full"
    probes = [
        probe_endpoint(
            "pasarela-a (cliente moderno)",
            "pasarela-a",
            8443,
            "/pki/external/ca.crt",
            "X25519MLKEM768:X25519",
            http_path="/health",
        ),
        probe_endpoint(
            "pasarela-a (cliente heredado clasico)",
            "pasarela-a",
            8443,
            "/pki/external/ca.crt",
            "X25519",
            http_path="/health",
        ),
        probe_endpoint(
            "pasarela-b (cliente moderno)",
            "pasarela-b",
            8443,
            "/pki/external/ca.crt",
            "X25519MLKEM768:X25519",
            http_path="/health",
        ),
        probe_endpoint(
            "pasarela-b (cliente heredado clasico)",
            "pasarela-b",
            8443,
            "/pki/external/ca.crt",
            "X25519",
            http_path="/health",
        ),
    ]

    if mode == "full":
        for svc in ("identidad", "pagos-a", "pagos-b", "compensacion", "kms"):
            probes.append(
                probe_endpoint(
                    f"mTLS interno -> {svc}:9443 (hibrido)",
                    svc,
                    9443,
                    "/pki/internal/trust-bundle.crt",
                    "X25519MLKEM768:X25519",
                    certfile="/pki/internal/pasarela-a.crt",
                    keyfile="/pki/internal/pasarela-a.key",
                )
            )
        # Prueba negativa: cliente clásico X25519 contra mTLS interno estricto
        probes.append(
            probe_endpoint(
                "mTLS interno -> pagos-a:9443 (solo X25519, control estricto)",
                "pagos-a",
                9443,
                "/pki/internal/trust-bundle.crt",
                "X25519",
                certfile="/pki/internal/pasarela-a.crt",
                keyfile="/pki/internal/pasarela-a.key",
            )
        )

    print(json.dumps({"probes": probes}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
