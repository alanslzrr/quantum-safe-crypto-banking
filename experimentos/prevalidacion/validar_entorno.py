#!/usr/bin/env python3
"""Batería de prevalidación del entorno criptográfico de QBank (Fase 0 · Issue #2).

Ejecuta pruebas reales dentro del contenedor de referencia (OpenSSL 3.6.5,
nginx 1.30.8, liboqs 0.16.0, oqs-provider 0.12.0 y pyca/cryptography >= 48)
sin persistir claves privadas fuera de /tmp.
"""

from __future__ import annotations

import base64
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

OPENSSL_BIN = "/opt/openssl/bin/openssl"
NGINX_BIN = "/opt/nginx/sbin/nginx"
OQS_CONF = "/opt/openssl/ssl/openssl-oqs.cnf"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def run_cmd(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=merged_env,
        check=check,
    )


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Puerto 127.0.0.1:{port} no respondió en {timeout}s")


def start_nginx(conf_path: Path, env: dict[str, str] | None = None) -> subprocess.Popen[bytes]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.Popen(
        [NGINX_BIN, "-c", str(conf_path), "-g", "daemon off;"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=merged_env,
    )
    return proc


def stop_nginx(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def parse_s_client(output: str) -> dict[str, str | None]:
    def find(pattern: str) -> str | None:
        m = re.search(pattern, output, re.MULTILINE)
        return m.group(1).strip() if m else None

    group = find(r"Negotiated TLS1\.3 group:\s*(.+)") or find(r"X-TLS-Curve:\s*(.+)")
    cipher = find(r"Cipher\s*:\s*(.+)") or find(r"Cipher is\s+([^\s,]+)")
    return {
        "protocol": find(r"Protocol\s*:\s*(.+)"),
        "cipher": cipher,
        "negotiated_group": group,
        "server_temp_key": find(r"Server Temp Key:\s*(.+)"),
        "peer_signature_type": find(r"Peer signature type:\s*(.+)"),
        "verify_return_code": find(r"Verify return code:\s*(.+)"),
        "http_200": "HTTP/1.1 200 OK" in output,
    }


def generate_pki(
    workdir: Path,
    alg: str,
    prefix: str,
    extra_gen_args: list[str] | None = None,
) -> dict[str, Path]:
    """Emite CA raíz, certificado de servidor y certificado de cliente con OpenSSL 3.6."""
    gen_args = extra_gen_args or []
    ca_key = workdir / f"{prefix}_ca.key"
    ca_crt = workdir / f"{prefix}_ca.crt"
    srv_key = workdir / f"{prefix}_srv.key"
    srv_csr = workdir / f"{prefix}_srv.csr"
    srv_crt = workdir / f"{prefix}_srv.crt"
    cli_key = workdir / f"{prefix}_cli.key"
    cli_csr = workdir / f"{prefix}_cli.csr"
    cli_crt = workdir / f"{prefix}_cli.crt"
    srv_ext = workdir / f"{prefix}_srv.ext"
    cli_ext = workdir / f"{prefix}_cli.ext"

    srv_ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    cli_ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\n"
        "extendedKeyUsage=clientAuth\n"
        "subjectAltName=DNS:pagos-a.qbank.local\n",
        encoding="utf-8",
    )

    run_cmd([OPENSSL_BIN, "genpkey", "-algorithm", alg, *gen_args, "-out", str(ca_key)])
    run_cmd(
        [
            OPENSSL_BIN,
            "req",
            "-x509",
            "-new",
            "-key",
            str(ca_key),
            "-subj",
            f"/CN=QBank-Internal-CA-{prefix}",
            "-days",
            "7",
            "-out",
            str(ca_crt),
        ]
    )

    for role, key_p, csr_p, crt_p, ext_p, cn in [
        ("server", srv_key, srv_csr, srv_crt, srv_ext, "localhost"),
        ("client", cli_key, cli_csr, cli_crt, cli_ext, "pagos-a.qbank.local"),
    ]:
        run_cmd([OPENSSL_BIN, "genpkey", "-algorithm", alg, *gen_args, "-out", str(key_p)])
        run_cmd(
            [
                OPENSSL_BIN,
                "req",
                "-new",
                "-key",
                str(key_p),
                "-subj",
                f"/CN={cn}",
                "-out",
                str(csr_p),
            ]
        )
        run_cmd(
            [
                OPENSSL_BIN,
                "x509",
                "-req",
                "-in",
                str(csr_p),
                "-CA",
                str(ca_crt),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-days",
                "7",
                "-extfile",
                str(ext_p),
                "-out",
                str(crt_p),
            ]
        )

    return {
        "ca_key": ca_key,
        "ca_crt": ca_crt,
        "srv_key": srv_key,
        "srv_crt": srv_crt,
        "cli_key": cli_key,
        "cli_crt": cli_crt,
    }


def cert_der_size(crt_path: Path) -> int:
    res = run_cmd([OPENSSL_BIN, "x509", "-in", str(crt_path), "-outform", "DER"])
    return len(res.stdout)


def test_versions() -> dict:
    openssl_v = run_cmd([OPENSSL_BIN, "version"]).stdout.decode().strip()
    nginx_v_raw = run_cmd([NGINX_BIN, "-V"]).stderr.decode().strip()
    ldd_nginx = run_cmd(["ldd", NGINX_BIN]).stdout.decode()
    nginx_ssl_libs = [
        line.strip() for line in ldd_nginx.splitlines() if "libssl" in line or "libcrypto" in line
    ]
    default_groups = run_cmd([OPENSSL_BIN, "list", "-tls-groups"]).stdout.decode().strip()
    oqs_groups = (
        run_cmd([OPENSSL_BIN, "list", "-tls-groups"], env={"OPENSSL_CONF": OQS_CONF})
        .stdout.decode()
        .strip()
    )
    oqs_providers = (
        run_cmd([OPENSSL_BIN, "list", "-providers"], env={"OPENSSL_CONF": OQS_CONF})
        .stdout.decode()
        .strip()
    )
    return {
        "openssl_version": openssl_v,
        "nginx_version": nginx_v_raw.splitlines()[0],
        "nginx_built_with": next(
            (l.strip() for l in nginx_v_raw.splitlines() if "built with" in l), ""
        ),
        "nginx_linked_ssl_libs": nginx_ssl_libs,
        "python_version": platform.python_version(),
        "python_stdlib_ssl_openssl": ssl.OPENSSL_VERSION,
        "pyca_cryptography_version": cryptography.__version__,
        "arch": platform.machine(),
        "default_pqc_tls_groups": [
            g for g in default_groups.split(":") if "MLKEM" in g or g == "x25519"
        ],
        "oqs_hqc_tls_groups": [g for g in oqs_groups.split(":") if "hqc" in g.lower()],
        "oqs_provider_active": "oqsprovider" in oqs_providers and "status: active" in oqs_providers,
    }


def test_tls_hybrid_and_legacy(workdir: Path) -> dict:
    pki = generate_pki(workdir, "RSA", "rsa2048", ["-pkeyopt", "rsa_keygen_bits:2048"])
    port = 18443
    conf = workdir / "nginx_tls_hybrid.conf"
    pid_file = workdir / "nginx_tls_hybrid.pid"
    conf.write_text(
        f"""
worker_processes 1;
pid {pid_file};
error_log {workdir}/nginx_tls_hybrid_err.log info;
events {{ worker_connections 64; }}
http {{
    access_log off;
    server {{
        listen 127.0.0.1:{port} ssl;
        ssl_certificate {pki['srv_crt']};
        ssl_certificate_key {pki['srv_key']};
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve X25519MLKEM768:X25519;
        location /health {{
            add_header X-TLS-Curve "$ssl_curve" always;
            return 200 "qbank-tls-ok\\n";
        }}
    }}
}}
""",
        encoding="utf-8",
    )
    proc = start_nginx(conf)
    try:
        wait_port(port)
        req = b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"

        modern = run_cmd(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"127.0.0.1:{port}",
                "-tls1_3",
                "-ign_eof",
                "-groups",
                "X25519MLKEM768",
                "-CAfile",
                str(pki["ca_crt"]),
            ],
            input_bytes=req,
        )
        modern_parsed = parse_s_client(
            modern.stdout.decode(errors="replace") + "\n" + modern.stderr.decode(errors="replace")
        )

        legacy = run_cmd(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"127.0.0.1:{port}",
                "-tls1_3",
                "-ign_eof",
                "-groups",
                "X25519",
                "-CAfile",
                str(pki["ca_crt"]),
            ],
            input_bytes=req,
        )
        legacy_parsed = parse_s_client(
            legacy.stdout.decode(errors="replace") + "\n" + legacy.stderr.decode(errors="replace")
        )

        ok = (
            modern_parsed["http_200"]
            and modern_parsed["negotiated_group"] == "X25519MLKEM768"
            and legacy_parsed["http_200"]
            and (legacy_parsed["negotiated_group"] or "").lower() == "x25519"
        )
        return {
            "status": "OK" if ok else "FAIL",
            "rsa2048_cert_der_bytes": cert_der_size(pki["srv_crt"]),
            "modern_client": modern_parsed,
            "legacy_client": legacy_parsed,
        }
    finally:
        stop_nginx(proc)


def test_mtls_and_pki_mldsa(workdir: Path) -> dict:
    pki = generate_pki(workdir, "ML-DSA-65", "mldsa65")
    rogue = generate_pki(workdir, "ML-DSA-65", "rogue_mldsa65")

    verify_srv = run_cmd(
        [OPENSSL_BIN, "verify", "-CAfile", str(pki["ca_crt"]), str(pki["srv_crt"])]
    ).stdout.decode().strip()
    verify_cli = run_cmd(
        [OPENSSL_BIN, "verify", "-CAfile", str(pki["ca_crt"]), str(pki["cli_crt"])]
    ).stdout.decode().strip()

    ingress_port = 18444
    egress_port = 18080
    conf = workdir / "nginx_mtls_mldsa.conf"
    pid_file = workdir / "nginx_mtls_mldsa.pid"
    conf.write_text(
        f"""
worker_processes 1;
pid {pid_file};
error_log {workdir}/nginx_mtls_mldsa_err.log info;
events {{ worker_connections 64; }}
http {{
    access_log off;
    # Ingress sidecar: exige mTLS con CA ML-DSA-65 y grupo X25519MLKEM768
    server {{
        listen 127.0.0.1:{ingress_port} ssl;
        ssl_certificate {pki['srv_crt']};
        ssl_certificate_key {pki['srv_key']};
        ssl_client_certificate {pki['ca_crt']};
        ssl_verify_client on;
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve X25519MLKEM768;
        location /pagos {{
            add_header X-Client-DN "$ssl_client_s_dn" always;
            add_header X-TLS-Curve "$ssl_curve" always;
            return 200 "mtls-mldsa65-ok\\n";
        }}
    }}
    # Egress sidecar: servicio Python habla HTTP local y nginx eleva a mTLS ML-DSA-65
    server {{
        listen 127.0.0.1:{egress_port};
        location / {{
            proxy_pass https://127.0.0.1:{ingress_port};
            proxy_ssl_certificate {pki['cli_crt']};
            proxy_ssl_certificate_key {pki['cli_key']};
            proxy_ssl_trusted_certificate {pki['ca_crt']};
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 2;
            proxy_ssl_protocols TLSv1.3;
            proxy_ssl_conf_command Groups X25519MLKEM768;
            proxy_ssl_name localhost;
        }}
    }}
}}
""",
        encoding="utf-8",
    )
    proc = start_nginx(conf)
    try:
        wait_port(ingress_port)
        wait_port(egress_port)
        req = b"GET /pagos HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"

        # 1. mTLS directo con s_client + cert ML-DSA-65 válido
        valid_mtls = run_cmd(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"127.0.0.1:{ingress_port}",
                "-tls1_3",
                "-ign_eof",
                "-groups",
                "X25519MLKEM768",
                "-CAfile",
                str(pki["ca_crt"]),
                "-cert",
                str(pki["cli_crt"]),
                "-key",
                str(pki["cli_key"]),
            ],
            input_bytes=req,
        )
        valid_parsed = parse_s_client(
            valid_mtls.stdout.decode(errors="replace")
            + "\n"
            + valid_mtls.stderr.decode(errors="replace")
        )

        # 2. Control negativo: certificado de CA no confiable -> debe rechazarse (HTTP 400 o error TLS)
        untrusted = run_cmd(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"127.0.0.1:{ingress_port}",
                "-tls1_3",
                "-groups",
                "X25519MLKEM768",
                "-CAfile",
                str(pki["ca_crt"]),
                "-cert",
                str(rogue["cli_crt"]),
                "-key",
                str(rogue["cli_key"]),
            ],
            input_bytes=req,
            check=False,
        )
        untrusted_out = untrusted.stdout.decode(errors="replace") + untrusted.stderr.decode(
            errors="replace"
        )
        untrusted_rejected = ("HTTP/1.1 200 OK" not in untrusted_out) and (
            "400 Bad Request" in untrusted_out
            or "certificate" in untrusted_out.lower()
            or untrusted.returncode != 0
        )

        # 3. Sidecar-to-sidecar: Python -> nginx egress -> mTLS ML-DSA-65 -> nginx ingress
        with urllib.request.urlopen(f"http://127.0.0.1:{egress_port}/pagos", timeout=5) as resp:
            sidecar_status = resp.status
            sidecar_body = resp.read().decode().strip()
            sidecar_client_dn = resp.headers.get("X-Client-DN")
            sidecar_tls_curve = resp.headers.get("X-TLS-Curve")

        # 4. Prueba directa de Python stdlib ssl (debe fallar por estar enlazado a OpenSSL 3.0.22)
        python_direct_error = None
        try:
            ctx = ssl.create_default_context(cafile=str(pki["ca_crt"]))
            ctx.load_cert_chain(certfile=str(pki["cli_crt"]), keyfile=str(pki["cli_key"]))
            with socket.create_connection(("127.0.0.1", ingress_port), timeout=3) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname="localhost") as _:
                    python_direct_supported = True
        except Exception as exc:
            python_direct_supported = False
            python_direct_error = f"{type(exc).__name__}: {exc}"

        ok = (
            verify_srv.endswith(": OK")
            and verify_cli.endswith(": OK")
            and valid_parsed["http_200"]
            and valid_parsed["negotiated_group"] == "X25519MLKEM768"
            and (valid_parsed["peer_signature_type"] or "").lower().replace("-", "") == "mldsa65"
            and untrusted_rejected
            and sidecar_status == 200
            and sidecar_body == "mtls-mldsa65-ok"
        )
        return {
            "status": "OK" if ok else "FAIL",
            "pki_verify_server": verify_srv,
            "pki_verify_client": verify_cli,
            "mldsa65_cert_der_bytes": cert_der_size(pki["srv_crt"]),
            "direct_mtls": valid_parsed,
            "untrusted_client_rejected": untrusted_rejected,
            "sidecar_to_sidecar_mtls": {
                "http_status": sidecar_status,
                "body": sidecar_body,
                "peer_dn_seen_by_ingress": sidecar_client_dn,
                "tls_curve_seen_by_ingress": sidecar_tls_curve,
            },
            "python_stdlib_ssl_direct_mldsa": {
                "openssl_version": ssl.OPENSSL_VERSION,
                "supported": python_direct_supported,
                "error": python_direct_error,
            },
            "pki_paths_internal": pki,  # se elimina antes de serializar
        }
    finally:
        stop_nginx(proc)


def test_cms_signatures(workdir: Path, mldsa_pki: dict[str, Path]) -> dict:
    rsa_pki = generate_pki(workdir, "RSA", "cms_rsa2048", ["-pkeyopt", "rsa_keygen_bits:2048"])
    payload = workdir / "lote_pacs008.xml"
    payload.write_text(
        "<Batch id='QBANK-20261204-001'><Net entity='A'>-70.00 EUR</Net>"
        "<Net entity='B'>+70.00 EUR</Net></Batch>\n",
        encoding="utf-8",
    )

    # CMS con ML-DSA-65 (RFC 9882 exige digest explícito en OpenSSL 3.6: -md sha512)
    mldsa_p7 = workdir / "lote_mldsa65.p7s"
    run_cmd(
        [
            OPENSSL_BIN,
            "cms",
            "-sign",
            "-in",
            str(payload),
            "-signer",
            str(mldsa_pki["cli_crt"]),
            "-inkey",
            str(mldsa_pki["cli_key"]),
            "-md",
            "sha512",
            "-outform",
            "DER",
            "-out",
            str(mldsa_p7),
            "-binary",
            "-nodetach",
        ]
    )
    ver_ok = run_cmd(
        [
            OPENSSL_BIN,
            "cms",
            "-verify",
            "-inform",
            "DER",
            "-in",
            str(mldsa_p7),
            "-CAfile",
            str(mldsa_pki["ca_crt"]),
            "-noverify",
        ],
        check=False,
    )
    # Verificación estricta de cadena con -purpose any (evita restricción S/MIME emailProtection)
    ver_chain = run_cmd(
        [
            OPENSSL_BIN,
            "cms",
            "-verify",
            "-inform",
            "DER",
            "-in",
            str(mldsa_p7),
            "-CAfile",
            str(mldsa_pki["ca_crt"]),
            "-purpose",
            "any",
        ],
        check=False,
    )

    # Control de manipulación (1 byte alterado en el sobre DER)
    tampered = bytearray(mldsa_p7.read_bytes())
    tampered[-10] ^= 0xFF
    tampered_path = workdir / "lote_mldsa65_tampered.p7s"
    tampered_path.write_bytes(bytes(tampered))
    ver_tampered = run_cmd(
        [
            OPENSSL_BIN,
            "cms",
            "-verify",
            "-inform",
            "DER",
            "-in",
            str(tampered_path),
            "-CAfile",
            str(mldsa_pki["ca_crt"]),
            "-purpose",
            "any",
        ],
        check=False,
    )

    # Referencia clásica CMS con RSA-2048 para comparar tamaños
    rsa_p7 = workdir / "lote_rsa2048.p7s"
    run_cmd(
        [
            OPENSSL_BIN,
            "cms",
            "-sign",
            "-in",
            str(payload),
            "-signer",
            str(rsa_pki["cli_crt"]),
            "-inkey",
            str(rsa_pki["cli_key"]),
            "-outform",
            "DER",
            "-out",
            str(rsa_p7),
            "-binary",
            "-nodetach",
        ]
    )

    ok = ver_chain.returncode == 0 and ver_tampered.returncode != 0
    return {
        "status": "OK" if ok else "FAIL",
        "mldsa65_cms_der_bytes": mldsa_p7.stat().st_size,
        "rsa2048_cms_der_bytes": rsa_p7.stat().st_size,
        "verify_chain_ok": ver_chain.returncode == 0,
        "verify_noverify_ok": ver_ok.returncode == 0,
        "tamper_rejected": ver_tampered.returncode != 0,
    }


def test_jws_rfc9964_and_sig_sizes() -> dict:
    # ML-DSA-65 (RFC 9964) con pyca/cryptography >= 48
    mldsa_priv = mldsa.MLDSA65PrivateKey.generate()
    mldsa_pub = mldsa_priv.public_key()
    pub_raw = mldsa_pub.public_bytes_raw()

    jwk_akp = {
        "kty": "AKP",
        "alg": "ML-DSA-65",
        "kid": "qbank-id-mldsa65-01",
        "pub": b64u(pub_raw),
    }
    header = {"alg": "ML-DSA-65", "typ": "JWT", "kid": jwk_akp["kid"]}
    claims = {
        "iss": "https://identidad.qbank.local",
        "sub": "cli-entidad-a-001",
        "aud": "pagos-entidad-a",
        "tenant": "entidad-a",
        "iat": 1796390000,
        "exp": 1796393600,
    }
    signing_input = (
        f"{b64u(json.dumps(header, separators=(',', ':')).encode())}."
        f"{b64u(json.dumps(claims, separators=(',', ':')).encode())}"
    ).encode("ascii")

    sig_mldsa65 = mldsa_priv.sign(signing_input)
    jws_compact = f"{signing_input.decode('ascii')}.{b64u(sig_mldsa65)}"

    # Verificación reconstruyendo clave pública desde el JWK AKP
    pub_from_jwk = mldsa.MLDSA65PublicKey.from_public_bytes(
        base64.urlsafe_b64decode(jwk_akp["pub"] + "=" * (-len(jwk_akp["pub"]) % 4))
    )
    pub_from_jwk.verify(sig_mldsa65, signing_input)

    # Control de manipulación
    tampered_rejected = False
    try:
        pub_from_jwk.verify(sig_mldsa65, signing_input + b"x")
    except InvalidSignature:
        tampered_rejected = True

    # Comparativa de tamaños de firma clásica en la misma librería
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sig_rsa2048 = rsa_priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())

    ec_priv = ec.generate_private_key(ec.SECP256R1())
    sig_ecdsa_der = ec_priv.sign(signing_input, ec.ECDSA(hashes.SHA256()))

    ok = len(sig_mldsa65) == 3309 and len(sig_rsa2048) == 256 and tampered_rejected
    return {
        "status": "OK" if ok else "FAIL",
        "rfc": "RFC 9964 (JWS ML-DSA-65 / JWK kty=AKP)",
        "mldsa65_public_key_bytes": len(pub_raw),
        "mldsa65_signature_bytes": len(sig_mldsa65),
        "jws_compact_bytes": len(jws_compact.encode("ascii")),
        "rsa2048_signature_bytes": len(sig_rsa2048),
        "ecdsa_p256_der_signature_bytes": len(sig_ecdsa_der),
        "ratio_mldsa65_vs_rsa2048": round(len(sig_mldsa65) / len(sig_rsa2048), 2),
        "tamper_rejected": tampered_rejected,
    }


def _run_mlkem_envelope(cls_priv, label: str) -> dict:
    priv = cls_priv.generate()
    pub = priv.public_key()
    pub_raw = pub.public_bytes_raw()

    # Verificar orden de retorno de encapsulate() en cryptography 51.x
    enc_res = pub.encapsulate()
    # En pyca/cryptography: (shared_key, ciphertext) o (ciphertext, shared_key) — detectamos por longitud (shared_key = 32 B)
    if len(enc_res[0]) == 32 and len(enc_res[1]) > 32:
        shared_enc, ct = enc_res[0], enc_res[1]
        return_order = "(shared_key, ciphertext)"
    else:
        ct, shared_enc = enc_res[0], enc_res[1]
        return_order = "(ciphertext, shared_key)"

    # Derivación de KEK con HKDF-SHA256 y envoltura de DEK AES-256
    info = f"qbank-kms-kek-{label}".encode("ascii")
    kek_enc = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_enc)

    dek = os.urandom(32)
    wrap_nonce = os.urandom(12)
    wrapped_dek = AESGCM(kek_enc).encrypt(wrap_nonce, dek, associated_data=info)

    data_nonce = os.urandom(12)
    sample_pii = b'{"cliente_id":"CLI-001","iban":"ES9121000418450200051332","titular":"Prueba QBank"}'
    ciphertext_data = AESGCM(dek).encrypt(data_nonce, sample_pii, associated_data=b"qbank-pii-v1")

    # Desencapsulado, recuperación de DEK y descifrado
    shared_dec = priv.decapsulate(ct)
    assert shared_dec == shared_enc, "Secreto compartido ML-KEM no coincide"
    kek_dec = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_dec)
    recovered_dek = AESGCM(kek_dec).decrypt(wrap_nonce, wrapped_dek, associated_data=info)
    recovered_pii = AESGCM(recovered_dek).decrypt(
        data_nonce, ciphertext_data, associated_data=b"qbank-pii-v1"
    )

    ok = shared_dec == shared_enc and recovered_dek == dek and recovered_pii == sample_pii
    return {
        "status": "OK" if ok else "FAIL",
        "algorithm": label,
        "encapsulate_return_order": return_order,
        "public_key_bytes": len(pub_raw),
        "ciphertext_bytes": len(ct),
        "shared_secret_bytes": len(shared_dec),
        "dek_roundtrip_ok": recovered_dek == dek,
        "payload_roundtrip_ok": recovered_pii == sample_pii,
    }


def test_kms_mlkem() -> dict:
    x25519_pub = x25519.X25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    kem768 = _run_mlkem_envelope(mlkem.MLKEM768PrivateKey, "ML-KEM-768")
    kem1024 = _run_mlkem_envelope(mlkem.MLKEM1024PrivateKey, "ML-KEM-1024")
    return {
        "status": "OK" if (kem768["status"] == "OK" and kem1024["status"] == "OK") else "FAIL",
        "x25519_public_key_bytes": len(x25519_pub),
        "ratio_mlkem768_vs_x25519": round(kem768["public_key_bytes"] / len(x25519_pub), 2),
        "mlkem768": kem768,
        "mlkem1024": kem1024,
    }


def test_oe5_mlkem1024_tls(workdir: Path) -> dict:
    pki = generate_pki(workdir, "ML-DSA-65", "oe5_1024")
    port = 18445
    conf = workdir / "nginx_oe5_mlkem1024.conf"
    pid_file = workdir / "nginx_oe5_mlkem1024.pid"
    conf.write_text(
        f"""
worker_processes 1;
pid {pid_file};
error_log {workdir}/nginx_oe5_mlkem1024_err.log info;
events {{ worker_connections 64; }}
http {{
    access_log off;
    server {{
        listen 127.0.0.1:{port} ssl;
        ssl_certificate {pki['srv_crt']};
        ssl_certificate_key {pki['srv_key']};
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve SecP384r1MLKEM1024:MLKEM1024;
        location /health {{ add_header X-TLS-Curve "$ssl_curve" always; return 200 "oe5-1024-ok\\n"; }}
    }}
}}
""",
        encoding="utf-8",
    )
    proc = start_nginx(conf)
    try:
        wait_port(port)
        req = b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        res_h = run_cmd(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"127.0.0.1:{port}",
                "-tls1_3",
                "-ign_eof",
                "-groups",
                "SecP384r1MLKEM1024",
                "-CAfile",
                str(pki["ca_crt"]),
            ],
            input_bytes=req,
        )
        hybrid = parse_s_client(
            res_h.stdout.decode(errors="replace") + "\n" + res_h.stderr.decode(errors="replace")
        )
        res_p = run_cmd(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"127.0.0.1:{port}",
                "-tls1_3",
                "-ign_eof",
                "-groups",
                "MLKEM1024",
                "-CAfile",
                str(pki["ca_crt"]),
            ],
            input_bytes=req,
        )
        pure = parse_s_client(
            res_p.stdout.decode(errors="replace") + "\n" + res_p.stderr.decode(errors="replace")
        )
        ok = (
            hybrid["http_200"]
            and hybrid["negotiated_group"] == "SecP384r1MLKEM1024"
            and pure["http_200"]
            and pure["negotiated_group"] == "MLKEM1024"
        )
        return {
            "status": "OK" if ok else "FAIL",
            "hybrid_group_test": hybrid,
            "pure_group_test": pure,
        }
    finally:
        stop_nginx(proc)


def test_oe5_slhdsa_pki_mtls_cms(workdir: Path) -> dict:
    alg = "SLH-DSA-SHA2-128f"
    pki = generate_pki(workdir, alg, "slhdsa128f")
    verify_srv = run_cmd(
        [OPENSSL_BIN, "verify", "-CAfile", str(pki["ca_crt"]), str(pki["srv_crt"])]
    ).stdout.decode().strip()

    # 1. CMS con SLH-DSA (RFC 9814 exige digest explícito en OpenSSL 3.6: -md sha256)
    payload = workdir / "lote_slhdsa.xml"
    payload.write_text("<Batch id='QBANK-OE5-SLHDSA'/>\n", encoding="utf-8")
    p7 = workdir / "lote_slhdsa.p7s"
    run_cmd(
        [
            OPENSSL_BIN,
            "cms",
            "-sign",
            "-in",
            str(payload),
            "-signer",
            str(pki["cli_crt"]),
            "-inkey",
            str(pki["cli_key"]),
            "-md",
            "sha256",
            "-outform",
            "DER",
            "-out",
            str(p7),
            "-binary",
            "-nodetach",
        ]
    )
    cms_ver = run_cmd(
        [
            OPENSSL_BIN,
            "cms",
            "-verify",
            "-inform",
            "DER",
            "-in",
            str(p7),
            "-CAfile",
            str(pki["ca_crt"]),
            "-purpose",
            "any",
        ],
        check=False,
    )

    # 2. Comprobación directa de hoja TLS 1.3 con SLH-DSA en nginx (documenta límite real de OpenSSL 3.6.5)
    leaf_test_conf = workdir / "nginx_oe5_slhdsa_leaf.conf"
    leaf_test_conf.write_text(
        f"""
worker_processes 1;
pid {workdir}/nginx_slh_leaf.pid;
error_log stderr info;
events {{ worker_connections 16; }}
http {{
    server {{
        listen 127.0.0.1:18446 ssl;
        ssl_certificate {pki['srv_crt']};
        ssl_certificate_key {pki['srv_key']};
        ssl_protocols TLSv1.3;
        location /health {{ return 200 "ok\\n"; }}
    }}
}}
""",
        encoding="utf-8",
    )
    leaf_check = run_cmd([NGINX_BIN, "-t", "-c", str(leaf_test_conf)], check=False)
    leaf_err = (leaf_check.stderr.decode(errors="replace") + leaf_check.stdout.decode(errors="replace")).strip()
    tls_leaf_supported = leaf_check.returncode == 0

    # 3. Cadena híbrida de familias para PKI/mTLS: CA raíz SLH-DSA-SHA2-128f -> hojas ML-DSA-65 en nginx mTLS
    srv_key = workdir / "slhca_mldsa_srv.key"
    srv_csr = workdir / "slhca_mldsa_srv.csr"
    srv_crt = workdir / "slhca_mldsa_srv.crt"
    cli_key = workdir / "slhca_mldsa_cli.key"
    cli_csr = workdir / "slhca_mldsa_cli.csr"
    cli_crt = workdir / "slhca_mldsa_cli.crt"
    for key_p, csr_p, crt_p, ext_p, cn in [
        (srv_key, srv_csr, srv_crt, workdir / "slhdsa128f_srv.ext", "localhost"),
        (cli_key, cli_csr, cli_crt, workdir / "slhdsa128f_cli.ext", "pagos-a.qbank.local"),
    ]:
        run_cmd([OPENSSL_BIN, "genpkey", "-algorithm", "ML-DSA-65", "-out", str(key_p)])
        run_cmd([OPENSSL_BIN, "req", "-new", "-key", str(key_p), "-subj", f"/CN={cn}", "-out", str(csr_p)])
        run_cmd(
            [
                OPENSSL_BIN,
                "x509",
                "-req",
                "-in",
                str(csr_p),
                "-CA",
                str(pki["ca_crt"]),
                "-CAkey",
                str(pki["ca_key"]),
                "-CAcreateserial",
                "-days",
                "7",
                "-extfile",
                str(ext_p),
                "-out",
                str(crt_p),
            ]
        )

    verify_hybrid_chain = run_cmd(
        [OPENSSL_BIN, "verify", "-CAfile", str(pki["ca_crt"]), str(srv_crt), str(cli_crt)]
    ).stdout.decode().strip()

    port = 18446
    conf = workdir / "nginx_oe5_slhdsa_ca.conf"
    pid_file = workdir / "nginx_oe5_slhdsa_ca.pid"
    conf.write_text(
        f"""
worker_processes 1;
pid {pid_file};
error_log {workdir}/nginx_oe5_slhdsa_ca_err.log info;
events {{ worker_connections 64; }}
http {{
    access_log off;
    server {{
        listen 127.0.0.1:{port} ssl;
        ssl_certificate {srv_crt};
        ssl_certificate_key {srv_key};
        ssl_client_certificate {pki['ca_crt']};
        ssl_verify_client on;
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve X25519MLKEM768;
        location /health {{ add_header X-TLS-Curve "$ssl_curve" always; return 200 "oe5-slhdsa-ca-mtls-ok\\n"; }}
    }}
}}
""",
        encoding="utf-8",
    )
    proc = start_nginx(conf)
    try:
        wait_port(port)
        req = b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        res_m = run_cmd(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"127.0.0.1:{port}",
                "-tls1_3",
                "-ign_eof",
                "-groups",
                "X25519MLKEM768",
                "-CAfile",
                str(pki["ca_crt"]),
                "-cert",
                str(cli_crt),
                "-key",
                str(cli_key),
            ],
            input_bytes=req,
        )
        mtls = parse_s_client(
            res_m.stdout.decode(errors="replace") + "\n" + res_m.stderr.decode(errors="replace")
        )
        ok = (
            verify_srv.endswith(": OK")
            and cms_ver.returncode == 0
            and mtls["http_200"]
            and (mtls["verify_return_code"] or "").startswith("0 (ok)")
        )
        return {
            "status": "OK" if ok else "FAIL",
            "algorithm": alg,
            "slhdsa_leaf_cert_der_bytes": cert_der_size(pki["srv_crt"]),
            "slhdsa_ca_mldsa_leaf_cert_der_bytes": cert_der_size(srv_crt),
            "cms_der_bytes": p7.stat().st_size,
            "pki_x509_verify_ok": verify_srv.endswith(": OK"),
            "cms_rfc9814_verify_ok": cms_ver.returncode == 0,
            "tls13_slhdsa_leaf_supported": tls_leaf_supported,
            "tls13_slhdsa_leaf_error": None if tls_leaf_supported else leaf_err,
            "mtls_slhdsa_ca_with_mldsa65_leaves": {
                "chain_verify": verify_hybrid_chain,
                "handshake": mtls,
            },
        }
    finally:
        stop_nginx(proc)


def test_oe5_hqc_tls(workdir: Path) -> dict:
    pki = generate_pki(workdir, "ML-DSA-65", "oe5_hqc")
    port = 18447
    conf = workdir / "nginx_oe5_hqc.conf"
    pid_file = workdir / "nginx_oe5_hqc.pid"
    conf.write_text(
        f"""
worker_processes 1;
pid {pid_file};
error_log {workdir}/nginx_oe5_hqc_err.log info;
events {{ worker_connections 64; }}
http {{
    access_log off;
    server {{
        listen 127.0.0.1:{port} ssl;
        ssl_certificate {pki['srv_crt']};
        ssl_certificate_key {pki['srv_key']};
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve x25519_hqc1:hqc1;
        location /health {{ add_header X-TLS-Curve "$ssl_curve" always; return 200 "oe5-hqc-ok\\n"; }}
    }}
}}
""",
        encoding="utf-8",
    )
    oqs_env = {"OPENSSL_CONF": OQS_CONF}
    proc = start_nginx(conf, env=oqs_env)
    try:
        wait_port(port)
        req = b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        res_h = run_cmd(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"127.0.0.1:{port}",
                "-tls1_3",
                "-ign_eof",
                "-groups",
                "x25519_hqc1",
                "-CAfile",
                str(pki["ca_crt"]),
            ],
            env=oqs_env,
            input_bytes=req,
        )
        hybrid = parse_s_client(
            res_h.stdout.decode(errors="replace") + "\n" + res_h.stderr.decode(errors="replace")
        )
        res_p = run_cmd(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"127.0.0.1:{port}",
                "-tls1_3",
                "-ign_eof",
                "-groups",
                "hqc1",
                "-CAfile",
                str(pki["ca_crt"]),
            ],
            env=oqs_env,
            input_bytes=req,
        )
        pure = parse_s_client(
            res_p.stdout.decode(errors="replace") + "\n" + res_p.stderr.decode(errors="replace")
        )
        ok = (
            hybrid["http_200"]
            and hybrid["negotiated_group"] == "x25519_hqc1"
            and pure["http_200"]
            and pure["negotiated_group"] == "hqc1"
        )
        return {
            "status": "OK" if ok else "FAIL",
            "provider_config": OQS_CONF,
            "hybrid_group_test": hybrid,
            "pure_group_test": pure,
        }
    finally:
        stop_nginx(proc)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="qbank-preval-") as tmp:
        workdir = Path(tmp)
        versions = test_versions()
        tls_hybrid = test_tls_hybrid_and_legacy(workdir)
        mtls_mldsa = test_mtls_and_pki_mldsa(workdir)
        mldsa_pki = mtls_mldsa.pop("pki_paths_internal")
        cms_mldsa = test_cms_signatures(workdir, mldsa_pki)
        jws_mldsa = test_jws_rfc9964_and_sig_sizes()
        kms_mlkem = test_kms_mlkem()
        oe5_1024_tls = test_oe5_mlkem1024_tls(workdir)
        oe5_slhdsa = test_oe5_slhdsa_pki_mtls_cms(workdir)
        oe5_hqc = test_oe5_hqc_tls(workdir)

    report = {
        "versions": versions,
        "tests": {
            "tls_hybrid_and_legacy": tls_hybrid,
            "pki_and_mtls_mldsa65": mtls_mldsa,
            "cms_mldsa65": cms_mldsa,
            "jws_rfc9964_mldsa65": jws_mldsa,
            "kms_envelope_mlkem": kms_mlkem,
            "oe5_mlkem1024_tls": oe5_1024_tls,
            "oe5_slhdsa_pki_mtls_cms": oe5_slhdsa,
            "oe5_hqc_tls_oqsprovider": oe5_hqc,
        },
    }
    all_ok = all(t["status"] == "OK" for t in report["tests"].values())
    report["overall_status"] = "OK" if all_ok else "FAIL"

    output = json.dumps(report, indent=2, ensure_ascii=False)
    print(output)
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(output + "\n", encoding="utf-8")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
