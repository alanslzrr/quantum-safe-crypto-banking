#!/usr/bin/env python3
"""Cliente heredado de QBank restringido estrictamente a criptografía clásica.

Utiliza el módulo ssl estándar de Python (OpenSSL 3.0.x, sin grupos ML-KEM ni
certificados ML-DSA) para acreditar que un cliente clásico sigue operando a
través de pasarela-a antes, durante y después de cada oleada de migración.
"""

from __future__ import annotations

import json
import os
import ssl
import sys
import urllib.request

GATEWAY_URL = os.environ.get("QBANK_GATEWAY_A", "https://pasarela-a:8443")
CA_FILE = os.environ.get("QBANK_EXT_CA", "/pki/external/ca.crt")


def _build_classical_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=CA_FILE)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    # Restringir explícitamente al grupo clásico X25519
    if hasattr(ctx, "set_ecdh_curve"):
        ctx.set_ecdh_curve("X25519")
    return ctx


def _request(
    ctx: ssl.SSLContext,
    method: str,
    path: str,
    body: dict | None = None,
    token: str | None = None,
) -> tuple[int, dict, dict]:
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{GATEWAY_URL}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, context=ctx, timeout=20) as resp:
        return resp.status, dict(resp.headers.items()), json.loads(resp.read().decode("utf-8"))


def run_legacy_check() -> dict:
    ctx = _build_classical_ssl_context()
    # 1. Solicitar token como cliente heredado
    st_tok, hdr_tok, tok = _request(
        ctx,
        "POST",
        "/oauth/token",
        {
            "client_id": "qbank-heredado",
            "client_secret": "qbank-heredado-secret",
            "tenant": "entidad-a",
            "subject": "cliente-heredado-01",
        },
    )
    assert st_tok == 200
    access_token = tok["access_token"]

    # 2. Alta de dos cuentas y transferencia interna desde el cliente clásico
    st1, hdr1, c1 = _request(
        ctx,
        "POST",
        "/api/v1/clientes",
        {"firstname": "Heredado", "lastname": "Uno", "dni": "00000001H", "initial_deposit": "500.00"},
        token=access_token,
    )
    st2, _, c2 = _request(
        ctx,
        "POST",
        "/api/v1/clientes",
        {"firstname": "Heredado", "lastname": "Dos", "dni": "00000002H", "initial_deposit": "200.00"},
        token=access_token,
    )
    st_tr, _, tr = _request(
        ctx,
        "POST",
        "/api/v1/transferencias/internas",
        {"from_account_id": c1["account_id"], "to_account_id": c2["account_id"], "amount": "50.00"},
        token=access_token,
    )
    st_bal, _, bal = _request(
        ctx, "GET", f"/api/v1/cuentas/{c1['account_id']}/saldo", token=access_token
    )

    ok = (
        st1 == 200
        and st2 == 200
        and st_tr == 200
        and st_bal == 200
        and bal["balance"] == "450.00"
        and tr["to_balance_after"] == "250.00"
    )
    return {
        "status": "OK" if ok else "FAIL",
        "client_openssl": ssl.OPENSSL_VERSION,
        "tls_curve_observed": hdr1.get("X-TLS-Curve") or hdr_tok.get("X-TLS-Curve"),
        "tls_protocol_observed": hdr1.get("X-TLS-Protocol") or hdr_tok.get("X-TLS-Protocol"),
        "token_alg": tok["alg"],
        "from_account_id": c1["account_id"],
        "to_account_id": c2["account_id"],
        "from_balance_after": bal["balance"],
        "to_balance_after": tr["to_balance_after"],
    }


def main() -> int:
    result = run_legacy_check()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["status"] == "OK" else 1


if __name__ == "__main__":
    raise SystemExit(main())
