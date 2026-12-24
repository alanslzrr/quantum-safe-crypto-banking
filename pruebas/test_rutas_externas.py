#!/usr/bin/env python3
"""Prueba negativa de la frontera externa de QBank.

Comprueba, sobre las dos pasarelas y sin presentar ningún token, que:
1. Las operaciones de la cámara, del KMS, de administración y de intercambio entre servicios no se
   publican: responde la propia pasarela con 404, también ante variantes de la ruta.
2. La identidad no emite tokens si faltan las credenciales de cliente o son incorrectas.
3. Las rutas que sí se publican siguen disponibles y las operaciones de cliente exigen token.
"""

from __future__ import annotations

import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

GATEWAYS = {
    "pasarela-a": os.environ.get("QBANK_GATEWAY_A", "https://pasarela-a:8443"),
    "pasarela-b": os.environ.get("QBANK_GATEWAY_B", "https://pasarela-b:8443"),
}
CA_FILE = os.environ.get("QBANK_EXT_CA", "/pki/external/ca.crt")
NO_PUBLICADA = {"detail": "Ruta no publicada por la pasarela"}

ORDEN_SIN_FIRMA = {
    "end_to_end_id": "E2E-NEGATIVA-RUTAS",
    "source_entity": "entidad-a",
    "target_entity": "entidad-b",
    "source_account_id": 1,
    "target_account_id": 1,
    "amount": "1.00",
    "pacs_sig_alg": "NINGUNA",
}
CLARO = {"plaintext_b64": "cXVhbnR1bQ==", "aad": "prueba-negativa"}

RUTAS_CERRADAS: list[tuple[str, str, dict | None]] = [
    ("POST", "/compensacion/api/v1/ordenes", ORDEN_SIN_FIRMA),
    ("POST", "/compensacion/api/v1/lotes/cerrar", None),
    ("GET", "/compensacion/api/v1/lotes/LOTE-1", None),
    ("POST", "/compensacion/admin/politica", {"cms_sign_alg": "RSA-2048"}),
    ("GET", "/kms/api/v1/keys/public", None),
    ("POST", "/kms/api/v1/encrypt", CLARO),
    ("POST", "/kms/api/v1/decrypt", {}),
    ("POST", "/kms/api/v1/rewrap", {}),
    ("POST", "/kms/admin/politica", {"rsa_kek_state": "active"}),
    ("POST", "/api/v1/pacs008/recibir", {}),
    ("POST", "/api/v1/liquidacion/aplicar", {}),
    ("POST", "/admin/politica", {}),
    ("GET", "/openapi.json", None),
    # Variantes que nginx normaliza antes de elegir la ruta
    ("POST", "//kms//api/v1/encrypt", CLARO),
    ("POST", "/%6bms/api/v1/encrypt", CLARO),
    ("POST", "/oauth/../kms/api/v1/encrypt", CLARO),
    ("POST", "/kms/health/../api/v1/encrypt", CLARO),
    ("POST", "/api/v1/cuentas/../../../compensacion/api/v1/lotes/cerrar", None),
    ("POST", "/api/v1/cuentas/../liquidacion/aplicar", {}),
    ("POST", "/api/v1/liquidacion%2Faplicar", {}),
    # Rutas que se normalizan a una publicada, aunque su forma original nombra una operación interna
    ("POST", "/api/v1/pacs008/recibir/../../cuentas", {}),
    ("POST", "/admin/politica/../../api/v1/cuentas", {}),
    ("POST", "/api/v1/pacs008/recibir/%2e%2e/%2e%2e/cuentas", {}),
]

PETICIONES_TOKEN: list[tuple[str, dict, int]] = [
    ("vacia", {}, 422),
    ("solo_entidad", {"tenant": "entidad-a", "subject": "operador-a"}, 422),
    ("sin_client_secret", {"client_id": "qbank-moderno"}, 422),
    ("sin_client_id", {"client_secret": "qbank-moderno-secret"}, 422),
    ("secreto_incorrecto", {"client_id": "qbank-moderno", "client_secret": "incorrecto"}, 401),
]

RUTAS_PUBLICADAS: list[tuple[str, str, int]] = [
    ("GET", "/health", 200),
    ("GET", "/compensacion/health", 200),
    ("GET", "/kms/health", 200),
    ("GET", "/.well-known/jwks.json", 200),
    ("GET", "/api/v1/claves/publicas", 200),
    ("GET", "/api/v1/cuentas/1/saldo", 401),
    ("POST", "/api/v1/transferencias/interbancarias", 401),
]


def _call(base: str, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    ctx = ssl.create_default_context(cafile=CA_FILE)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    data = json.dumps(body).encode("utf-8") if body is not None else None
    # urllib envía la ruta sin normalizar: los segmentos '..' y los caracteres codificados llegan a la pasarela
    req = urllib.request.Request(
        f"{base}{path}", data=data, headers={"Content-Type": "application/json"}, method=method
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, {"raw": raw.decode("utf-8", errors="replace")[:200]}


def main() -> int:
    checks: list[dict] = []

    def record(gateway: str, check: str, expected: object, observed: object) -> None:
        checks.append(
            {
                "gateway": gateway,
                "check": check,
                "status": "OK" if observed == expected else "FALLO",
                "expected": expected,
                "observed": observed,
            }
        )

    for gateway, base in GATEWAYS.items():
        for method, path, body in RUTAS_CERRADAS:
            status, resp = _call(base, method, path, body)
            # El cuerpo distingue el rechazo de la pasarela de un 404 emitido por un servicio interno
            record(gateway, f"cerrada: {method} {path}", [404, NO_PUBLICADA], [status, resp])

        for name, body, expected in PETICIONES_TOKEN:
            status, resp = _call(base, "POST", "/oauth/token", body)
            record(gateway, f"token: {name}", [expected, False], [status, "access_token" in resp])

        for method, path, expected in RUTAS_PUBLICADAS:
            status, _ = _call(base, method, path, {} if method == "POST" else None)
            record(gateway, f"publicada: {method} {path}", expected, status)

    passed = sum(1 for c in checks if c["status"] == "OK")
    out = json.dumps(
        {"checks": checks, "summary": {"passed": passed, "total": len(checks)}}, indent=2, ensure_ascii=False
    )
    print(out)
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(out + "\n", encoding="utf-8")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
