#!/usr/bin/env python3
"""Invoca un servicio interno (:9443) por la red de Compose con mTLS, sin pasar por las pasarelas.

El registro de órdenes, el cierre y la entrega de lotes y las operaciones del KMS no se publican en
:8443/:8444.
La petición se ejecuta en un proceso propio porque necesita OpenSSL 3.6.5 (certificados ML-DSA), que no
puede convivir con el módulo ssl de Python (OpenSSL 3.0) si el proceso que llama ya lo ha cargado.

Uso desde un contenedor de qbank_net con el volumen de la PKI montado en /pki:
  python3 herramientas/llamada_interna.py compensacion POST /api/v1/lotes/cerrar
El cuerpo JSON, si lo hay, se lee de la entrada estándar.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path


def llamar(servicio: str, metodo: str, ruta: str, cuerpo: dict | None = None) -> tuple[dict, float]:
    """Devuelve el cuerpo JSON y la duración en ms de la petición, sin contar el arranque del proceso."""
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), servicio, metodo, ruta],
        input="" if cuerpo is None else json.dumps(cuerpo),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"{metodo} {servicio}{ruta} falló: {proc.stdout.strip() or proc.stderr.strip()}")
    out = json.loads(proc.stdout)
    return out["body"], out["duration_ms"]


def main() -> int:
    from arnes_continuidad import OpenSSL36HTTPClient

    servicio, metodo, ruta = sys.argv[1:4]
    entrada = "" if sys.stdin.isatty() else sys.stdin.read()
    cuerpo = json.loads(entrada) if entrada.strip() else None
    cliente = OpenSSL36HTTPClient.interno()
    t0 = time.perf_counter()
    status, _, body = cliente.request(servicio, 9443, metodo, ruta, body=cuerpo, timeout=60.0)
    duration_ms = (time.perf_counter() - t0) * 1000.0
    print(json.dumps({"status": status, "duration_ms": duration_ms, "body": body}, ensure_ascii=False))
    return 0 if status < 400 else 1


if __name__ == "__main__":
    raise SystemExit(main())
