# Evidencia · Línea base clásica de QBank (OE1 y OE4)

| Dato | Registro |
|---|---|
| **Pregunta** | Verificar los cinco flujos bancarios y el cliente heredado sobre dos entidades reales en Apache Fineract con criptografía clásica, y fijar la medición de referencia de tamaños, latencia y TPS ([ficha de línea base](../../fases/01-linea-base.md)). |
| **Procedencia** | 4 de diciembre de 2026 (CET) · rama `linea-base-clasica` sobre `cea7eec` · [Issue #3](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/3). Imágenes: `apache/fineract:1.12.1`, `postgres:16-alpine`, `qbank-referencia:0.1` (OpenSSL `3.6.5`, nginx `1.30.8`) y `qbank-servicio:0.1` (Python `3.12.16`, FastAPI `0.115.6`, `pyca/cryptography 51.0.1`). |
| **Condiciones** | Equipo local Apple Silicon (`arm64` / `aarch64`), Docker `29.7.2`, perfil clásico (`TLS_EXTERNAL_GROUPS=X25519`, `TLS_INTERNAL_GROUPS=X25519`, `INTERNAL_PKI_PROFILE=RSA-2048`, `JWS_SIGN_ALG=ES256`, `PACS_SIGN_ALG=ES256`, `CMS_SIGN_ALG=RSA-2048`, `KMS_ACTIVE_ALG=RSA-2048`). Carga OE4: 4 *workers* con juegos independientes de cuentas, 60 operaciones (40 % saldo, 30 % transferencia interna, 30 % interbancaria `pacs.008`) más cierre y liquidación de lote CMS. |
| **Reproducción** | 1) `docker compose up -d` y `./infra/fineract/bootstrap_tenants.sh`. 2) `pruebas/test_flujos_linea_base.py` -> [pruebas-funcionales.json](pruebas-funcionales.json). 3) `herramientas/medir_linea_base.py --mode clasico --workers 4 --iterations 60` -> [medicion-clasica.json](medicion-clasica.json). |
| **Observación** | 6/6 pruebas superadas (100 %): los cinco flujos de negocio con conciliación exacta e idempotencia del lote CMS (`-70,00 EUR` en `entidad-a`, `+70,00 EUR` en `entidad-b`) y operación completa del cliente heredado sobre TLS 1.3 `X25519`. Medición clásica bajo carga (0 errores): `29,62 ops/s`, `17,77 TPS`, mediana global `117,54 ms` y `p95` global `245,57 ms`. |
| **Decisión** | **Criterio cumplido (OE1 y línea base OE4).** Conservamos `compose.yaml` y esta configuración clásica como punto de retorno de la Oleada 1 y base del [inventario criptográfico](../../fases/02-inventario.md). |

## Resultados funcionales (OE1)

| Prueba | Esperado | Observado | Estado |
|---|---|---|---|
| Alta de cliente (A1, A2, B1) | Saldos iniciales `1000,00`, `500,00` y `1000,00 EUR` + cifrado PII vía KMS | Cuentas creadas en `entidad_a` y `entidad_b` con `KMS=RSA-2048` | **OK** |
| Consulta de saldo | `1000,00 EUR` en A1 y B1 + descifrado PII en KMS | `1000,00 EUR`, JWS `ES256`, `kms_decrypt_ok: true` | **OK** |
| Transferencia interna (`150,00 EUR`) | A1=`850,00 EUR`, A2=`650,00 EUR` | A1=`850,00 EUR`, A2=`650,00 EUR` (`transfer_id=1`) | **OK** |
| Transferencia interbancaria (`pacs.008`) | `100,00 EUR` A→B y `30,00 EUR` B→A aceptadas | Ambas `ACCEPTED`, firma `ES256` (`64 B`), auditoría KMS `RSA-2048` | **OK** |
| Liquidación por lotes CMS e idempotencia | Posición neta A=`-70,00`, B=`+70,00`; A1=`780,00`, B1=`1070,00`; reentrega idempotente | CMS `RSA-2048` (`2.158 B`), saldos exactos y `replay_already_settled: true` | **OK** |
| Cliente heredado (`OpenSSL 3.0.22`) | Conexión clásica `X25519` y transferencia `50,00 EUR` (`450,00` / `250,00`) | `TLSv1.3` / `X25519`, saldos `450,00` y `250,00 EUR` | **OK** |

## Medición clásica de referencia (OE4)

| Métrica | Valor observado |
|---|---|
| Operaciones completadas / errores | `60 / 60` (`0` errores) en `2,025 s` (`4` *workers*) |
| Rendimiento global / transferencias | `29,62 ops/s` · **`17,77 TPS`** |
| Latencia global (mediana / p95) | **`117,54 ms`** / **`245,57 ms`** |
| Consulta de saldo (mediana / p95) | `85,88 ms` / `116,95 ms` (`n = 24`) |
| Transferencia interna (mediana / p95) | `126,34 ms` / `161,13 ms` (`n = 18`) |
| Transferencia interbancaria `pacs.008` (mediana / p95) | `182,13 ms` / `254,36 ms` (`n = 18`) |
| Cierre y liquidación de lote CMS (18 órdenes) | `690,00 ms` (`RSA-2048`, `5.380 B` DER) |
| Tamaños de activos clásicos | Cert interno `938 B` · Cert externo `936 B` · Firma JWS `ES256` `64 B` (token `367 B`) · Firma `pacs.008` `ES256` `64 B` (XML `523 B`) · Clave pública KMS `RSA-2048` `294 B` |
