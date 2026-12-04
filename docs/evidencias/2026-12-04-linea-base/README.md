# Evidencia · Línea base clásica de QBank (OE1 y OE4)

| Dato | Registro |
|---|---|
| **Pregunta** | Verificar los cinco flujos bancarios y el cliente heredado sobre dos entidades reales en Apache Fineract con criptografía clásica, y fijar una medición estadísticamente sólida de referencia (tamaños, latencias, TPS, cierres CMS y *handshakes* TLS nuevos) para OE4 ([ficha de línea base](../../fases/01-linea-base.md)). |
| **Procedencia** | 4 de diciembre de 2026 (CET) · base `809b58b` · [Issue #3](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/3). Imágenes: `apache/fineract:1.12.1`, `postgres:16-alpine`, `qbank-referencia:0.1` (OpenSSL `3.6.5`, nginx `1.30.8`) y `qbank-servicio:0.1` (Python `3.12.16`, FastAPI `0.115.6`, `pyca/cryptography 51.0.1`). |
| **Condiciones** | Equipo local Apple Silicon (`aarch64`), Docker `29.7.2` (`14` vCPU, `7,75 GiB` RAM), perfil clásico (`TLS_EXTERNAL_GROUPS=X25519`, `TLS_INTERNAL_GROUPS=X25519`, `INTERNAL_PKI_PROFILE=RSA-2048`, `JWS_SIGN_ALG=ES256`, `PACS_SIGN_ALG=ES256`, `CMS_SIGN_ALG=RSA-2048`, `KMS_ACTIVE_ALG=RSA-2048`). Carga OE4: `5` repeticiones × `1.000` operaciones (`100` descartadas de calentamiento por corrida), `4` *workers* con cuentas limpias por corrida, semilla base `20261204`, mezcla `40 % / 30 % / 30 %`; `30` cierres CMS dedicados de `10` órdenes; `1.000` *handshakes* TLS externos + `1.000` internos mTLS sin reanudación de sesión. |
| **Reproducción** | 1) `docker compose up -d` y `./infra/fineract/bootstrap_tenants.sh`. 2) `pruebas/test_flujos_linea_base.py` -> [pruebas-funcionales.json](pruebas-funcionales.json). 3) `herramientas/medir_linea_base.py --mode clasico --runs 5 --iterations 1000 --warmup 100 --workers 4 --seed 20261204 --cms-batches 30 --cms-batch-size 10 --tls-handshakes 1000` -> [medicion-clasica.json](medicion-clasica.json). |
| **Observación** | 6/6 pruebas funcionales superadas (100 %). En OE4 (`5.000` operaciones medidas, `0` errores): mediana entre corridas de **`19,37 TPS`** (`± 0,41`, rango `18,97–20,10`), `32,29 ops/s` (`± 0,69`), mediana global agrupada **`102,26 ms`** y `p95` global **`256,83 ms`**. Cierres CMS dedicados (`30/30`): mediana **`593,81 ms`**, `p95` **`1.038,53 ms`**. *Handshakes* nuevos (`2 × 1.000`, `0` errores): TLS externo **`0,612 ms`** / `p95` **`0,796 ms`** (`1.542,81 hs/s`); mTLS interno **`0,982 ms`** / `p95` **`1,143 ms`** (`991,22 hs/s`). |
| **Decisión** | **Criterio cumplido (OE1 y línea base OE4).** Conservamos `compose.yaml`, la semilla `20261204` y estos mismos parámetros de carga para repetir la comparación exacta en los modos híbrido (Oleada 2) y poscuántico (Oleada 4). |

## Resultados funcionales (OE1)

| Prueba | Esperado | Observado | Estado |
|---|---|---|---|
| Alta de cliente (A1, A2, B1) | Saldos iniciales `1000,00`, `500,00` y `1000,00 EUR` + cifrado PII vía KMS | Cuentas creadas en `entidad_a` y `entidad_b` con `KMS=RSA-2048` | **OK** |
| Consulta de saldo | `1000,00 EUR` en A1 y B1 + descifrado PII en KMS | `1000,00 EUR`, JWS `ES256`, `kms_decrypt_ok: true` | **OK** |
| Transferencia interna (`150,00 EUR`) | A1=`850,00 EUR`, A2=`650,00 EUR` | A1=`850,00 EUR`, A2=`650,00 EUR` (`transfer_id=1`) | **OK** |
| Transferencia interbancaria (`pacs.008`) | `100,00 EUR` A→B y `30,00 EUR` B→A aceptadas | Ambas `ACCEPTED`, firma `ES256` (`64 B`), auditoría KMS `RSA-2048` | **OK** |
| Liquidación por lotes CMS e idempotencia | Posición neta A=`-70,00`, B=`+70,00`; A1=`780,00`, B1=`1070,00`; reentrega idempotente | CMS `RSA-2048` (`2.158 B`), saldos exactos y `replay_already_settled: true` | **OK** |
| Cliente heredado (`OpenSSL 3.0.22`) | Conexión clásica `X25519` y transferencia `50,00 EUR` (`450,00` / `250,00`) | `TLSv1.3` / `X25519`, saldos `450,00` y `250,00 EUR` | **OK** |

## Medición clásica de referencia (OE4 · `5 × 1.000` ops + `30` lotes CMS + `2 × 1.000` *handshakes*)

### Carga transaccional (`5.000` ops medidas, `500` de calentamiento descartadas, `0` errores)

| Métrica | Mediana entre 5 corridas | Media ± desv. (rango) | Agrupado (`n`) |
|---|---|---|---|
| Operaciones por segundo | `32,29 ops/s` | `32,46 ± 0,69` (`31,62–33,50`) | — |
| Transferencias por segundo (TPS) | **`19,37 TPS`** | `19,48 ± 0,41` (`18,97–20,10`) | — |
| Latencia global (p50 / p95) | `102,76 ms` / `257,74 ms` | `102,60 ± 2,25` / `255,29 ± 5,65 ms` | **`102,26 ms`** / **`256,83 ms`** (`5.000`) |
| Consulta de saldo (p50 / p95) | `77,00 ms` / `117,73 ms` | `76,43 ± 2,93` / `116,67 ± 2,30 ms` | `76,70 ms` / `116,19 ms` (`2.000`) |
| Transferencia interna (p50 / p95) | `101,14 ms` / `142,31 ms` | `100,67 ± 2,40` / `141,37 ± 5,41 ms` | `100,59 ms` / `141,77 ms` (`1.500`) |
| Transferencia interbancaria `pacs.008` (p50 / p95) | `193,37 ms` / `296,37 ms` | `190,25 ± 5,81` / `297,98 ± 10,45 ms` | `190,27 ms` / `298,63 ms` (`1.500`) |

### Cierre de lotes CMS y *handshakes* TLS 1.3 nuevos (`0` errores)

| Banco dedicado | Muestra | Mediana (p50) | Percentil 95 (p95) | Tasa / tamaño |
|---|---|---|---|---|
| Cierre de lote CMS (`RSA-2048`, `10` órdenes/lote) | `30` lotes | **`593,81 ms`** | **`1.038,53 ms`** | Sobre DER mediana `3.793 B` |
| *Handshake* TLS externo (`pasarela-a:8443`, `X25519` + `RSA-2048`) | `1.000` nuevos | **`0,612 ms`** | **`0,796 ms`** | **`1.542,81 hs/s`** |
| *Handshake* mTLS interno (`pagos-a:9443`, `X25519` + `RSA-2048` mutuo) | `1.000` nuevos | **`0,982 ms`** | **`1,143 ms`** | **`991,22 hs/s`** |

### Tamaños clásicos y doble comparativa de referencia (OE4)

| Superficie | Primitiva clásica real | Tamaño clásico | Referencia poscuántica | Factor real |
|---|---|---|---|---|
| JWS (`identidad`) y `pacs.008` (`pagos`) | `ES256` (ECDSA P-256) | `64 B` (token JWS `367 B`, XML `525 B`) | Firma `ML-DSA-65` (`3.309 B`) | **`51,70×`** |
| PKI interna (`X.509`) y lotes `CMS` (`compensacion`) | `RSA-2048` | `256 B` (cert DER `938 B`, CMS 10 órd. `3.793 B`) | Firma `ML-DSA-65` (`3.309 B`) | **`12,93×`** |
| Intercambio de claves TLS | `X25519` | `32 B` | Clave pública `ML-KEM-768` (`1.184 B`) | **`37,00×`** |
| Envoltura de claves en KMS | `RSA-2048` (SPKI DER) | `294 B` | Clave pública `ML-KEM-768` (`1.184 B`) | `4,03×` |
