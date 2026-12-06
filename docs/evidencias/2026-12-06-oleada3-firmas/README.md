# Evidencia · Oleada 3 · Firmas de negocio y tokens (`ML-DSA-65` en JWS, `pacs.008` y CMS)

| Dato | Registro |
|---|---|
| **Pregunta** | Migrar a `ML-DSA-65` las firmas de capa de aplicación que persisten fuera de la conexión TLS —tokens JWS (RFC 9964), órdenes ISO 20022 `pacs.008` y lotes CMS (RFC 9882 con `-md sha512` y atributos firmados)— manteniendo continuidad bajo carga, política anti-rebaja por emisor, mensajes en vuelo y lotes mixtos, límites HTTP validados, claves separadas de mTLS y vuelta atrás controlada ([ficha de Oleada 3](../../fases/05-firmas.md)). |
| **Procedencia** | 6 de diciembre de 2026, `12:12:38–12:18:58 UTC` (`13:12–13:18 CET`) · rama `oleada-3-firmas-negocio` sobre `ba0b817` · [Issue #7](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/7). Imágenes: `qbank-servicio:0.1` (`Python 3.12.16`, `pyca/cryptography 51.0.1`, `FastAPI 0.115.6`, `uvicorn`), `qbank-referencia:0.1` (`OpenSSL 3.6.5`, `nginx 1.30.8`), `apache/fineract:1.12.1`. |
| **Condiciones** | Pila QBank completa tras Oleada 2 (`X25519MLKEM768` + mTLS `ML-DSA-65`). Cambios de política en caliente sin reinicio ni pérdida de claves en memoria ([aplicar_firmas_vivo.sh](../../../herramientas/aplicar_firmas_vivo.sh)). Carga continua de 3 *workers* modernos + 1 *worker* heredado con trazabilidad `in_flight`. |
| **Reproducción** | 1) Experimento de cabeceras HTTP (`4 8k` por defecto frente a `4 16k`): [cabeceras-http.json](cabeceras-http.json). 2) Continuidad bajo carga en 7 etapas: `./herramientas/ejecutar_oleada3.sh` -> [continuidad-oleada3.json](continuidad-oleada3.json). 3) Seguridad, anti-rebaja, lote mixto, lote histórico RSA, separación de claves y vuelta atrás: `python3 herramientas/pruebas_seguridad_oleada3.py` -> [verificacion-oleada3.json](verificacion-oleada3.json). 4) Benchmark de `30` lotes CMS `ML-DSA-65` (`10` órdenes/lote): `verificar_oleada3.py bench-cms 30 10` -> [cms-mldsa-30lotes.json](cms-mldsa-30lotes.json). 5) Los 5 flujos + cliente heredado (`OpenSSL 3.0.22`): `pruebas/test_flujos_linea_base.py` -> [flujos-despues.json](flujos-despues.json). |
| **Observación** | **Continuidad OE3:** **`1.730 / 1.730` ops (`0` fallos)**, **`19/19` (`100 %`) cambios de política con tráfico activo `in_flight`** (máx. `4/4` *workers*), `411` órdenes liquidadas en lote CMS `ML-DSA-65` con **discrepancia contable `0,00 EUR`**. **Seguridad y transición:** las 5 pruebas negativas rechazadas (rebaja por emisor `403`, rebaja JWS post-corte `401`, confusión `kid`/`alg` `401`, manipulaciones JWS/XML/CMS `401`/`400`), lote mixto (`2 ES256 + 2 ML-DSA-65`) liquidado con idempotencia `OK`, lote histórico `RSA-2048` verificable, vuelta atrás verificando artefactos `ML-DSA-65` previos `OK`, y **separación total de claves** respecto a mTLS de Oleada 2. **Cabeceras HTTP:** con nginx por defecto (`4 8k`) falla una cabecera `> 8 KB` (`400 Request Header Or Cookie Too Large`); tras fijar `large_client_header_buffers 4 16k`, los 4 casos devuelven `200 OK`. **CMS (`30 × 10` órdenes):** `11.658 B` DER (`3,07×` vs `3.793 B` RSA-2048), `p50 = 895,78 ms`, `p95 = 1.281,57 ms`, `0` errores. **Flujos + cliente heredado:** `6/6 OK`. |
| **Decisión** | **Criterios cumplidos (OE3 · Oleada 3).** Fijamos `JWS_SIGN_ALG=ML-DSA-65`, `PACS_SIGN_ALG=ML-DSA-65` y `CMS_SIGN_ALG=ML-DSA-65` en `compose.yaml` y `large_client_header_buffers 4 16k` en pasarelas y *sidecars*, y avanzamos a la [Oleada 4 · Protección de claves de datos (KMS)](../../fases/06-proteccion-claves.md). |

## Comparativa de tamaños frente al algoritmo realmente sustituido

| Artefacto | Algoritmo sustituido | Algoritmo Oleada 3 | Firma antes → después | Factor firma | Objeto completo antes → después |
|---|---|---|---:|---:|---:|
| Token de sesión JWS (RFC 9964) | `ES256` (ECDSA P-256) | **`ML-DSA-65`** | `64 B → 3.309 B` | **`51,70×`** | `374 B → 4.703 B` (`12,57×`) |
| Orden interbancaria `pacs.008` | `ES256` (ECDSA P-256) | **`ML-DSA-65`** | `64 B → 3.309 B` | **`51,70×`** | XML `526 B` + firma `3.309 B` |
| Lote CMS (`10` órdenes, RFC 9882) | `RSA-2048` (`-md sha256`) | **`ML-DSA-65` (`-md sha512`, *signedAttrs*)** | `256 B → 3.309 B` | **`12,93×`** | `3.793 B → 11.658 B` DER (`3,07×`) |

## Continuidad bajo carga continua (`19/19` cambios con tráfico `in_flight`)

| Etapa de la ventana ([continuidad-oleada3.json](continuidad-oleada3.json)) | Intentadas | Fallidas | Moderno (`X25519MLKEM768`) | Heredado (`X25519`) | Cambios de política en vivo |
|---|---:|---:|---:|---:|---|
| `01_clasico_firmas` (`ES256` + `RSA-2048`) | 219 | **0** | 174 | 45 | Línea base de firmas |
| `02_identidad_mldsa` (JWKS dual + `cutover_ts`) | 199 | **0** | 155 | 44 | `identidad → ML-DSA-65` (`in_flight=2`) |
| `03_canario_pagos_a` (canario + anti-rebaja en `pagos-b`) | 276 | **0** | 219 | 57 | `pagos-a → ML-DSA-65`, política `entidad-a` (`in_flight=3`) |
| `04_extension_pagos_b_cms` (`pagos-b` + `compensacion`) | 231 | **0** | 182 | 49 | `pagos-b` y `compensacion → ML-DSA-65` (`in_flight=4`) |
| `05_politica_estricta` (anti-rebaja en ambas entidades) | 236 | **0** | 187 | 49 | `pacs_issuer_policy` estricta (`in_flight=3–4`) |
| `06_vuelta_atras` (reversión a `ES256` / `RSA-2048` + verificadores duales) | 282 | **0** | 221 | 61 | Relajar política + revertir 4 emisores (`in_flight=2–4`) |
| `07_despliegue_final` (reaplicación completa `ML-DSA-65`) | 287 | **0** | 227 | 60 | 4 emisores + anti-rebaja estricta (`in_flight=2–4`) |
| **Total ventana continua** | **1.730** | **0** | **1.365** | **365** | **`19/19` (`100 %`) con `in_flight > 0`; `411` órdenes en CMS `ML-DSA-65`; discrepancia `0,00 EUR`** |

## Anti-rebaja por emisor, mensajes en vuelo, manipulación y vuelta atrás

Verificado en [verificacion-oleada3.json](verificacion-oleada3.json):

| Prueba | Resultado esperado | Resultado observado | Estado |
|---|---|---|---|
| **Separación de claves de aplicación frente a mTLS (Oleada 2)** | 4 claves `ML-DSA-65` distintas de las 4 hojas mTLS | 8 huellas SHA-256 distintas (`QBank-CMS-CA-ML-DSA-65` ≠ `QBank-Internal-CA-ML-DSA-65`) | **OK** |
| Token `ES256` emitido antes de `cutover_ts` (dentro de TTL, JWKS dual `id-es256-v1` + `id-mldsa65-v1`) | Aceptado (`200`) | `200 OK` (`jws_alg=ES256`) | **OK** |
| Token nuevo `ML-DSA-65` (`4.703 B`) | Aceptado (`200`) | `200 OK` (`jws_alg=ML-DSA-65`) | **OK** |
| Token caducado (`ttl=-10`) | Rechazado (`401`) | `401 Unauthorized` (`Token caducado`) | **OK** |
| Token `ML-DSA-65` con campo `sub` manipulado (JSON válido) | Rechazado (`401`) | `401 Unauthorized` (`Firma JWS inválida`) | **OK** |
| **Confusión `kid`/`alg` (`alg=ES256` con `kid=id-mldsa65-v1`)** | **Rechazado (`401`)** | **`401 Unauthorized` (`Par kid/alg JWS inválido`)** | **OK** |
| **Ataque de rebaja JWS post-corte (`ES256` con `iat ≥ cutover_ts`)** | **Rechazado (`401`)** | **`401 Unauthorized` (`Rebaja JWS rechazada`)** | **OK** |
| **Ataque de rebaja por emisor en `pacs.008` (`ES256` válido de `entidad-a` ya migrada)** | **Rechazado (`403`)** | **`403 Forbidden` (`Rebaja rechazada para emisor entidad-a`)** | **OK** |
| Orden `pacs.008` `ML-DSA-65` con importe manipulado en el XML | Rechazado (`400`) | `400 Bad Request` (`Firma pacs.008 inválida`) | **OK** |
| **Lote CMS mixto (`2 ES256 + 2 ML-DSA-65`) firmado con `ML-DSA-65` (`-md sha512`, *signedAttrs*)** | Liquidado + idempotente + `0,00 EUR` | `10.400 B` DER (`has_signed_attrs=true`, `uses_sha512=true`), saldos `950/1050 EUR`, replay `already_settled=true` | **OK** |
| Lote histórico `RSA-2048` re-verificado tras migrar a `ML-DSA-65` | Aceptado idempotente (`200`) | `200 OK` (`already_settled=true`, `1.959 B` DER) | **OK** |
| Lote CMS `ML-DSA-65` con 1 byte alterado en el DER | Rechazado (`400`) | `400 Bad Request` (`CMS Verification failure`) | **OK** |
| **Vuelta atrás controlada (`ES256`/`RSA-2048` nuevos + artefactos `ML-DSA-65` previos)** | Ambos verifican (`200`) | Emisiones clásicas `OK` y token + lote CMS `ML-DSA-65` del canario siguen verificando (`200 OK`) | **OK** |

## Hallazgo práctico · Límites de cabeceras HTTP (`nginx` y ASGI)

Evaluamos peticiones reales atravesando `pasarela-a (nginx 1.30.8)` → `sidecar pagos-a (nginx 1.30.8)` → `uvicorn` (`FastAPI`) en [cabeceras-http.json](cabeceras-http.json):

| Caso de prueba | Tamaño petición | Nginx por defecto (`large_client_header_buffers 4 8k`) | Nginx ajustado (`4 16k` + `proxy_buffer_size 16k`) |
|---|---:|---|---|
| **A.** `Authorization: Bearer <JWS ML-DSA-65>` (`4.710 B`) | `4.841 B` | `200 OK` | `200 OK` |
| **B.** JWS `ML-DSA-65` (`4.710 B`) + `X-QBank-Pacs-Signature` (`4.412 B`, estilo Mojaloop) | `9.279 B` | `200 OK` | `200 OK` |
| **C.** Cabecera única `> 8 KB` (`8.400 B`, p. ej. JWS `ML-DSA-65` con cadena `x5c` o firma compuesta) | `13.267 B` | **`400 Bad Request` (`Request Header Or Cookie Too Large`)** | **`200 OK`** |
| **D.** Bloque de 4 cabeceras firmadas `> 16 KB` (`18.178 B` en cabeceras) | `18.149 B` | `200 OK` (`uvicorn` con `httptools`; con `h11` puro el tope por defecto es `16 KB` → `431`) | **`200 OK`** |

Aunque el JWS compacto (`4,7 KB`) y una cabecera de firma separada (`4,4 KB`) caben por separado bajo el límite de `8 KB` por línea de nginx, cualquier cabecera única que incruste un certificado `ML-DSA-65` (`x5c`) o combine firmas excede los `8 KB` y provoca un error `400` inmediato en la pasarela. Por ello fijamos explícitamente `large_client_header_buffers 4 16k`, `proxy_buffer_size 16k` y `proxy_buffers 8 16k` en [entrypoint_pasarela.sh](../../../infra/pasarelas/entrypoint_pasarela.sh) y [entrypoint_sidecar.sh](../../../infra/servicios/entrypoint_sidecar.sh).

## Benchmark dedicado de `30` cierres de lote CMS (`10` órdenes/lote)

| Modo CMS (`30` lotes de `10` órdenes) | Errores | DER mediana | Firma pura | p50 (ms) | p95 (ms) | Media ± DE (ms) |
|---|---:|---:|---:|---:|---:|---:|
| Clásico (`RSA-2048`, `-md sha256`, Fase 1) | `0` | `3.793 B` | `256 B` | `593,81` | `1.038,53` | `599,55 ± 225,53` |
| **Oleada 3 (`ML-DSA-65`, `-md sha512`, *signedAttrs*)** | **`0`** | **`11.658 B` (`3,07×`)** | **`3.309 B` (`12,93×`)** | **`895,78`** | **`1.281,57`** | **`818,22 ± 322,93`** |

La diferencia de `~7,9 KB` en el DER (`3.793 B → 11.658 B`) responde a la firma `ML-DSA-65` (`+3.053 B`) más el certificado firmante `ML-DSA-65` incluido en el CMS (`+4,7 KB`). La dispersión en latencia refleja el asiento secuencial de 20 movimientos contables por lote en Fineract (mínimo `248,64 ms` por lote); el conjunto de los 5 flujos y el cliente heredado (`OpenSSL 3.0.22`) superan **6/6 `OK`** ([flujos-despues.json](flujos-despues.json)) recibiendo el cliente clásico un token `ML-DSA-65` opaco sobre su enlace `X25519` sin cambios de código.
