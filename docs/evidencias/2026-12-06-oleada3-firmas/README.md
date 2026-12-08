# Evidencia · Oleada 3 · Firmas de negocio y tokens (`ML-DSA-65` en JWS, `pacs.008` y CMS)

| Dato | Registro |
|---|---|
| **Pregunta** | Migrar a `ML-DSA-65` las firmas de capa de aplicación que persisten fuera de la conexión TLS —tokens JWS (RFC 9964), órdenes ISO 20022 `pacs.008` y lotes CMS (RFC 9882 con `-md sha512` y atributos firmados)— manteniendo continuidad bajo carga, política anti-rebaja por emisor, mensajes en vuelo y lotes mixtos, límites HTTP validados, claves separadas de mTLS y vuelta atrás controlada ([ficha de Oleada 3](../../fases/05-firmas.md)). |
| **Procedencia** | 6 de diciembre de 2026, `12:12:38–12:18:58 UTC` (`13:12–13:18 CET`) · rama `oleada-3-firmas-negocio` sobre `6644077` · [Issue #7](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/7). Imágenes: `qbank-servicio:0.1` (`Python 3.12.16`, `pyca/cryptography 51.0.1`, `FastAPI 0.115.6`, `uvicorn`), `qbank-referencia:0.1` (`OpenSSL 3.6.5`, `nginx 1.30.8`), `apache/fineract:1.12.1`. |
| **Condiciones** | Pila QBank completa tras Oleada 2 (`X25519MLKEM768` + mTLS `ML-DSA-65`). Cambios de política en caliente sin reinicio ni pérdida de claves en memoria ([aplicar_firmas_vivo.sh](../../../herramientas/aplicar_firmas_vivo.sh)). Carga continua de 3 *workers* modernos + 1 *worker* heredado con trazabilidad `in_flight`. |
| **Reproducción** | 1) Experimento de cabeceras HTTP (`4 8k` por defecto frente a `4 16k`): [cabeceras-http.json](cabeceras-http.json). 2) Continuidad bajo carga en 7 etapas: `./herramientas/ejecutar_oleada3.sh` -> [continuidad-oleada3.json](continuidad-oleada3.json). 3) Seguridad, anti-rebaja, lote mixto, lote histórico RSA, separación de claves y vuelta atrás: `python3 herramientas/pruebas_seguridad_oleada3.py` -> [verificacion-oleada3.json](verificacion-oleada3.json). 4) Benchmark de `30` lotes CMS `ML-DSA-65` (`10` órdenes/lote) y microbenchmark criptográfico aislado (`1.000` firmas/verificaciones + `50` subprocesos `openssl cms`): [cms-mldsa-30lotes.json](cms-mldsa-30lotes.json) y [microbench-firmas.json](microbench-firmas.json). 5) Los 5 flujos + cliente heredado (`OpenSSL 3.0.22`): `pruebas/test_flujos_linea_base.py` -> [flujos-despues.json](flujos-despues.json). |
| **Observación** | **Continuidad OE3:** **`1.730 / 1.730` ops (`0` fallos)**, **`19/19` (`100 %`) cambios de política con tráfico activo `in_flight`** (máx. `4/4` *workers*), `411` órdenes liquidadas en lote CMS `ML-DSA-65` con **discrepancia contable `0,00 EUR`**. **Seguridad y transición:** **`7/7` pruebas negativas rechazadas** (token caducado `401`, JWS manipulado `401`, confusión `kid`/`alg` `401`, rebaja JWS post-corte `401`, rebaja por emisor en `pacs.008` `403`, XML manipulado `400` y CMS DER manipulado `400`), lote mixto (`2 ES256 + 2 ML-DSA-65`) liquidado con idempotencia `OK`, lote histórico `RSA-2048` verificable, vuelta atrás verificando artefactos `ML-DSA-65` previos `OK`, y **separación total de claves** respecto a mTLS de Oleada 2. **Cabeceras HTTP:** las cabeceras actuales de QBank (`4.710 B` JWS + `4.412 B` `pacs.008`) ya pasan con `4 8k`; en el ensayo preventivo para escenarios futuros con una cabecera única `> 8 KB` (p. ej. `x5c`) nginx devuelve `400` y queda cubierto al subir a `4 16k`. **CMS y microbenchmark:** `30` lotes `ML-DSA-65` (`11.658 B` DER, `3,07×`), `p50 = 895,78 ms`, donde el microbenchmark aislado demuestra que el coste criptográfico + subproceso `openssl cms` (`1` firma + `2` verificaciones) es solo **`6,01 ms`** frente a `5,60 ms` en `RSA-2048` (**`+0,41 ms`**); el resto corresponde al asiento contable en Fineract. **Flujos + cliente heredado:** `6/6 OK`. |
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

## Anti-rebaja por emisor, mensajes en vuelo, manipulación y vuelta atrás (`7/7` pruebas negativas rechazadas)

Verificado en [verificacion-oleada3.json](verificacion-oleada3.json) (`negative_tests_summary: 7/7`):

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
| **C.** *(Escenario futuro preventivo)* Cabecera única `> 8 KB` (`8.400 B`, p. ej. JWS `ML-DSA-65` con cadena `x5c` embebida o firma compuesta) | `13.267 B` | **`400 Bad Request` (`Request Header Or Cookie Too Large`)** | **`200 OK`** |
| **D.** Bloque de 4 cabeceras firmadas `> 16 KB` (`18.178 B` en cabeceras) | `18.149 B` | `200 OK` (`uvicorn` con `httptools`; con `h11` puro el tope por defecto es `16 KB` → `431`) | **`200 OK`** |

Los formatos usados hoy por QBank —JWS compacto (`4.710 B`) y una cabecera de firma `pacs.008` independiente (`4.412 B`, estilo Mojaloop)— **no fallan** bajo la configuración por defecto de nginx (`4 8k`) porque ninguna línea individual supera `8 KB`. El caso C documenta un límite preventivo relevante para escenarios futuros donde una sola cabecera incorpore un certificado `ML-DSA-65` (`x5c`, `~5,7 KB`) o firmas compuestas: ahí el límite de `8 KB` sí provoca `400`, por lo que dejamos configurado preventivamente `large_client_header_buffers 4 16k`, `proxy_buffer_size 16k` y `proxy_buffers 8 16k` en [entrypoint_pasarela.sh](../../../infra/pasarelas/entrypoint_pasarela.sh) y [entrypoint_sidecar.sh](../../../infra/servicios/entrypoint_sidecar.sh).

## Benchmark de `30` lotes CMS y microbenchmark criptográfico aislado

| Modo CMS (`30` lotes de `10` órdenes) | Errores | DER mediana | Firma pura | p50 (ms) | p95 (ms) | Media ± DE (ms) |
|---|---:|---:|---:|---:|---:|---:|
| Clásico (`RSA-2048`, `-md sha256`, Fase 1) | `0` | `3.793 B` | `256 B` | `593,81` | `1.038,53` | `599,55 ± 225,53` |
| **Oleada 3 (`ML-DSA-65`, `-md sha512`, *signedAttrs*)** | **`0`** | **`11.658 B` (`3,07×`)** | **`3.309 B` (`12,93×`)** | **`895,78`** | **`1.281,57`** | **`818,22 ± 322,93`** |

Para no atribuir erróneamente a la matemática de `ML-DSA-65` el incremento observado en la mediana del cierre de lote (`593,81 → 895,78 ms`), ejecutamos un **microbenchmark aislado** ([microbench_firmas.py](../../../herramientas/microbench_firmas.py), [microbench-firmas.json](microbench-firmas.json)) que separa el coste criptográfico puro (`1.000` firmas y verificaciones en proceso con `pyca/cryptography 51.0.1` sobre `526 B`) del coste de lanzar el subproceso `openssl cms` (`50` ejecuciones sobre un lote JSON de `10` órdenes):

| Capa medida aisladamente | `ES256` (`64 B`) | `RSA-2048` (`256 B`) | `ML-DSA-65` (`3.309 B`) | Lectura |
|---|---:|---:|---:|---|
| Firma pura en proceso (`1.000` iter., mediana) | `0,0133 ms` | `0,3339 ms` | **`0,1689 ms`** | `ML-DSA-65` firma **~2× más rápido que `RSA-2048`** |
| Verificación pura en proceso (`1.000` iter., mediana) | `0,0350 ms` | `0,0105 ms` | **`0,0460 ms`** | Apenas `+0,011 ms` frente a `ES256` |
| Subproceso `openssl cms -sign` (`50` iter., mediana) | — | `2,4222 ms` | **`2,4833 ms`** | Diferencia real de `+0,06 ms` |
| Subproceso `openssl cms -verify` (`50` iter., mediana) | — | `1,5887 ms` | **`1,7650 ms`** | Diferencia real de `+0,18 ms` |
| **Coste criptográfico + subproceso por lote (`1` firma + `2` verificaciones)** | — | **`5,60 ms`** | **`6,01 ms`** | **Delta real atribuible a `ML-DSA-65`: `+0,41 ms` (`< 1 %` del lote)** |

Este desglose demuestra que el salto aparente de `~302 ms` entre ambas corridas (`593,81 ± 225,53 ms` en clásico frente a `895,78 ± 322,93 ms` en `ML-DSA-65`) **no es atribuible a la criptografía `ML-DSA-65` ni al subproceso `openssl cms` (`+0,41 ms` reales en total)**: dado que ambos modos ejecutan exactamente los mismos 20 asientos contables en Fineract y presentan una desviación estándar elevada (`225–323 ms`, mínimo `248,64 ms`), la diferencia cae dentro de la variabilidad propia del entorno Fineract/JVM y no puede imputarse al algoritmo de firma. En tamaño, en cambio, el coste sí es puramente criptográfico: los `+7.865 B` del DER (`3.793 B → 11.658 B`) corresponden a la firma `ML-DSA-65` (`+3.053 B`) y al certificado firmante `ML-DSA-65` embebido en el CMS (`+4,7 KB`). El conjunto de los 5 flujos y el cliente heredado (`OpenSSL 3.0.22`) superan **6/6 `OK`** ([flujos-despues.json](flujos-despues.json)).
