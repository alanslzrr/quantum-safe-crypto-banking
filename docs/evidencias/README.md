# Registro de evidencias

Aquí reuniremos los resultados que permiten reproducir las afirmaciones de la memoria. Incorporaremos tanto los resultados favorables como los fallos o limitaciones observados.

## Ejecuciones registradas

| Fecha | Fase | Resumen | Ficha |
|---|---|---|---|
| 4 de diciembre de 2026 | Fase 0 · Prevalidación | Matriz de capacidades de `qbank-referencia:0.1` (OpenSSL `3.6.5`, nginx `1.30.8`, `cryptography 51.0.1`, `oqs-provider 0.12.0`) y simulación de Shor en PennyLane `0.45.1`. | [Prevalidación del entorno](2026-12-04-prevalidacion/README.md) |
| 4 de diciembre de 2026 | Fase 1 · Línea base clásica | Despliegue multientidad (`apache/fineract:1.12.1`), 6/6 pruebas funcionales (100 %), y referencia OE4 (`5 × 1.000` ops: `19,37 TPS`, p50 `102,26 ms`, p95 `256,83 ms`; `30` CMS p50 `593,81 ms`; `2 × 1.000` *handshakes* `0,612 ms` / `0,982 ms`). | [Línea base clásica](2026-12-04-linea-base/README.md) |
| 4 de diciembre de 2026 | Fase 2 · Inventario CBOM | CBOM CycloneDX 1.6 validado (18 activos + 4 PQC latentes), cotejo terceros (`theia ∪ pqaudit`: `38,89 %` global, `50 %` alta) frente a unión completa (`100 %` alta `8/8`, `94,44 %` global, precisión principal `73,91 %` bruta / `89,47 %` separando latentes), `pqaudit 30/100`, sensibilidad Mosca (`Z=5/10/15`). | [CBOM inicial y priorización](2026-12-04-cbom-inicial/README.md) |
| 4 de diciembre de 2026 | Fase 3 · Oleada 1 (TLS híbrido) | Migración en caliente a `X25519MLKEM768` (externo dual + mTLS interno estricto): `0/1.825` fallos en canario, extensión y vuelta atrás; `426` órdenes liquidadas (`0,00 EUR` discrepancia); `ServerHello 0x11ec` (`1.120 B`, `HRR=0`); `pqaudit` `30→80/100`; *handshakes* `+0,082 ms` ext / `+0,097 ms` mTLS. | [Oleada 1 · TLS híbrido](2026-12-04-oleada1-tls-hibrido/README.md) |
| 6 de diciembre de 2026 | Fase 4 · Oleada 2 (PKI mTLS) + OE4 híbrido | Rotación dual de PKI interna a `ML-DSA-65`: `0/2.119` fallos (`62/63` recargas con tráfico `in_flight`), `8/8` mTLS bidireccional `OK`, `2` controles negativos rechazados, `6/6` flujos + heredado `OK`; cert hoja `938→5.668 B`, *handshake* mTLS `6.135→26.433 B` (`1,615 ms`, `+64,5 %`); OE4 híbrido (`5 × 1.000` ops): `18,48 TPS` (`-4,6 %`), p50 `108,19 ms` (`+5,8 %`). | [Oleada 2 · PKI interna y modo híbrido](2026-12-06-oleada2-pki-interna/README.md) |
| 6 de diciembre de 2026 | Fase 5 · Oleada 3 (Firmas app `ML-DSA-65`) | Migración en caliente de JWS (`51,70×` vs `ES256`), `pacs.008` (`51,70×`) y CMS (`-md sha512`, `11.658 B` DER, `12,93×` firma vs `RSA-2048`): `0/1.730` fallos (`19/19` `in_flight`), `7/7` negativas, microbench `+0,41 ms`, cabeceras `4 16k`, claves separadas de mTLS, `6/6` flujos + heredado `OK`. | [Oleada 3 · Firmas de negocio y tokens](2026-12-06-oleada3-firmas/README.md) |
| 6 de diciembre de 2026 | Fase 6 · Oleada 4 (KMS `ML-KEM-768`), CBOM final y OE4 poscuántico | Envoltura `ML-KEM-768 + HKDF + AES-GCM` con AAD contextual y reenvoltura CAS sin recifrar datos (`0/1.407` fallos, `15/16` recargas —`15/15` con tráfico en vuelo—, `275` sobres `+1.190 B`, `0` RSA restantes, `5/5` negativas, unwrap `21,7×` más rápido); CBOM final CycloneDX 1.6 (`9/9` migrados, `4` excepciones, `3` latentes OE5, `theia` `25` errores PQC vs `OpenSSL 3.6.5` `10/10`); OE4 poscuántico (`5 × 1.000` ops): media **`19,02 ± 0,32 TPS`** (Welch vs clásico `p = 0,085`, `p_Bonf = 0,256`, IC 95 % `[−5,2 %, +0,4 %]`), `30` CMS `592,21 ms`. | [Oleada 4 · KMS, CBOM final y OE4 poscuántico](2026-12-06-oleada4-kms/README.md) |
| 6 de diciembre de 2026 | Fase 7 · Cripto-agilidad (OE5) | `0` líneas de `servicios/` modificadas (`git diff 9c55673`): `ML-KEM-1024` en TLS (`0,305 s`, `0x11ed`, `6/6`) y KMS (`0,071 s`, `1.568 B`, `6/6`), `SLH-DSA-SHA2-128f` en CMS (`0,074 s`, `35.606 B`, JWS `ML-DSA-65`, `6/6`) y CA raíz PKI mTLS (`2,044 s`, `65.895 B`, `6/6` + límite hoja TLS 1.3), y `HQC` (`x25519_hqc1`/`hqc1`) en mTLS `ML-DSA-65` vía `oqs-provider 0.12.0` (`4.465 B`, `p50 = 5,471 ms`). | [Cripto-agilidad por configuración (OE5)](2026-12-06-oe5-agilidad/README.md) |
| 24 de diciembre de 2026 | Rutas externas de las pasarelas | Cierre de operaciones internas y credenciales obligatorias en `/oauth/token`: `64/64` comprobaciones de rutas y `6/6` funcionales en los perfiles clásico y poscuántico. Las `6` comprobaciones de rutas añadidas después se verificaron por separado. | [Rutas externas](2026-12-24-rutas-externas/README.md) |

## Cómo documentaremos una ejecución

Para cada ejecución crearemos una carpeta con la fecha y una descripción de la prueba. En ella guardaremos los resultados y una ficha con los siguientes datos.

| Dato | Qué recogeremos |
|---|---|
| Pregunta | Objetivo, fase, activo y criterio de aceptación que sometemos a prueba. |
| Procedencia | Fecha y hora, zona horaria, revisión Git probada e issue correspondiente. Identificaremos la imagen y las versiones de las herramientas que influyen en la medición. |
| Condiciones | Equipo, recursos asignados, política criptográfica y modo. Para carga indicaremos duración, concurrencia, operaciones y muestra observada. |
| Reproducción | Datos sintéticos de entrada, preparación, orden de ejecución y comandos utilizados. |
| Observación | Resultado esperado, resultado obtenido con sus unidades y enlace al fichero de salida. Si una ejecución falla, explicaremos en qué punto y qué efecto observamos. |
| Decisión | Anotaremos si damos el criterio por cumplido, repetimos la prueba o revertimos. Enlazaremos la repetición o la evidencia de recuperación. |

## Evidencias que necesitaremos

| Objetivo | Artefactos que recogeremos |
|---|---|
| OE1 · Operación clásica | Informe de los cinco flujos con identificadores de prueba, recuento de casos, estados finales y saldos de prueba cuando correspondan. |
| OE2 · Inventario | CBOM, inventario manual y cotejo por activo. Identificaremos coincidencias, omisiones y detecciones incorrectas, con su prioridad. |
| OE3 · Continuidad | Intervalo de cada cambio, recuento de operaciones intentadas, completadas y fallidas, resultado del cliente heredado, evidencia del algoritmo efectivo y excepciones justificadas. Conservaremos el CBOM posterior para compararlo con la línea base. |
| OE4 · Coste | Tamaños del mismo tipo de objeto y muestras de latencia y transferencias para los tres modos. Conservaremos las condiciones de carga y el cálculo de las estadísticas. |
| OE5 · Cripto-agilidad | Diferencias de configuración y revisión del código de negocio, combinaciones ensayadas, duración de cada ventana y pruebas sobre los artefactos previos. |

Cuando necesitemos acreditar una negociación TLS, conservaremos el grupo acordado, los extremos de prueba y la versión de protocolo. En las capturas y salidas que publiquemos utilizaremos identificadores de prueba y excluiremos claves privadas, tokens de sesión y credenciales.
