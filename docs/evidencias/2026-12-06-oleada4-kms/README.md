# Evidencia · Oleada 4 · Protección de claves de datos (`ML-KEM-768` en KMS), CBOM final y medición OE4 poscuántica

| Dato | Registro |
|---|---|
| **Pregunta** | Migrar la envoltura de claves de datos (DEK) en el KMS de `RSA-2048-OAEP` a `ML-KEM-768 + HKDF-SHA256 + AES-256-GCM` conservando el cifrado simétrico `AES-256-GCM` de los datos, reenvolver los sobres antiguos mediante lotes idempotentes/reanudables con control de concurrencia optimista (CAS) bajo tráfico activo, verificar la vuelta atrás antes del punto de no retorno, generar el **CBOM final CycloneDX 1.6** y medir el **estado poscuántico (OE4)** con la carga de referencia ([ficha de Oleada 4](../../fases/06-proteccion-claves.md)). |
| **Procedencia** | 6 de diciembre de 2026, `16:13:41–16:21:26 UTC` (`17:13–17:21 CET`) · rama `oleada-4-kms-mlkem` sobre `1ff16d2` · [Issue #8](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/8). Imágenes: `qbank-servicio:0.1` (`Python 3.12.16`, `pyca/cryptography 51.0.1`), `qbank-referencia:0.1` (`OpenSSL 3.6.5`, `nginx 1.30.8`), `qbank-cbom:0.1` (`cyclonedx-python-lib 11.14.0`, `pqaudit 0.4.0`), `ghcr.io/cbomkit/cbomkit-theia:latest`, `apache/fineract:1.12.1`. |
| **Condiciones** | Pila QBank completa tras Oleadas 1–3 (`X25519MLKEM768`, mTLS `ML-DSA-65`, JWS/`pacs.008`/CMS `ML-DSA-65`). Transición en vivo **expandir (`ML-KEM-768`, RSA `read_only`) → conmutar (reenvoltura por lotes CAS) → contraer (`rsa_kek_state = custody_disabled`) → vuelta atrás desde custodia → despliegue final**, bajo carga continua (3 *workers* modernos + 1 heredado). |
| **Reproducción** | 1) Continuidad bajo carga + reenvoltura CAS + rollback: `./herramientas/ejecutar_oleada4.sh` -> [continuidad-oleada4.json](continuidad-oleada4.json) y [rewrap-lotes.json](rewrap-lotes.json). 2) Anatomía de sobres, `5/5` pruebas negativas AAD/custodia y microbenchmark KMS: `python3 herramientas/pruebas_seguridad_oleada4.py` -> [verificacion-oleada4.json](verificacion-oleada4.json). 3) 5 flujos + cliente heredado (`OpenSSL 3.0.22`): `pruebas/test_flujos_linea_base.py` -> [flujos-despues.json](flujos-despues.json). 4) CBOM final CycloneDX 1.6: `herramientas/cbom_final.py` -> [cbom-final.cdx.json](cbom-final.cdx.json) y [comparativa-cbom.json](comparativa-cbom.json). 5) Medición OE4 poscuántica (`5 × 1.000` ops, `30` CMS, `2 × 1.000` *handshakes*): `herramientas/medir_linea_base.py --mode poscuantico --client-groups X25519MLKEM768` -> [medicion-poscuantica.json](medicion-poscuantica.json). |
| **Observación** | **Continuidad OE3:** **`1.407 / 1.407` ops (`0` fallos)**, **`15/16` recargas (`15/15` con tráfico en vuelo**; la primera corresponde a la inicialización del KMS, máx. `4/4` *workers*), `327` órdenes liquidadas en CMS `ML-DSA-65` con **discrepancia `0,00 EUR`**. **Reenvoltura CAS:** `275` sobres antiguos reenvueltos desde `RSA-2048` en `10` lotes resumibles + `1` pasada idempotente (`0` cambios), **`1/1` conflicto CAS resuelto sin pérdida**, `0` bytes modificados en el bloque AES-256-GCM, crecimiento `976,6 B → 2.166,6 B` (`+1.190 B/sobre`, `2,22×`), **`0` sobres RSA restantes** (`992` totales en `ML-KEM-768`: `275` reenvueltos + `717` creados ya directamente con `ML-KEM-768` durante la oleada). **Seguridad:** `5/5` pruebas negativas rechazadas (`403`/`400`/`410`), `ML-KEM-768` desenvuelve `21,7×` más rápido que `RSA-2048` (`0,0155` vs `0,3362 ms`), `6/6` flujos + heredado `OK`. **CBOM final:** **`9/9` (`100 %`) activos priorizados migrados**, `5` conservados, `4` excepciones justificadas y `3` latentes para OE5 (`ML-KEM-1024`, `SLH-DSA-SHA2-128f` y `HQC-128` experimental vía `oqs-provider`); `CBOMkit-theia` lanza `25` errores `unknown algorithm` y `0` certs PQC frente a `10/10` con `OpenSSL 3.6.5`. **OE4 poscuántico (`5 × 1.000` ops, `0` errores):** media **`19,02 ± 0,32 TPS`** (DE muestral `ddof = 1`; mediana `19,08 TPS`; diferencia frente a clásico `−2,4 %`, IC 95 % `[−5,2 %, +0,4 %]`, Welch `p = 0,085`, `p_Bonf = 0,256`); `30` CMS `ML-DSA-65` `p50 = 592,21 ms`. |
| **Decisión** | **Criterios cumplidos (OE3 · Oleada 4, CBOM final y OE4 poscuántico).** Fijamos `KMS_ACTIVE_ALG=ML-KEM-768` en `compose.yaml` y avanzamos a la [Fase 7 · Cripto-agilidad (OE5)](../../fases/07-agilidad.md). |

## Construcción del sobre, reenvoltura sin recifrar datos y protección sin HSM

- **Construcción del sobre `ML-KEM-768` (`servicios/kms/app.py`):** `ML-KEM-768` no cifra directamente la DEK; encapsula un secreto compartido (`kem_ct = 1.088 B`), deriva una clave de envoltura de 256 bits mediante `HKDF-SHA256` con contexto `qbank-kms|v2|ML-KEM-768|kek-mlkem768-v1|<record_id>` y envuelve la DEK de `32 B` con `AES-256-GCM` (`48 B` = `32 B + 16 B` etiqueta) usando ese mismo AAD contextual. Los datos de negocio siguen cifrados con `AES-256-GCM` (ya resistente a Grover).
- **Por qué reenvolver la DEK y no recifrar los datos:** `POST /api/v1/rewrap` desenvuelve únicamente la DEK de `32 B` y la vuelve a envolver con `ML-KEM-768` dejando `data_nonce_b64` y `ciphertext_b64` **idénticos byte a byte** (verificado en los `275` sobres). Es mucho más rápido, reduce E/S y evita exponer los datos en claro al proceso por lotes; el recifrado completo solo sería necesario si se sospechara compromiso de una DEK concreta.
- **Protección de la clave privada `ML-KEM-768` sin HSM (limitación declarada):** en el entorno experimental no disponemos de HSM físico; las claves privadas KEK del KMS se generan de forma efímera y residen únicamente en memoria volátil del proceso (nunca en disco ni en Git). En un despliegue bancario real esta KEK debe custodiarse en un HSM FIPS 140-3 nivel 3 con soporte FIPS 203.
- **Punto de no retorno:** durante la contracción pasamos `kek-rsa2048-v1` al estado reversible **`custody_disabled`** (impide abrir sobres RSA devolviendo `410 Gone`, pero conserva la clave sellada en custodia para permitir vuelta atrás mientras se confirma estabilidad). Destruir definitivamente la clave (`destroyed`) constituye el **punto de no retorno irreversible** y queda documentado como decisión explícita en el [manual de operación](../../operacion/README.md).

## Continuidad bajo carga, reenvoltura CAS y seguridad (`5/5` pruebas negativas)

| Métrica de transición ([continuidad-oleada4.json](continuidad-oleada4.json), [rewrap-lotes.json](rewrap-lotes.json)) | Valor medido |
|---|---|
| Operaciones bancarias en las 6 etapas (intentadas / fallidas) | **`1.407 / 0`** (`0,000 %` error; `327` órdenes CMS, discrepancia `0,00 EUR`) |
| Eventos de cambio/reenvoltura con tráfico `in_flight` | **`15 / 16` eventos totales** (`15 / 15` dentro de la ventana activa de tráfico, máx. `4/4` *workers*, `0` fallos) |
| Sobres antiguos reenvueltos a `ML-KEM-768` (`10` lotes + `1` idempotente `0` ops) | **`275`** (`100 %` con `ciphertext_b64` y `data_nonce_b64` intactos) |
| Conflictos CAS detectados y resueltos sin pérdida de escritura | **`1 / 1`** (`WHERE pk=? AND version=?`) |
| Crecimiento de almacenamiento por sobre JSON (`RSA-2048 → ML-KEM-768`) | **`976,6 B → 2.166,6 B`** (`+1.190,0 B/sobre`, **`2,22×`**) |
| Tiempo de reenvoltura por registro (mediana) | `5,21 ms` (`compensacion`) · `17,8–23,7 ms` (`pagos-a/b` bajo carga) |
| Inventario tras contracción (`pagos-a` / `pagos-b` / `compensacion`) | `335` / `330` / `327` = **`992` en `ML-KEM-768`** (`275` reenvueltos desde RSA —`97`/`90`/`88`, sumando la primera migración y la vuelta atrás— + `717` creados directamente con `ML-KEM-768` durante las etapas activas; **`0` sobres `RSA-2048` restantes**) |
| Microbenchmark en proceso (`1.000` iter., wrap / unwrap mediana) | `RSA-2048`: `0,0120 / 0,3362 ms` · **`ML-KEM-768`: `0,0114 / 0,0155 ms` (`21,7×` más rápido al desenvolver)** |

**Pruebas negativas verificadas ([verificacion-oleada4.json](verificacion-oleada4.json), `5/5` rechazadas):**
1. **Trasplante de sobre entre registros (`expected_aad != aad`):** rechazado con **`403 Forbidden`**.
2. **Alteración del campo `aad` dentro del sobre `ML-KEM-768`:** fallo de autenticación HKDF/AES-GCM -> **`400 Bad Request`**.
3. **Discrepancia `wrap_alg` / `key_id`:** rechazado con **`400 Bad Request`**.
4. **Alteración de 1 byte en `kem_ct_b64` (`1.088 B`):** rechazo implícito de ML-KEM -> **`400 Bad Request`**.
5. **Apertura de sobre `RSA-2048` tras pasar KEK RSA a `custody_disabled`:** rechazado con **`410 Gone`** (mientras el mismo dato reenvuelto en `ML-KEM-768` abre con `200 OK`).

## CBOM final CycloneDX 1.6 frente al CBOM inicial

Validado estrictamente contra **CycloneDX 1.6** ([cbom-final.cdx.json](cbom-final.cdx.json), [comparativa-cbom.json](comparativa-cbom.json)):
- **Activos priorizados migrados:** **`9 / 9` (`100 %`)** — `8/8` de prioridad alta (`TLS externo`, `mTLS interno`, `PKI interna alg + certs`, `pacs.008`, `CMS alg + cert`, `KMS KEK`) y `1/1` de prioridad media (`JWS`).
- **Activos simétricos/protocolo conservados:** **`5 / 5`** (`TLS 1.3`, `mTLS 1.3`, `AES-256-GCM` en transporte y KMS, `SHA-256`).
- **Excepciones justificadas restantes:** **`4 / 4`** (`qbank-ext-tls-cert-rsa2048`, `qbank-legacy-client-tls-x25519`, `qbank-fineract-internal-crypto`, `qbank-fineract-db-connection` JDBC en claro en `core_net`).
- **Activos latentes restantes (para OE5):** `ML-KEM-1024` (`kms` y TLS híbrido `SecP384r1MLKEM1024`), `SLH-DSA-SHA2-128f` (`compensacion` CMS y CA raíz en OpenSSL `3.6.5`) y **`HQC-128 / x25519_hqc1` (activo latente experimental vía `oqs-provider 0.12.0` para entorno aislado)**.
- **Hallazgo empírico previsto en Fase 2 sobre `CBOMkit-theia v1.1.2`:** al re-escanear `/pki` tras migrar, `CBOMkit-theia` registró **`25` errores `x.509 certificate has unknown algorithm`** y detectó **`0` certificados `ML-DSA-65`/`SLH-DSA`** (solo parseó los `15` certificados `RSA-2048` externos y archivados), mientras que nuestro extractor `OpenSSL 3.6.5` acreditó los **`10/10` certificados PQC activos** (`8` mTLS internos + `2` CMS). `pqaudit 0.4.0` se mantiene estable en **`80 / 100`** en ambas pasarelas.

## Comparativa OE4 completa · Clásico frente a Híbrido frente a Poscuántico

Mismas condiciones en los tres modos: `5 × 1.000` operaciones (`100` de calentamiento descartadas/corrida), `4` *workers*, semilla `20261204`, `30` lotes CMS de `10` órdenes y `2 × 1.000` *handshakes* nuevos sin reanudación ([medicion-clasica.json](../2026-12-04-linea-base/medicion-clasica.json), [medicion-hibrida.json](../2026-12-06-oleada2-pki-interna/medicion-hibrida.json), [medicion-poscuantica.json](medicion-poscuantica.json)):

| Métrica OE4 | Clásico (Fase 1) | Híbrido (Oleadas 1+2) | Poscuántico (Oleadas 1–4) | Poscuántico vs. Clásico |
|---|---:|---:|---:|---:|
| Errores totales (`5.000` ops + `30` CMS + `2.000` hs) | `0` | `0` | **`0`** | `0` |
| **Transferencias/s (TPS · media ± DE muestral, `n = 5`)** | `19,48 ± 0,41` | `18,18 ± 0,64` | **`19,02 ± 0,32`** | **`−2,4 %`** (IC 95 % `[−5,2 %, +0,4 %]`) |
| **Transferencias/s (TPS · mediana de 5 corridas)** | `19,37` | `18,48` | **`19,08`** | **`−1,5 %`** |
| **Operaciones/s (media ± DE muestral, `n = 5`)** | `32,46 ± 0,69` | `30,31 ± 1,07` | **`31,70 ± 0,53`** | **`−2,4 %`** (mediana `31,80`) |
| **Latencia global acumulada (`5.000` ops · p50 / p95)** | `102,26 / 256,83 ms` | `108,19 / 275,72 ms` | **`101,94 / 261,41 ms`** | **`-0,3 %` / `+1,8 %`** |
| `consulta_saldo` (`2.000` ops · p50 / p95) | `76,70 / 116,19 ms` | `83,35 / 121,61 ms` | `78,35 / 117,51 ms` | `+2,2 %` / `+1,1 %` |
| `transferencia_interna` (`1.500` ops · p50 / p95) | `100,59 / 141,77 ms` | `106,71 / 153,81 ms` | `99,70 / 142,99 ms` | `-0,9 %` / `+0,9 %` |
| `transferencia_interbancaria` (`1.500` ops · p50 / p95) | `190,27 / 298,63 ms` | `201,84 / 322,87 ms` | `198,79 / 307,37 ms` | `+4,5 %` / `+2,9 %` |
| Cierre lote CMS (`30 × 10` órdenes · p50 / p95 · DER) | `593,81 / 1.038,53 ms` · `3.793 B` | `637,45 / 1.144,10 ms` · `3.803 B` | **`592,21 / 889,18 ms` · `11.658 B`** | **`-0,3 %` p50 · `3,07×` DER** |
| *Handshake* TLS externo nuevo (`1.000` · p50 · hs/s) | `0,612 ms` · `1.542,8` | `0,663 ms` · `1.466,4` | **`0,680 ms` · `1.404,9`** | `+11,1 %` p50 |
| ***Handshake* mTLS interno nuevo (`1.000` · p50 / p95 · hs/s)** | `0,982 / 1,143 ms` · `991,2` | `1,615 / 2,732 ms` · `569,7` | **`1,624 / 2,743 ms` · `566,1`** | **`+65,4 %` p50 / `+140,0 %` p95** |

**Contraste estadístico entre las 5 repeticiones de cada modo (prueba *t* de Welch bilateral sobre medias con DE muestral `ddof = 1`, corrección de Bonferroni `α = 0,05 / 3 ≈ 0,017` e IC 95 % de la diferencia):**

| Comparación (TPS · media ± DE muestral) | Diferencia | IC 95 % de la diferencia | `t` (`df`) | `p` bilateral | `p` Bonferroni (`×3`) |
|---|---:|---:|---:|---:|---:|
| **Clásico (`19,48 ± 0,41`) vs. Poscuántico (`19,02 ± 0,32`)** | `−0,46 TPS` (`−2,4 %`) | `[−1,01, +0,08] TPS` (`[−5,2 %, +0,4 %]`) | `+1,98` (`7,51`) | **`0,085`** | **`0,256`** (n. s.) |
| **Clásico (`19,48 ± 0,41`) vs. Híbrido (`18,18 ± 0,64`)** | `−1,29 TPS` (`−6,6 %`) | `[−2,11, −0,48] TPS` (`[−10,8 %, −2,5 %]`) | `+3,79` (`6,83`) | **`0,0071`** | **`0,021`** (sig.) |
| **Híbrido (`18,18 ± 0,64`) vs. Poscuántico (`19,02 ± 0,32`)** | `+0,83 TPS` (`+4,6 %`) | `[+0,04, +1,62] TPS` (`[+0,2 %, +8,9 %]`) | `−2,60` (`5,86`) | **`0,0417`** | **`0,125`** (n. s. en TPS; p50 `p_Bonf = 0,013`) |

| Métrica adicional (Clásico vs. Poscuántico, `n = 5`) | Clásico (media ± DE) | Poscuántico (media ± DE) | Diferencia (IC 95 %) | Welch `p` (`p_Bonf`) |
|---|---:|---:|---:|---:|
| **p50 global (ms)** | `102,60 ± 2,25` | `101,94 ± 0,67` | `−0,6 %` (`[−3,3 %, +2,0 %]`) | `0,557` (`1,000`) |
| **p95 global (ms)** | `255,29 ± 5,65` | `260,02 ± 7,73` | `+1,9 %` (`[−2,1 %, +5,8 %]`) | `0,304` (`0,911`) |

- **Conclusión extremo a extremo:** entre el estado clásico y el poscuántico completo la diferencia media en TPS (`−2,4 %`) no resulta estadísticamente significativa (`p = 0,085`, `p_Bonf = 0,256`; tampoco en p50 `p = 0,557` ni p95 `p = 0,304`). Con 5 ejecuciones por modo la potencia estadística es limitada, por lo que la conclusión rigurosa viene dada por el intervalo de confianza del 95 % de la diferencia: **el impacto medio en TPS del estado poscuántico respecto al clásico queda acotado a una caída máxima del `5,2 %`** (`[−5,2 %, +0,4 %]`), muy por debajo del umbral orientativo del `20 %`.
- **Interpretación de la corrida híbrida:** la caída del modo híbrido (`−6,6 %` en media, `p = 0,0071`, `p_Bonf = 0,021`) es estadísticamente significativa frente al clásico, pero no se reproduce en el estado poscuántico —que incluye toda su criptografía y añade firmas `ML-DSA-65` y KMS `ML-KEM-768`, superando incluso al híbrido en p50 (`p_Bonf = 0,013`)—. Esto hace improbable una causalidad criptográfica: lo más plausible es que se deba a variabilidad entre sesiones de **Fineract y PostgreSQL**, y en cualquier caso queda por debajo del umbral orientativo del `20 %`. En el mismo sentido, los `30` cierres CMS con `ML-DSA-65` sobre cuentas limpias alcanzan `p50 = 592,21 ms` frente a `593,81 ms` en clásico.
- **Dónde está realmente el coste de PQC:** el impacto medible de la migración se concentra en los **tamaños en red y almacenamiento** (`2,22×` en sobres KMS, `3,07×` en CMS DER, `4,31×` en *handshake* mTLS y `51,70×` en firmas `ES256 → ML-DSA-65`) y en el **establecimiento de conexiones mTLS nuevas (`+65,4 %` en p50)**, que en operación normal se amortiza mediante reutilización de conexiones (*keep-alive*). Tampoco cabe atribuir ganancias globales de CPU a PQC (`ML-DSA-65` firma más rápido que `RSA-2048`, pero verifica más despacio: `0,046` frente a `0,0105 ms`).
