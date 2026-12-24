# Manual de operación de la migración

Partimos de un banco clásico reproducible y de una política conocida para cada modo. El procedimiento siguiente describe el orden previsto. Añadiremos los comandos, las revisiones de configuración y los resultados de aceptación a medida que ensayemos cada cambio en QBank. [Fichas de fase](../fases/README.md)

## Antes de la ventana

1. Identificaremos la revisión desplegada, la política anterior y los servicios que recibirán el cambio. Registraremos qué versiones de certificados, claves y formatos necesitarán los productores y los consumidores para operar durante la transición.
2. Verificaremos la línea base con los cinco flujos y con el cliente heredado. Conservaremos saldos e identificadores de operaciones de prueba para poder conciliar las transacciones al terminar.
3. Prepararemos el despliegue canario y la configuración de retorno. Iniciaremos la carga controlada y anotaremos la hora de comienzo y los contadores iniciales.

## Durante las oleadas

| Orden | Cambio previsto | Comprobación específica para extender el canario |
|---|---|---|
| 1 | Activaremos TLS 1.3 con `X25519MLKEM768` en los extremos compatibles mediante recarga en caliente (`nginx -s reload`) en patrón **expandir → conmutar → contraer** ([aplicar_tls_vivo.sh](../../herramientas/aplicar_tls_vivo.sh)). | Verificado el 4 de diciembre de 2026 ([evidencia Oleada 1](../evidencias/2026-12-04-oleada1-tls-hibrido/README.md)): `ServerHello key_share` `0x11ec` (`1.120 B`, `HRR=0`), cliente heredado en `X25519` (`0x001d`), `0/1.825` fallos bajo carga, `pqaudit 30→80/100`. |
| 2 | Introduciremos la PKI interna y los certificados `ML-DSA-65` en mTLS mediante almacén dual (`trust-bundle.crt`) y recarga en caliente ([aplicar_pki_vivo.sh](../../herramientas/aplicar_pki_vivo.sh)). | Verificado el 6 de diciembre de 2026 ([evidencia Oleada 2](../evidencias/2026-12-06-oleada2-pki-interna/README.md)): `8/8` sondas mTLS bidireccionales `mldsa65` `OK`, `2` controles negativos rechazados, `0/2.119` fallos (`62/63` recargas con tráfico `in_flight`), `6/6` flujos + heredado `OK`. |
| 3 | Migraremos la firma de pagos (`pacs.008`), lotes (`CMS -md sha512`) y tokens (`JWS RFC 9964`) a `ML-DSA-65` con política anti-rebaja por emisor y cabeceras `4 16k` ([aplicar_firmas_vivo.sh](../../herramientas/aplicar_firmas_vivo.sh)). | Verificado el 6 de diciembre de 2026 ([evidencia Oleada 3](../evidencias/2026-12-06-oleada3-firmas/README.md)): `0/1.730` fallos (`19/19` cambios `in_flight`), `7/7` pruebas negativas rechazadas, lote mixto `ES256+ML-DSA-65` y lote histórico RSA `OK`, CMS `ML-DSA-65` (`11.658 B`, delta cripto `+0,41 ms`), `6/6` flujos + heredado `OK`. |
| 4 | Introduciremos `ML-KEM-768` (`HKDF-SHA256 + AES-256-GCM` con AAD contextual) en el KMS y reenvolveremos sobres antiguos por lotes CAS sin recifrar los datos `AES-256-GCM` ([ejecutar_oleada4.sh](../../herramientas/ejecutar_oleada4.sh)). | Verificado el 6 de diciembre de 2026 ([evidencia Oleada 4](../evidencias/2026-12-06-oleada4-kms/README.md)): `0/1.407` fallos (`15/16` recargas, `15/15` con tráfico en vuelo; la primera corresponde a la inicialización del KMS), `275` sobres reenvueltos (`1/1` conflicto CAS resuelto, `0` RSA restantes), `5/5` negativas AAD/custodia rechazadas, CBOM final `9/9` migrados y OE4 poscuántico `19,02 ± 0,32 TPS` en media (`0` errores). |

### Procedimiento verificado · Oleada 1 (TLS híbrido sin interrupción)

Para migrar el grupo TLS sin provocar rechazos transitorios entre pares mTLS, ejecutamos la transición en caliente con `herramientas/aplicar_tls_vivo.sh` (valida con `nginx -t` y recarga con `nginx -s reload` sin reiniciar contenedores):

1. **Expandir servidores internos:** habilitar `X25519MLKEM768:X25519` en el *ingress* (`:9443`) de `kms`, `identidad`, `compensacion`, `pagos-a` y `pagos-b` manteniendo su *egress* en `X25519`.
2. **Canario en `pasarela-a`:** cambiar `pasarela-a` a `ext=X25519MLKEM768:X25519` e `int=X25519MLKEM768:X25519`, dejando `pasarela-b` en `X25519`. Verificar con `herramientas/verificar_negociacion_tls.py` que el cliente moderno negocia `0x11ec` en `pasarela-a`, `0x001d` en `pasarela-b` y el cliente heredado sigue en `0x001d`.
3. **Extensión dual y contracción interna:** extender `X25519MLKEM768:X25519` a `pasarela-b` y a los *egress* de los 5 *sidecars*; tras drenar 1 s, contraer el mTLS interno a `X25519MLKEM768` estricto conservando `X25519MLKEM768:X25519` en el borde externo para el cliente heredado.
4. **Vuelta atrás en caliente (orden inverso):** reabrir el *ingress* de los 5 *sidecars* a `X25519MLKEM768:X25519`, esperar 1 s, revertir las pasarelas y los *egress* internos a `X25519`, esperar 1 s y contraer el *ingress* interno a `X25519`. Verificado bajo carga real con `0/361` errores.

### Procedimiento verificado · Oleada 2 (PKI interna `ML-DSA-65` sin interrupción)

Para rotar las identidades mTLS internas sin rechazar conexiones entre servicios en distinto estado, aplicamos el mismo patrón **expandir → conmutar → contraer** sobre el almacén de confianza (`/pki/internal/trust-bundle.crt`) y los certificados hoja con `herramientas/preparar_pki_dual.sh` y `herramientas/aplicar_pki_vivo.sh`:

1. **Preparar PKI dual sin tocar producción:** archivar `RSA-2048` en `/pki/internal/rsa/`, emitir la nueva CA `ML-DSA-65` y los 7 certificados hoja en `/pki/internal/mldsa/`, y construir `trust-rsa.crt`, `trust-dual.crt` y `trust-mldsa.crt`.
2. **Expandir confianza:** sustituir atómicamente `trust-bundle.crt` por `trust-dual.crt` (`CA RSA-2048 + CA ML-DSA-65`) y recargar con `nginx -s reload` los 7 nodos (`kms`, `identidad`, `compensacion`, `pagos-a`, `pagos-b`, `pasarela-a`, `pasarela-b`).
3. **Canario en Entidad A:** conmutar únicamente `pagos-a` y `pasarela-a` a sus hojas `ML-DSA-65` (preservando intacto `/pki/external/` en las pasarelas). Verificar con `herramientas/verificar_pki_mtls.py canary` la interoperabilidad mixta (`pasarela-a [ML-DSA-65] ↔ identidad [RSA-2048]` y `pagos-a [ML-DSA-65]`).
4. **Extensión y contracción:** migrar los 5 nodos restantes a `ML-DSA-65`, esperar 1 s y contraer `trust-bundle.crt` a `trust-mldsa.crt` retirando la CA RSA-2048. Acreditar el rechazo de certificados no confiables y del certificado RSA-2048 retirado.
5. **Vuelta atrás en caliente (orden inverso):** reabrir `trust-dual.crt` en los 7 nodos, esperar 1 s, revertir las 7 hojas a `/pki/internal/rsa/`, esperar 1 s y contraer `trust-bundle.crt` a `trust-rsa.crt`. Verificado bajo carga real con `0/486` errores.

### Procedimiento verificado · Oleada 3 (firmas JWS, `pacs.008` y CMS con anti-rebaja por emisor)

1. **Adecuar límites HTTP antes del corte:** fijar `large_client_header_buffers 4 16k`, `proxy_buffer_size 16k` y `proxy_buffers 8 16k` en pasarelas y *sidecars* para evitar `400 Request Header Or Cookie Too Large` ante cabeceras `ML-DSA-65` grandes.
2. **Habilitar verificación dual y publicar claves separadas de mTLS:** confirmar que `/.well-known/jwks.json` publica `id-es256-v1` e `id-mldsa65-v1` durante al menos el TTL del token, y que `pagos-a/b` aceptan `ES256` y `ML-DSA-65` (con claves de aplicación distintas de los certificados mTLS de Oleada 2).
3. **Conmutar emisión con anti-rebaja por emisor (`herramientas/aplicar_firmas_vivo.sh`):** pasar `identidad` a `ML-DSA-65` fijando `cutover_ts` (mantiene válidos los `ES256` emitidos antes del corte pero rechaza cualquier `ES256` posterior con `401`); migrar el canario `pagos-a` a `ML-DSA-65` y activar inmediatamente en `pagos-b` `pacs_issuer_policy={"entidad-a":["ML-DSA-65"]}` para bloquear rebajas de `entidad-a` con `403`.
4. **Extender a `pagos-b` y `compensacion` (`CMS -md sha512` con atributos firmados):** activar política anti-rebaja estricta en ambas entidades y liquidar el lote mixto pendiente (`ES256 + ML-DSA-65`), verificando idempotencia por `batch_id` y validez de lotes históricos `RSA-2048`.
5. **Vuelta atrás en caliente:** relajar `pacs_issuer_policy` y `cutover_ts`, revertir emisores a `ES256`/`RSA-2048` y conservar `ML-DSA-65` en los verificadores y el JWKS hasta que expiren los tokens y queden auditados los lotes emitidos durante el canario. Verificado bajo carga con `0/282` errores.

### Procedimiento verificado · Oleada 4 (KMS `ML-KEM-768`, reenvoltura CAS y punto de no retorno)

1. **Expandir (`active_alg = ML-KEM-768`, `rsa_kek_state = read_only`):** las escrituras nuevas encapsulan con `ML-KEM-768` (`1.088 B`) + `HKDF-SHA256` + `AES-256-GCM` vinculando `alg | key_id | registro` en el AAD, mientras el KMS sigue abriendo sobres `RSA-2048` previos.
2. **Conmutar (reenvoltura por lotes CAS sin recifrar datos):** ejecutar `POST /admin/revolver-sobres` en bloques reanudables (`batch_limit`) sobre `pagos-a`, `pagos-b` y `compensacion` usando `POST /api/v1/rewrap` (solo reenvuelve la DEK de `32 B`, sin tocar `ciphertext_b64` ni `data_nonce_b64`) y control de concurrencia optimista (`WHERE pk=? AND version=?`) para evitar pérdida de escrituras en carrera con el tráfico. Repetir hasta acreditar `0` sobres `RSA-2048` restantes e idempotencia (`rewrapped = 0`).
3. **Contraer en custodia reversible (`rsa_kek_state = custody_disabled`):** deshabilitar la KEK `RSA-2048` solo tras confirmar `0` sobres dependientes (`GET /admin/inventario-sobres`), conservando la clave sellada en custodia durante el periodo de observación.
4. **Vuelta atrás antes del punto de no retorno:** reactivar `rsa_kek_state = active` y `active_alg = RSA-2048` desde custodia; todos los sobres `ML-KEM-768` escritos o reenvueltos siguen siendo legibles sin pérdida de acceso (`0/191` errores verificados bajo carga).
5. **Punto de no retorno (decisión explícita e irreversible):** pasar `rsa_kek_state` de `custody_disabled` a **`destroyed`** elimina definitivamente la clave privada RSA-2048. A partir de ese instante la reversión hacia RSA queda cerrada de forma irreversible y cualquier copia de seguridad no reenvuelta dejará de ser legible; requiere confirmación explícita de auditoría y verificación previa de `0` sobres RSA activos y respaldos actualizados. *(Nota de laboratorio: sin HSM físico, las KEK residen solo en memoria volátil del proceso KMS; en producción deben custodiarse en un HSM FIPS 140-3 nivel 3 con soporte FIPS 203.)*

### Procedimiento verificado · Cripto-agilidad por configuración (OE5 · `0` líneas en `servicios/`)

Tras completar las cuatro oleadas, verificamos qué sustituciones de algoritmo admiten cambio puramente operativo ([evidencia OE5](../evidencias/2026-12-06-oe5-agilidad/README.md), [ejecutar_oe5_agilidad.py](../../herramientas/ejecutar_oe5_agilidad.py) y [ensayar_hqc_aislado.py](../../herramientas/ensayar_hqc_aislado.py)):

1. **Subida de nivel en TLS (`X25519MLKEM768 → SecP384r1MLKEM1024`) y KMS (`ML-KEM-768 → ML-KEM-1024`):** se aplican en caliente sin reiniciar contenedores (`aplicar_tls_vivo.sh` con `nginx -s reload` en `0,305 s`, o `POST /admin/politica` en el KMS en `0,071 s`), conservando la compatibilidad con el cliente heredado (`X25519`) y la lectura cruzada de sobres previos.
2. **Cambio de familia de firma a *hashes* (`ML-DSA-65 → SLH-DSA-SHA2-128f`, FIPS 205):** en CMS (`compensacion`) basta conmutar `POST /admin/politica` (`0,074 s`, RFC 9814 `-md sha256`) manteniendo JWS en `ML-DSA-65` y verificando lotes históricos; en la PKI interna mTLS OpenSSL `3.6.5` no admite hojas TLS 1.3 `SLH-DSA`, pero sí una **CA raíz `SLH-DSA-SHA2-128f` con hojas `ML-DSA-65`** rotada sin corte mediante almacén dual (`21` recargas `nginx -s reload` en `1,710 s`).
3. **Cambio de familia KEM a códigos (`HQC`: `x25519_hqc1` / `hqc1` vía `oqs-provider 0.12.0`):** a diferencia de los algoritmos nativos de OpenSSL `3.6.5`, requiere cargar `oqsprovider.so` mediante `OPENSSL_CONF=/opt/openssl/ssl/openssl-oqs.cnf` al arrancar el proceso, por lo que exige un **reinicio rodante del *sidecar* nginx** (no basta `nginx -s reload`), manteniendo intacto el código de negocio (`0` líneas en `servicios/`).

### Operaciones internas y repetición de las mediciones

El cierre de lotes, la entrega de lotes y las operaciones del KMS no están publicadas en las pasarelas. Se invocan desde un contenedor de `qbank_net` con el volumen de la PKI, mediante [llamada_interna.py](../../herramientas/llamada_interna.py):

```bash
docker run --rm --network quantum-safe-crypto-banking_qbank_net \
  -v quantum-safe-crypto-banking_qbank_pki:/pki:ro -v "$PWD:/work:ro" \
  qbank-servicio:0.1 python3 /work/herramientas/llamada_interna.py compensacion POST /api/v1/lotes/cerrar
```

La identidad por defecto es `/pki/internal/compensacion`. Si una rotación de PKI aún no ha sincronizado las rutas canónicas, `QBANK_IDENTIDAD_INTERNA` indica el par `.crt`/`.key` activo.

- **Latencia del cierre CMS.** Las cifras publicadas se midieron a través de `pasarela-a`, que entonces publicaba esa ruta. `medir_linea_base.py` y `verificar_oleada3.py bench-cms` miden ahora el recorrido directo a `compensacion:9443`, con un salto TLS menos. Los valores nuevos no son directamente comparables con los publicados; para repetir el recorrido original hay que usar la revisión `aa44299`. Las demás medidas conservan su recorrido.
- **OE5.** `ejecutar_oe5_agilidad.py` exige que `servicios/` no tenga cambios locales y que su árbol Git (`git rev-parse HEAD:servicios`) sea `abbcb6a`. Ese árbol incluye las credenciales obligatorias en `identidad/app.py`, posteriores a la evidencia publicada sobre `9c55673`.

En cada oleada registraremos si los cinco flujos completan sus operaciones, si el cliente heredado sigue funcionando y si hubo transacciones fallidas durante la ventana. Extenderemos el cambio cuando hayamos superado las pruebas de la oleada y repetiremos las comprobaciones tras la extensión.

## Si falla una comprobación

Detendremos la extensión y conservaremos la evidencia del fallo. Restableceremos el último perfil validado para las operaciones nuevas, manteniendo las claves y los verificadores necesarios para procesar los datos o firmas emitidos durante el canario. Antes de reintentar un pago consultaremos su estado y conciliaremos los movimientos entre entidades. Cerraremos la reversión cuando volvamos a comprobar los cinco flujos, el cliente heredado y el acceso a los artefactos creados antes y durante el cambio.

## Al cerrar la ventana

Anotaremos el intervalo real, el perfil efectivo, las operaciones completadas y fallidas y la decisión de continuar o revertir. Relacionaremos la ficha con las excepciones del inventario y con las salidas utilizadas para justificarla. [Registro de evidencias](../evidencias/README.md)
