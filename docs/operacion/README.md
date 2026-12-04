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
| 2 | Introduciremos la PKI interna y los certificados ML-DSA en mTLS. | Verificaremos las identidades de ambos extremos y la confianza durante la coexistencia de credenciales. |
| 3 | Migraremos la firma de pagos, lotes y tokens. | Verificaremos artefactos nuevos y anteriores con la clave y la política correspondientes. Comprobaremos el procesamiento del pago, del lote y del token. |
| 4 | Introduciremos ML-KEM en la protección de claves de datos. | Leeremos tanto un registro anterior como uno escrito durante el canario y comprobaremos que se recupera su contenido de prueba. |

### Procedimiento verificado · Oleada 1 (TLS híbrido sin interrupción)

Para migrar el grupo TLS sin provocar rechazos transitorios entre pares mTLS, ejecutamos la transición en caliente con `herramientas/aplicar_tls_vivo.sh` (valida con `nginx -t` y recarga con `nginx -s reload` sin reiniciar contenedores):

1. **Expandir servidores internos:** habilitar `X25519MLKEM768:X25519` en el *ingress* (`:9443`) de `kms`, `identidad`, `compensacion`, `pagos-a` y `pagos-b` manteniendo su *egress* en `X25519`.
2. **Canario en `pasarela-a`:** cambiar `pasarela-a` a `ext=X25519MLKEM768:X25519` e `int=X25519MLKEM768:X25519`, dejando `pasarela-b` en `X25519`. Verificar con `herramientas/verificar_negociacion_tls.py` que el cliente moderno negocia `0x11ec` en `pasarela-a`, `0x001d` en `pasarela-b` y el cliente heredado sigue en `0x001d`.
3. **Extensión dual y contracción interna:** extender `X25519MLKEM768:X25519` a `pasarela-b` y a los *egress* de los 5 *sidecars*; tras drenar 1 s, contraer el mTLS interno a `X25519MLKEM768` estricto conservando `X25519MLKEM768:X25519` en el borde externo para el cliente heredado.
4. **Vuelta atrás en caliente (orden inverso):** reabrir el *ingress* de los 5 *sidecars* a `X25519MLKEM768:X25519`, esperar 1 s, revertir las pasarelas y los *egress* internos a `X25519`, esperar 1 s y contraer el *ingress* interno a `X25519`. Verificado bajo carga real con `0/361` errores.

En cada oleada registraremos si los cinco flujos completan sus operaciones, si el cliente heredado sigue funcionando y si hubo transacciones fallidas durante la ventana. Extenderemos el cambio cuando hayamos superado las pruebas de la oleada y repetiremos las comprobaciones tras la extensión.

## Si falla una comprobación

Detendremos la extensión y conservaremos la evidencia del fallo. Restableceremos el último perfil validado para las operaciones nuevas, manteniendo las claves y los verificadores necesarios para procesar los datos o firmas emitidos durante el canario. Antes de reintentar un pago consultaremos su estado y conciliaremos los movimientos entre entidades. Cerraremos la reversión cuando volvamos a comprobar los cinco flujos, el cliente heredado y el acceso a los artefactos creados antes y durante el cambio.

## Al cerrar la ventana

Anotaremos el intervalo real, el perfil efectivo, las operaciones completadas y fallidas y la decisión de continuar o revertir. Relacionaremos la ficha con las excepciones del inventario y con las salidas utilizadas para justificarla. [Registro de evidencias](../evidencias/README.md)
