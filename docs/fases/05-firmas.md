# Oleada 3 · Firmas de pagos, lotes y tokens

[Seguimiento de esta fase · issue #7](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/7)

**Estado actual · completada el 6 de diciembre de 2026** (previsto 9 de diciembre · OE3 y OE4). Hemos migrado a `ML-DSA-65` los tokens JWS (RFC 9964, `4.703 B`), las órdenes `pacs.008` (`3.309 B`, `51,70×` vs `ES256`) y los lotes CMS (RFC 9882 con `-md sha512` y atributos firmados, `11.658 B` DER para 10 órdenes, `12,93×` en firma vs `RSA-2048`) con claves separadas de mTLS, política anti-rebaja por emisor verificada (`403`/`401`), ajuste de cabeceras HTTP en nginx (`4 8k → 4 16k`), **`0/1.730` fallos** bajo carga (`19/19` cambios `in_flight`), lote mixto `ES256 + ML-DSA-65`, lote histórico `RSA-2048` verificable, vuelta atrás validada y `6/6` flujos + cliente heredado `OK`. [Evidencia de Oleada 3](../evidencias/2026-12-06-oleada3-firmas/README.md)

| Objeto | Cómo verificaremos el canario |
|---|---|
| Orden de pago | Seguiremos una orden ISO 20022 emitida con la nueva clave y comprobaremos que el receptor verifica su firma antes de aceptarla. |
| Lote de liquidación | Verificaremos la firma CMS en compensación y repetiremos la verificación con un lote histórico clásico. |
| Token de identidad | Probaremos la emisión de un JWS con ML-DSA y su validación por los servicios consumidores. Comprobaremos qué ocurre con un token anterior aún vigente y con uno ya caducado. |

## Condición de salida

Activaremos la nueva emisión por etapas y conservaremos en cada prueba el identificador público de la clave y el algoritmo empleado. Mediremos en bytes la firma y el objeto codificado por separado. Comprobaremos que la modificación de una muestra de laboratorio invalida su firma. Para extender la emisión exigiremos además los cinco flujos correctos, cero transacciones fallidas durante el cambio y continuidad del cliente heredado, de acuerdo con el [plan de fases](README.md).

## Vuelta atrás y evidencias

Si debemos revertir, reanudaremos la emisión con la política anterior y mantendremos las claves públicas y reglas de verificación para las firmas ya emitidas con ML-DSA. Volveremos a verificar un pago, un lote y un token vigente del canario, además de muestras clásicas. Conservaremos los resultados de ambos conjuntos junto con el recuento de transacciones de la ventana.
