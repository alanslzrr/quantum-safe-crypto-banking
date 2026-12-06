# Oleada 2 · Identidad de servicios y autenticación mutua

[Seguimiento de esta fase · issue #6](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/6)

**Estado actual · completada el 6 de diciembre de 2026** (previsto 8 de diciembre · OE3 y OE4). Hemos rotado en caliente la PKI interna mTLS de los 7 nodos a `ML-DSA-65` con almacén de confianza dual (**expandir → conmutar → contraer**), logrando **`0` fallos sobre `2.119` operaciones** (`62/63` recargas con tráfico `in_flight`), `8/8` sondas bidireccionales `mldsa65` `OK`, **2 controles negativos rechazados**, `6/6` flujos + cliente heredado `OK` y la medición OE4 completa del **modo híbrido** (`5 × 1.000` ops: `18,48 TPS`, `-4,6 %`; *handshake* mTLS `0,982 → 1,615 ms`, `+64,5 %`, `6.135 → 26.433 B` sin *tickets*). [Evidencia de Oleada 2 y modo híbrido](../evidencias/2026-12-06-oleada2-pki-interna/README.md)

## Despliegue y verificación

Prepararemos la cadena de confianza y distribuiremos el material público necesario a los verificadores antes de activar las nuevas identidades del canario. Durante la transición mantendremos las cadenas que necesiten los extremos aún pendientes de migración.

Comprobaremos en ambos sentidos que cada servicio presenta el certificado previsto y valida la identidad de su interlocutor. Como control, probaremos una conexión de laboratorio con una identidad sin confianza y comprobaremos que se rechaza. Registraremos por separado la cadena utilizada y el grupo negociado. El control de rechazo se ejecutará fuera del recuento de transacciones de negocio.

Extenderemos la configuración cuando superemos la verificación de mTLS y las pruebas de continuidad del [plan de fases](README.md). Al terminar las dos primeras oleadas mediremos el estado híbrido con la misma carga que en la línea base.

## Vuelta atrás y evidencias

Restauraremos las identidades anteriores y comprobaremos una conexión nueva en cada sentido. Mantendremos la confianza necesaria mientras existan servicios que presenten identidades del canario. Conservaremos los identificadores públicos de certificados, el resultado del control de confianza, las pruebas del cliente heredado y los tamaños, latencias y tasas de transferencia de esta configuración.
