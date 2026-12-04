# Oleada 2 · Identidad de servicios y autenticación mutua

[Seguimiento de esta fase · issue #6](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/6)

**Estado previsto · 8 de diciembre · OE3 y OE4.** Sobre el transporte validado en la primera oleada migraremos las identidades X.509 internas a ML-DSA utilizando el esquema de mTLS verificado en la prevalidación (*sidecars* nginx o intérprete enlazado a OpenSSL 3.6.x). Trabajaremos dentro de la frontera de confianza de QBank. Los certificados públicos de cara al cliente final quedan fuera de esta oleada, por lo que el punto de escucha externo de las pasarelas mantendrá su certificado clásico para preservar la continuidad del cliente heredado.

## Despliegue y verificación

Prepararemos la cadena de confianza y distribuiremos el material público necesario a los verificadores antes de activar las nuevas identidades del canario. Durante la transición mantendremos las cadenas que necesiten los extremos aún pendientes de migración.

Comprobaremos en ambos sentidos que cada servicio presenta el certificado previsto y valida la identidad de su interlocutor. Como control, probaremos una conexión de laboratorio con una identidad sin confianza y comprobaremos que se rechaza. Registraremos por separado la cadena utilizada y el grupo negociado. El control de rechazo se ejecutará fuera del recuento de transacciones de negocio.

Extenderemos la configuración cuando superemos la verificación de mTLS y las pruebas de continuidad del [plan de fases](README.md). Al terminar las dos primeras oleadas mediremos el estado híbrido con la misma carga que en la línea base.

## Vuelta atrás y evidencias

Restauraremos las identidades anteriores y comprobaremos una conexión nueva en cada sentido. Mantendremos la confianza necesaria mientras existan servicios que presenten identidades del canario. Conservaremos los identificadores públicos de certificados, el resultado del control de confianza, las pruebas del cliente heredado y los tamaños, latencias y tasas de transferencia de esta configuración.
