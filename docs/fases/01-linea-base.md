# Línea base clásica del banco

[Seguimiento de esta fase · issue #3](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/3)

**Estado actual · completada el 4 de diciembre de 2026** (previsto 4–7 de diciembre · OE1 y OE4). Hemos desplegado Apache Fineract (`1.12.1`) desde su imagen oficial con dos entidades (`entidad_a` y `entidad_b`), integrado las pasarelas, identidad, pagos ISO 20022, compensación, PKI, KMS y cliente heredado en Docker Compose, verificado los cinco flujos (100 %) y fijado la medición clásica de referencia. [Evidencia de línea base](../evidencias/2026-12-04-linea-base/README.md)

## Operaciones de referencia

| Flujo | Qué comprobaremos |
|---|---|
| Alta de cliente | Comprobaremos que el alta queda registrada en la entidad seleccionada y que los atributos sensibles de cliente se protegen con cifrado en sobre a través del KMS. |
| Consulta de saldo | Consultaremos una cuenta conocida, validaremos el token de sesión en el servicio bancario y contrastaremos la respuesta con el saldo esperado. |
| Transferencia interna | Cotejaremos el débito y el crédito dentro de la misma entidad con el importe de la orden. |
| Transferencia interbancaria | Seguiremos el identificador de una orden pacs.008 desde el banco de origen hasta su recepción para compensación, con custodia cifrada mediante KMS de los registros de auditoría de la orden. |
| Liquidación por lotes | Verificaremos la firma del lote, las órdenes incluidas, las posiciones netas y los movimientos que correspondan a cada entidad. |

## Condición de salida

Exigiremos el 100 % de las pruebas funcionales superadas y una operación reproducible desde el cliente heredado. Guardaremos el resultado esperado y el observado de cada prueba. Mediremos tamaños en bytes, latencia mediana y p95 y transferencias completadas por segundo. Fijaremos la carga, su duración, la mezcla de operaciones y los recursos del equipo para repetir la comparación en las oleadas 2 y 4. Conservaremos la configuración clásica validada como punto de retorno de la primera oleada.
