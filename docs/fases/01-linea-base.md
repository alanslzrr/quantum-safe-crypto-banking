# Línea base clásica del banco

[Seguimiento de esta fase · issue #3](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/3)

**Estado previsto · 4–7 de diciembre · OE1 y OE4.** A partir de la prevalidación desplegaremos Apache Fineract desde su imagen oficial con dos entidades y datos de prueba diferenciados. Integraremos las pasarelas, identidad, pagos ISO 20022, compensación, PKI, KMS y cliente heredado en Docker Compose. Registraremos dónde usamos RSA-2048, ECDSA P-256 y X25519 antes de introducir los cambios.

## Operaciones de referencia

| Flujo | Qué comprobaremos |
|---|---|
| Alta de cliente | Comprobaremos que el alta queda registrada en la entidad seleccionada. |
| Consulta de saldo | Consultaremos una cuenta conocida y contrastaremos la respuesta con el saldo esperado. |
| Transferencia interna | Cotejaremos el débito y el crédito dentro de la misma entidad con el importe de la orden. |
| Transferencia interbancaria | Seguiremos el identificador de una orden pacs.008 desde el banco de origen hasta su recepción para compensación. |
| Liquidación por lotes | Verificaremos la firma del lote, las órdenes incluidas, las posiciones netas y los movimientos que correspondan a cada entidad. |

## Condición de salida

Exigiremos el 100 % de las pruebas funcionales superadas y una operación reproducible desde el cliente heredado. Guardaremos el resultado esperado y el observado de cada prueba. Mediremos tamaños en bytes, latencia mediana y p95 y transferencias completadas por segundo. Fijaremos la carga, su duración, la mezcla de operaciones y los recursos del equipo para repetir la comparación en las oleadas 2 y 4. Conservaremos la configuración clásica validada como punto de retorno de la primera oleada.
