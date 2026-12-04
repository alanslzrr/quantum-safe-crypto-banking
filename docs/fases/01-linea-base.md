# Línea base clásica del banco

[Seguimiento de esta fase · issue #3](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/3)

**Estado previsto · 4–7 de diciembre · OE1 y OE4.** A partir de la prevalidación desplegaremos Apache Fineract desde su imagen oficial con dos entidades y datos de prueba diferenciados. Integraremos las pasarelas, identidad, pagos ISO 20022, compensación, PKI, KMS y cliente heredado en Docker Compose. Asignaremos explícitamente la criptografía clásica de partida —X25519 en el intercambio TLS, RSA-2048 en certificados de la PKI interna, lotes CMS y envoltura de claves en el KMS, y ECDSA P-256 en tokens JWS y órdenes `pacs.008`— de modo que la comparación de tamaños de OE4 parta de artefactos reales de la línea base.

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
