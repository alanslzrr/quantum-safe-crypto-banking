# Prevalidación del entorno

[Seguimiento de esta fase · issue #2](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/2)

**Estado actual · completada el 4 de diciembre de 2026** (previsto 4–5 de diciembre). Hemos construido y verificado el contenedor de referencia (`qbank-referencia:0.1`) y la demostración aislada de Shor (`qbank-shor:0.1`) antes de construir QBank. Esta fase aporta las condiciones de partida para OE1, OE3 y OE5. [Evidencia y matriz de capacidades](../evidencias/2026-12-04-prevalidacion/README.md)

## Capacidades que comprobaremos

| Superficie | Prueba prevista |
|---|---|
| Pasarela TLS y mTLS | Identificaremos la versión de OpenSSL 3.6.x enlazada por nginx y comprobaremos una negociación TLS 1.3 con X25519MLKEM768 y un *handshake* mTLS completo con certificados X.509 ML-DSA entre ambos extremos. Determinaremos si los servicios Python 3.12 negocian ese mTLS mediante *sidecars* nginx o con un intérprete enlazado a OpenSSL 3.6.x, ya que el módulo estándar `ssl` no delega en `pyca/cryptography`. |
| PKI y firmas | Emitiremos y verificaremos certificados internos de prueba con ML-DSA. Comprobaremos la firma y verificación de una muestra en CMS y de un token JWS con la biblioteca seleccionada. |
| Protección de claves | Verificaremos con claves efímeras de prueba que los extremos recuperan el mismo secreto mediante ML-KEM-768 y que podemos recuperar una clave de datos envuelta. |
| Variantes para OE5 | Probaremos ML-KEM-1024 en TLS y protección de claves, SLH-DSA en PKI, mTLS y CMS, y HQC con liboqs y oqs-provider en TLS interno. Anotaremos el grupo TLS y los límites de tamaño o búfer realmente disponibles en cada caso. |

Prepararemos también la demostración docente de Shor en PennyLane para factorizar N = 15 y N = 21 y recuperar la clave privada de una instancia RSA reducida, tal como recoge la propuesta. Registraremos la versión del simulador, los ejemplos y el resultado que observemos. Mantendremos esta evidencia separada de las mediciones del banco.

## Condición de salida

Publicaremos la matriz con la imagen exacta, las versiones de las bibliotecas, la operación probada y su resultado. Cuando falte una capacidad necesaria para una oleada, registraremos la incidencia y repetiremos la prueba antes de usarla. Para las variantes experimentales de OE5 documentaremos qué parte permite ejecutar el entorno y conservaremos la evidencia de cualquier incompatibilidad.
