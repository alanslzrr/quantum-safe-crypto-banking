# Oleada 3 · Firmas de pagos, lotes y tokens

[Seguimiento de esta fase · issue #7](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/7)

**Estado previsto · 9 de diciembre · OE3 y OE4.** Una vez verificada la PKI interna, migraremos a ML-DSA las firmas que seguirán viajando con cada objeto, incluso después de cerrar la conexión. Prepararemos primero a los verificadores para reconocer las claves nuevas y verificar las firmas clásicas aún válidas.

| Objeto | Cómo verificaremos el canario |
|---|---|
| Orden de pago | Seguiremos una orden ISO 20022 emitida con la nueva clave y comprobaremos que el receptor verifica su firma antes de aceptarla. |
| Lote de liquidación | Verificaremos la firma CMS en compensación y repetiremos la verificación con un lote histórico clásico. |
| Token de identidad | Probaremos la emisión de un JWS con ML-DSA y su validación por los servicios consumidores. Comprobaremos qué ocurre con un token anterior aún vigente y con uno ya caducado. |

## Condición de salida

Activaremos la nueva emisión por etapas y conservaremos en cada prueba el identificador público de la clave y el algoritmo empleado. Mediremos en bytes la firma y el objeto codificado por separado. Comprobaremos que la modificación de una muestra de laboratorio invalida su firma. Para extender la emisión exigiremos además los cinco flujos correctos, cero transacciones fallidas durante el cambio y continuidad del cliente heredado, de acuerdo con el [plan de fases](README.md).

## Vuelta atrás y evidencias

Si debemos revertir, reanudaremos la emisión con la política anterior y mantendremos las claves públicas y reglas de verificación para las firmas ya emitidas con ML-DSA. Volveremos a verificar un pago, un lote y un token vigente del canario, además de muestras clásicas. Conservaremos los resultados de ambos conjuntos junto con el recuento de transacciones de la ventana.
