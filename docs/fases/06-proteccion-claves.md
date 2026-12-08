# Oleada 4 · Protección de claves de datos

[Seguimiento de esta fase · issue #8](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/8)

**Estado actual · completada el 6 de diciembre de 2026** (previsto 9 de diciembre · OE3 y OE4). Hemos migrado el KMS a `ML-KEM-768 + HKDF-SHA256 + AES-256-GCM` con vinculación AAD contextual, reenvuelto los `275` sobres antiguos por lotes CAS sin recifrar datos `AES-256-GCM` (`0/1.407` fallos bajo carga, `15/16` recargas —`15/15` con tráfico en vuelo; la primera corresponde a la inicialización del KMS—, `0` sobres RSA restantes, `5/5` negativas rechazadas, `6/6` flujos + heredado `OK`), generado el **CBOM final CycloneDX 1.6** (`9/9` activos priorizados migrados y `4` excepciones justificadas) y ejecutado la **medición OE4 poscuántica** (`5 × 1.000` ops: media **`19,02 ± 0,32 TPS`** —mediana `19,08`—, `−2,4 %` en media frente al clásico con IC 95 % `[−5,2 %, +0,4 %]`, `p50 = 101,94 ms`, `30` CMS `ML-DSA-65` `592,21 ms`, `0` errores). [Evidencia de Oleada 4, CBOM final y OE4 poscuántico](../evidencias/2026-12-06-oleada4-kms/README.md)

## Despliegue y verificación

1. Prepararemos la lectura de las envolturas anteriores y nuevas. Identificaremos en cada formato el algoritmo y la versión de clave necesarios para abrirlo.
2. Activaremos la escritura del formato nuevo en el canario. Recuperaremos un dato anterior y otro generado durante la ventana y cotejaremos su contenido con los valores de prueba esperados.
3. Para los registros existentes documentaremos cuáles conservan la envoltura previa y cuáles reprotegeremos. Antes de retirar una envoltura comprobaremos que podemos recuperar el mismo dato con la nueva. Reflejaremos el alcance de la transición y las excepciones en el CBOM.

## Condición de salida y vuelta atrás

Comprobaremos la lectura de ambas generaciones y las pruebas de continuidad del [plan de fases](README.md). Si debemos volver a la política de escritura anterior, mantendremos los lectores y las versiones de clave necesarios para abrir los datos escritos durante el canario. Verificaremos la lectura de muestras de antes, durante y después de la reversión.

Una vez validadas las cuatro oleadas, mediremos el estado poscuántico con la carga de referencia. Confrontaremos el CBOM posterior con el inicial y comprobaremos que el 100 % de los activos priorizados están migrados o disponen de una excepción justificada. Guardaremos identificadores, resultados de lectura y medidas de tamaño, latencia y transferencias por segundo. El material privado del KMS permanecerá en el entorno de ejecución.
