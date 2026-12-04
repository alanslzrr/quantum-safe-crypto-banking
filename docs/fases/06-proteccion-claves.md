# Oleada 4 · Protección de claves de datos

[Seguimiento de esta fase · issue #8](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/8)

**Estado previsto · 9 de diciembre · OE3 y OE4.** Partiremos del KMS clásico y de una muestra de datos de prueba ya cifrados. Mantendremos el cifrado simétrico de los datos. En el KMS usaremos ML-KEM para establecer el secreto del que derivaremos la clave con la que envolveremos la clave de datos.

## Despliegue y verificación

1. Prepararemos la lectura de las envolturas anteriores y nuevas. Identificaremos en cada formato el algoritmo y la versión de clave necesarios para abrirlo.
2. Activaremos la escritura del formato nuevo en el canario. Recuperaremos un dato anterior y otro generado durante la ventana y cotejaremos su contenido con los valores de prueba esperados.
3. Para los registros existentes documentaremos cuáles conservan la envoltura previa y cuáles reprotegeremos. Antes de retirar una envoltura comprobaremos que podemos recuperar el mismo dato con la nueva. Reflejaremos el alcance de la transición y las excepciones en el CBOM.

## Condición de salida y vuelta atrás

Comprobaremos la lectura de ambas generaciones y las pruebas de continuidad del [plan de fases](README.md). Si debemos volver a la política de escritura anterior, mantendremos los lectores y las versiones de clave necesarios para abrir los datos escritos durante el canario. Verificaremos la lectura de muestras de antes, durante y después de la reversión.

Una vez validadas las cuatro oleadas, mediremos el estado poscuántico con la carga de referencia. Confrontaremos el CBOM posterior con el inicial y comprobaremos que el 100 % de los activos priorizados están migrados o disponen de una excepción justificada. Guardaremos identificadores, resultados de lectura y medidas de tamaño, latencia y transferencias por segundo. El material privado del KMS permanecerá en el entorno de ejecución.
