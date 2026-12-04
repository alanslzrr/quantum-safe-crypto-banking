# Manual de operación de la migración

Partimos de un banco clásico reproducible y de una política conocida para cada modo. El procedimiento siguiente describe el orden previsto. Añadiremos los comandos, las revisiones de configuración y los resultados de aceptación a medida que ensayemos cada cambio en QBank. [Fichas de fase](../fases/README.md)

## Antes de la ventana

1. Identificaremos la revisión desplegada, la política anterior y los servicios que recibirán el cambio. Registraremos qué versiones de certificados, claves y formatos necesitarán los productores y los consumidores para operar durante la transición.
2. Verificaremos la línea base con los cinco flujos y con el cliente heredado. Conservaremos saldos e identificadores de operaciones de prueba para poder conciliar las transacciones al terminar.
3. Prepararemos el despliegue canario y la configuración de retorno. Iniciaremos la carga controlada y anotaremos la hora de comienzo y los contadores iniciales.

## Durante las oleadas

| Orden | Cambio previsto | Comprobación específica para extender el canario |
|---|---|---|
| 1 | Activaremos TLS 1.3 con X25519MLKEM768 en los extremos compatibles. | Observaremos el grupo negociado en el tráfico y probaremos la conexión del cliente heredado por la ruta prevista. |
| 2 | Introduciremos la PKI interna y los certificados ML-DSA en mTLS. | Verificaremos las identidades de ambos extremos y la confianza durante la coexistencia de credenciales. |
| 3 | Migraremos la firma de pagos, lotes y tokens. | Verificaremos artefactos nuevos y anteriores con la clave y la política correspondientes. Comprobaremos el procesamiento del pago, del lote y del token. |
| 4 | Introduciremos ML-KEM en la protección de claves de datos. | Leeremos tanto un registro anterior como uno escrito durante el canario y comprobaremos que se recupera su contenido de prueba. |

En cada oleada registraremos si los cinco flujos completan sus operaciones, si el cliente heredado sigue funcionando y si hubo transacciones fallidas durante la ventana. Extenderemos el cambio cuando hayamos superado las pruebas de la oleada y repetiremos las comprobaciones tras la extensión.

## Si falla una comprobación

Detendremos la extensión y conservaremos la evidencia del fallo. Restableceremos el último perfil validado para las operaciones nuevas, manteniendo las claves y los verificadores necesarios para procesar los datos o firmas emitidos durante el canario. Antes de reintentar un pago consultaremos su estado y conciliaremos los movimientos entre entidades. Cerraremos la reversión cuando volvamos a comprobar los cinco flujos, el cliente heredado y el acceso a los artefactos creados antes y durante el cambio.

## Al cerrar la ventana

Anotaremos el intervalo real, el perfil efectivo, las operaciones completadas y fallidas y la decisión de continuar o revertir. Relacionaremos la ficha con las excepciones del inventario y con las salidas utilizadas para justificarla. [Registro de evidencias](../evidencias/README.md)
