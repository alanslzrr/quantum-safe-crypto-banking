# 0002 · Migramos por oleadas sobre una línea base común

**Estado** — Adoptada para el diseño, el 4 de diciembre de 2026.

## Contexto y elección

Una misma orden de pago atraviesa un canal, depende de la identidad del emisor y puede permanecer en una cola de liquidación después de cambiar las claves. Para observar esos efectos construiremos y mediremos primero los cinco flujos con criptografía clásica. Después cambiaremos, en este orden, el establecimiento de claves de TLS, la autenticación mutua con la PKI interna, las firmas de aplicación y la protección de claves de datos. [Objetivos del proyecto](../resumen.md)

## Alternativa considerada

Podríamos activar todas las primitivas en una única ventana. Con ese despliegue perderíamos la observación intermedia del modo híbrido y tendríamos que investigar varias capas ante un fallo. Al separar las cuatro intervenciones podremos contrastar cada cambio con el último perfil validado.

## Consecuencias que verificaremos

En cada oleada comenzaremos con un despliegue canario. Antes de extenderlo comprobaremos los cinco flujos, la continuidad del cliente heredado y el recuento de transacciones fallidas bajo la carga acordada. Si la prueba falla, volveremos al último perfil validado. Al hacerlo conservaremos las operaciones ya aceptadas y el material necesario para verificar firmas o abrir sobres producidos durante la ventana.

Antes de cada medición anotaremos la revisión de software, el perfil aplicado y los algoritmos efectivos por activo. Así podremos relacionar el coste observado con el cambio que hayamos ejecutado y justificar las excepciones del inventario. [Recorrido previsto de pagos](../arquitectura/flujo-pagos.md)
