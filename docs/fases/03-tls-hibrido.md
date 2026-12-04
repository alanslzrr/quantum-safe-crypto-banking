# Oleada 1 · Establecimiento de claves en TLS

[Seguimiento de esta fase · issue #5](https://github.com/alanslzrr/quantum-safe-crypto-banking/issues/5)

**Estado actual · completada el 4 de diciembre de 2026** (previsto 8 de diciembre · OE3). Hemos desplegado `X25519MLKEM768` en caliente (`nginx -s reload`, patrón expandir → conmutar → contraer) en las pasarelas externas (con *fallback* `X25519` para el cliente heredado) y de forma estricta en la malla mTLS interna, logrando **`0` transacciones fallidas sobre `1.825` operaciones** durante canario, extensión y vuelta atrás, conciliación exacta (`0,00 EUR`), `6/6` flujos + cliente heredado `OK`, acreditación `ServerHello key_share` (`0x11ec`, `1.120 B`, `HRR=0`) y subida en `pqaudit` de `30/100` a **`80/100`**. [Evidencia de Oleada 1](../evidencias/2026-12-04-oleada1-tls-hibrido/README.md)

## Despliegue y verificación

1. Identificaremos en el CBOM qué conexiones deben negociar el grupo híbrido y en cuál debe seguir operando el cliente clásico. Guardaremos la política efectiva de ambos extremos.
2. Activaremos el cambio en una pasarela canaria y abriremos conexiones nuevas bajo carga. Con Wireshark identificaremos el grupo seleccionado por el servidor y lo vincularemos al par de extremos que estamos probando. La lista de grupos que anuncia el cliente por sí sola resulta insuficiente para acreditar la negociación.
3. Repetiremos la conexión desde el cliente heredado, registraremos su grupo y comprobaremos que puede completar una operación. Extenderemos el cambio tras superar las pruebas funcionales y de continuidad del [plan de fases](README.md).

## Vuelta atrás y evidencias

Si un cliente compatible negocia un grupo inesperado, el cliente heredado pierde acceso o falla la carga, restableceremos la política clásica en los extremos afectados. Verificaremos con conexiones nuevas que recuperamos el grupo anterior y conciliaremos las transacciones iniciadas antes del cambio. Conservaremos una muestra de cada negociación, las políticas empleadas y los recuentos de operaciones por ventana.
