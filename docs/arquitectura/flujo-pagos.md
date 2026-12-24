# De la orden interbancaria a la liquidación

Seguiremos una transferencia de la entidad A a la B en dos momentos. Primero comprobaremos que la entidad receptora puede verificar y aceptar la orden individual. Después comprobaremos que la cámara puede incluirla una sola vez en el cálculo de las posiciones y que ambas entidades pueden aplicar el lote. La secuencia describe el recorrido funcional propuesto para la línea base. Al implementarlo precisaremos el transporte hacia la cámara y el instante de cada asiento.

```mermaid
sequenceDiagram
    actor C as Cliente de A
    participant I as Identidad
    participant A as Pagos de A
    participant B as Pagos de B
    participant K as Cámara de compensación
    participant F as Fineract multientidad
    C->>I: Solicitar sesión
    I-->>C: Token firmado
    C->>A: Ordenar transferencia con token
    A->>A: Verificar token y preparar la orden
    A->>B: Remitir pacs.008 firmado
    B->>B: Verificar firma y datos de la orden
    B-->>A: Confirmar aceptación
    B->>K: Comunicar orden aceptada
    Note over A,K: En el cierre agrupamos las órdenes aceptadas
    K->>K: Calcular posiciones y firmar lote CMS
    K->>A: Entregar lote firmado
    K->>B: Entregar lote firmado
    A->>A: Verificar lote y posición propia
    B->>B: Verificar lote y posición propia
    A->>F: Aplicar liquidación en entidad A
    B->>F: Aplicar liquidación en entidad B
```

Las peticiones del cliente entran por la pasarela de su entidad. La remisión de la orden entre entidades, su registro en la cámara y la entrega de lotes circulan por la red interna con mTLS y no se publican en las pasarelas. En el diagrama omitimos la negociación de cada conexión para poder seguir la orden y el lote. Mantendremos dos comprobaciones independientes. En la captura TLS identificaremos las propiedades del canal. En destino verificaremos la firma del objeto que seguirá circulando o quedará archivado después de cerrar esa conexión. [Vista de componentes](README.md)

Como caso de prueba propuesto, enviaremos dos órdenes en euros, una de 100 de A hacia B y otra de 30 de B hacia A. Para un lote con ambas órdenes esperamos una posición neta deudora de 70 para A y acreedora de 70 para B. Conservaremos referencias e importes de prueba para contrastar el lote con las dos posiciones. Repetir la entrega del mismo lote deberá conservar el resultado contable. Estas cifras definen una prueba futura.

Al migrar las firmas repetiremos el caso con los perfiles de emisión y verificación activos en cada oleada. Para demostrar continuidad incluiremos también una orden pendiente emitida antes del cambio. Documentaremos con qué clave se verifica, en qué lote termina y qué sucede si debemos volver al perfil anterior antes de liquidarla.
