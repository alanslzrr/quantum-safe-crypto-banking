# QBank: migración de un sistema bancario a criptografía poscuántica basada en retículos

**Resumen de Proyecto de Asignatura · Computación Cuántica y Natural**

**Autores:** Alan Salazar, Yago Ramos Sanchez y Alvaro Iglesias González
**Fecha:** diciembre de 2026
**Profesor:** Yago González Rozas
**Línea temática:** ingeniería del software (seguridad del software), apoyada en computación cuántica general.

---

## 1. Introducción

Los bancos protegen la banca online, los pagos entre entidades, los tokens de sesión y los datos de sus clientes con RSA y criptografía de curva elíptica. Ambas caen ante el algoritmo de Shor en un ordenador cuántico suficientemente grande. El riesgo ya es actual: un adversario puede capturar hoy tráfico cifrado y descifrarlo cuando disponga de esa máquina («guardar ahora, descifrar después»), y los datos bancarios deben seguir siendo confidenciales durante años.

**Problema de ingeniería.** Cómo migra un banco su criptografía de clave pública a los estándares poscuánticos (ML-KEM y ML-DSA) manteniendo el servicio, conservando la compatibilidad con clientes y entidades que todavía no han migrado y sin poder modificar libremente su núcleo bancario.

**Caso de estudio y punto de partida.** QBank es el nombre de nuestro banco de referencia. Su núcleo es [Apache Fineract](https://github.com/apache/fineract), plataforma de *core banking* de código abierto de la Apache Software Foundation, que desplegamos con su imagen Docker oficial y sin modificar su código (Apache Software Foundation, s. f.). Sobre él desarrollamos nosotros los servicios de identidad, pagos ISO 20022, cámara de compensación, gestión de claves y cliente heredado.

Tomamos como referencia de arquitectura los bancos de prueba de [PQ-Bridge](https://github.com/Jeevannyk/pq-bridge) (Jeevannyk, s. f.) y de la [plataforma de migración híbrida](https://github.com/tanvirn014-lang/Post-Quantum-migration) de tanvirn014-lang (s. f.), sin reutilizar su código, porque no indican licencia.

QBank arranca con criptografía clásica (RSA-2048, ECDSA P-256 y X25519), igual que un banco actual. **Después lo migramos nosotros**, por oleadas: todos los activos criptográficos dentro del alcance pasan a algoritmos poscuánticos o híbridos, y la criptografía clásica se mantiene solo donde la compatibilidad lo exige, como excepción registrada en el inventario.

**Unidades y temas en los que se apoya:**

- **Unidad IV:** algoritmos de Shor y Grover, y por qué el primero rompe RSA y ECC mientras el segundo solo reduce de forma teórica el esfuerzo contra AES, sin obligar a abandonarlo.
- **Unidad V:** simulación de circuitos, criptografía poscuántica y desigualdad de Mosca.
- **Prácticas:** S09 (Shor), S10 (PennyLane) y S11 (intercambio de claves con Kyber/ML-KEM), que este trabajo lleva a un sistema completo.

---

## 2. Justificación

El trabajo responde directamente al **impacto de la computación cuántica en la seguridad del software y la migración de sistemas**. Llega en el momento en que el sector financiero tiene que ejecutar esa migración:

- **Regulatorio.** La [hoja de ruta de la UE](https://ec.europa.eu/newsroom/dae/redirection/document/117507) fija finales de 2030 como plazo para los casos de alto riesgo (NIS Cooperation Group, 2025). NIST prevé desaprobar RSA y ECC después de 2030 y excluirlos de sus estándares después de 2035 (Moody et al., 2026). [Europol (2026)](https://www.europol.europa.eu/cms/sites/default/files/documents/Post-quantum-cryptography-report.pdf) propone una metodología para priorizar la migración en servicios financieros.
- **Actualidad.** Anthropic publicó avances teóricos sobre retículos ([Aumasson, Galicer, Patton y Westerbaan, 2026](https://blog.cloudflare.com/pq-is-still-safe/)). La [NSA (2026)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) y ocho tecnológicas ([Amazon et al., 2026](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)) pidieron acelerar la transición. Cloudflare adelantó su objetivo de 2029 a 2027 ([Aumasson, Galicer, Goldberg y Graham-Cumming, 2026](https://blog.cloudflare.com/project-quantum-leap/)).
- **Técnico.** Hay que coordinar TLS, PKI, firmas de pagos, tokens y protección de claves de datos, con hibridación para convivir con sistemas clásicos, y decidir qué pasa con los datos y las firmas ya existentes. Hay que diseñar con **cripto-agilidad**, para poder cambiar de algoritmo si la investigación sobre retículos avanza.
- **Económico y social.** La banca es infraestructura crítica. [Project Leap](https://www.bis.org/publ/othp107.htm) midió en T2 209,9 ms de verificación media poscuántica frente a 28,1 ms con criptografía clásica (Bank for International Settlements Innovation Hub, 2025).

---

## 3. Objetivos

**Objetivo general.** Diseñar, construir y migrar los activos criptográficos de un sistema bancario multientidad de criptografía clásica a criptografía poscuántica basada en retículos, manteniendo sus operaciones durante la transición y la compatibilidad clásica donde sea necesaria, y demostrar que el resultado es cripto-ágil.

**Objetivos específicos** (con la medida esperada):

- **OE1. Banco operativo con línea base clásica.** QBank funciona de extremo a extremo con criptografía clásica en los cinco flujos de negocio: alta de cliente, consulta de saldo, transferencia interna, transferencia interbancaria y liquidación por lotes.
  *Medida esperada:* 100 % de las pruebas funcionales superadas.

- **OE2. Inventario y priorización.** Generar un CBOM automático de código, configuración y tráfico, y priorizarlo con la matriz riesgo–tiempo de Europol (2026) y la desigualdad de Mosca.
  *Medida esperada:* precisión y exhaustividad medidas frente al inventario manual, con exhaustividad del 100 % en los activos de prioridad alta.

- **OE3. Migración ejecutada por oleadas.** Migramos QBank en cuatro oleadas:
  1. TLS 1.3 con X25519MLKEM768;
  2. PKI interna y mTLS con certificados ML-DSA;
  3. firmas de pagos, lotes de liquidación y tokens con ML-DSA;
  4. protección de claves de datos con ML-KEM.

  *Medida esperada:* 100 % de los activos priorizados migrados o registrados como excepción justificada; 0 transacciones fallidas bajo carga de prueba controlada durante cada cambio; el cliente heredado sigue operando durante toda la transición.

- **OE4. Coste de la migración.** Medir tamaño, latencia y transferencias por segundo en los tres modos (clásico, híbrido y poscuántico).
  *Medida esperada:* firmas y claves de intercambio de al menos diez veces el tamaño clásico: firma ML-DSA-65 de 3.309 B frente a 256 B con RSA-2048, y clave pública ML-KEM-768 de 1.184 B frente a 32 B con X25519 ([Challande, 2026](https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/)). La caída inferior al 20 % en transferencias por segundo queda como hipótesis exploratoria.

- **OE5. Cripto-agilidad demostrada.** Cambiar por configuración ML-KEM-768 por ML-KEM-1024 en TLS y en la protección de claves; ML-DSA por SLH-DSA en la PKI y en CMS, si hay soporte; y ML-KEM por HQC en el TLS interno, de forma experimental. Los tokens JWS conservan ML-DSA según el [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/) (Prorock y Steele, 2026).
  *Medida esperada:* 0 líneas de código de negocio modificadas y una ventana por cambio.

---

## 4. Alcance

**Qué haremos:**

- **Demostración del ataque.** Ejecutamos Shor en simulador (PennyLane) para factorizar N = 15 y N = 21 y recuperar la clave privada de una instancia RSA reducida.
- **Construcción de QBank** con su línea base clásica: Fineract con dos entidades, pasarelas TLS, identidad, pagos ISO 20022, cámara de compensación, PKI, KMS y cliente heredado, todo orquestado con Docker Compose.
- **Migración por oleadas** con despliegue canario, puertas de verificación y vuelta atrás.

**Qué queda fuera:**

- Certificados públicos de cara al cliente final.
- Módulos de seguridad hardware (HSM) físicos.
- Terminales de punto de venta y tarjetas EMV.

**Suposiciones y acciones previas:** antes de construir QBank verificamos en un contenedor de referencia que el entorno soporta todos los algoritmos y grupos TLS del proyecto.

---

## 5. Limitaciones

- **Núcleo Java.** La pasarela no migra el interior de Fineract: su conexión a la base de datos y su criptografía interna quedan como excepción declarada dentro de la frontera de confianza.
- **Entorno de medición.** Contenedores en un solo equipo, sin HSM ni red WAN. Las cifras absolutas y relativas solo son válidas para este entorno experimental; aplicarlas a un banco real exigiría nuevas mediciones.
- **HQC.** Todavía está en proceso de estandarización. Su uso en QBank es experimental.
- **Continuidad del servicio.** La ausencia de interrupciones se verifica bajo carga controlada en cada cambio. La disponibilidad general queda fuera del alcance de esas pruebas.

---

## 6. Metodología y enfoque técnico

Seguimos las recomendaciones de la NSA (2026) y Europol (2026): **inventariar → evaluar el riesgo → priorizar → implementar → verificar**.

| Aspecto | Opción |
|---|---|
| **Plataformas y SDK** | Fineract; OpenSSL 3.6.x (TLS híbrido, PKI X.509 con ML-DSA y CMS con firma y KEM); pyca/cryptography ≥ 48; liboqs y oqs-provider (HQC experimental); nginx como *sidecar*; PennyLane (Shor); CycloneDX y CBOMkit. |
| **Lenguajes y entorno** | Python 3.12 (FastAPI para pagos, identidad y KMS); Java 21 (Fineract); Docker y Docker Compose; Wireshark para verificar los *handshakes*; k6 o Locust para carga. |
| **Evaluación** | Pruebas de los cinco flujos y del grupo TLS en el tráfico. Medir tamaños, latencia (mediana y p95) y transferencias por segundo en los tres modos. Contrastar con Project Leap. |
| **Entregables** | Repositorio de QBank, CBOM antes y después, informe de mediciones, *runbook*, panel de control y presentación con demostración. |

---

## 7. Planificación

Ejecución del 4 al 11 de diciembre de 2026.

| Fechas | Tareas | Hito |
|---|---|---|
| Semana 0, hasta el 3 dic. | Investigación, revisión bibliográfica y cierre de la propuesta. | Propuesta completada. |
| 4-5 dic. | Validar el contenedor, HQC y SLH-DSA en CMS. Simular Shor y desplegar QBank clásico con dos entidades. | Entorno e infraestructura verificados. |
| 6-7 dic. | Integrar pagos, compensación y cliente heredado. Probar los flujos, fijar la línea base y cotejar y priorizar el CBOM. | Banco, línea base e inventario (OE1 y OE2). |
| 8 dic. | Ejecutar las oleadas 1 y 2 de TLS híbrido y PKI/mTLS. Medir el modo híbrido y probar continuidad. | Modo híbrido verificado (OE3 y OE4). |
| 9 dic. | Ejecutar las oleadas 3 y 4 de firmas y protección de claves. Medir el modo poscuántico y probar continuidad. | Migración y mediciones completas (OE3 y OE4). |
| 10 dic. | Validar la agilidad (OE5), reservar tiempo para repetir pruebas y cerrar el panel, el *runbook* y la memoria. | Evidencias y demostración listas. |
| 11 dic. | Presentar la demostración y entregar. | Entrega final. |

Se pasa a la siguiente oleada tras superar las pruebas funcionales y de continuidad. Si falla alguna, se revierte al último estado validado.

---

## 8. Bibliografía

Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, & Oracle. (2026, 2 de diciembre). *Joint statement on transition to post-quantum cryptography*. https://www.anthropic.com/news/joint-statement-post-quantum-cryptography

Apache Software Foundation. (s. f.). *apache/fineract* [Repositorio de software]. GitHub. Recuperado el 3 de diciembre de 2026, de https://github.com/apache/fineract

Aumasson, J. P., Galicer, M., Goldberg, S., & Graham-Cumming, J. (2026, 3 de diciembre). *Project Quantum Leap: Cloudflare will be fully post-quantum in 2027*. Cloudflare Blog. https://blog.cloudflare.com/project-quantum-leap/

Aumasson, J. P., Galicer, M., Patton, C., & Westerbaan, B. (2026, 1 de diciembre). *Post-quantum cryptography is still safe*. Cloudflare Blog. https://blog.cloudflare.com/pq-is-still-safe/

Bank for International Settlements Innovation Hub. (2025, 11 de diciembre). *Project Leap phase 2: Quantum-proofing payment systems*. https://www.bis.org/publ/othp107.htm

Challande, A. (2026, 30 de junio). *Shipping post-quantum cryptography to Python*. Trail of Bits. https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/

Europol. (2026). *Prioritising post-quantum cryptography migration activities in financial services*. Oficina de Publicaciones de la Unión Europea. https://www.europol.europa.eu/cms/sites/default/files/documents/Post-quantum-cryptography-report.pdf

Jeevannyk. (s. f.). *PQ-Bridge: Verification-gated post-quantum migration for banking* [Repositorio de software]. GitHub. Recuperado el 3 de diciembre de 2026, de https://github.com/Jeevannyk/pq-bridge

Moody, D., Perlner, R., Regenscheid, A., Robinson, A., & Cooper, D. (2026). *Transition to post-quantum cryptography standards* (NIST IR 8547). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.IR.8547

National Security Agency. (2026, 2 de diciembre). *NSA advises immediate transition to post-quantum cryptography to protect national security systems* [Nota de prensa]. https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/

NIS Cooperation Group. (2025). *A coordinated implementation roadmap for the transition to post-quantum cryptography*. Comisión Europea. https://ec.europa.eu/newsroom/dae/redirection/document/117507

Prorock, M., & Steele, O. (2026). *ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)* (RFC 9964). Internet Engineering Task Force. https://datatracker.ietf.org/doc/rfc9964/

tanvirn014-lang. (s. f.). *Hybrid post-quantum banking migration platform* [Repositorio de software]. GitHub. Recuperado el 3 de diciembre de 2026, de https://github.com/tanvirn014-lang/Post-Quantum-migration

---

## Anexo. Glosario de términos

Los términos están agrupados por tema y, dentro de cada grupo, siguen el orden en que aparecen en el proyecto. Cuando un término tiene una especificación o una fuente de referencia, la enlazamos.

### A. Amenaza cuántica

| Término | Definición |
|---|---|
| **Ordenador cuántico criptográficamente relevante (CRQC)** | Ordenador cuántico con capacidad suficiente para romper la criptografía de clave pública que usamos hoy. Todavía no existe; toda la migración se planifica en función de cuándo podría llegar. |
| **Algoritmo de Shor** | Algoritmo cuántico que factoriza enteros y calcula logaritmos discretos en tiempo polinómico. Rompe RSA y la criptografía de curva elíptica. En QBank lo ejecutamos en simulador para factorizar N = 15 y N = 21. |
| **Estimación cuántica de fase (QPE)** | Subrutina cuántica que estima la fase de un valor propio de un operador unitario. Es el núcleo de Shor: sustituye la búsqueda del periodo por fuerza bruta que hicimos en la práctica S09. |
| **Algoritmo de Grover** | Algoritmo cuántico de búsqueda que, en teoría, reduce a la raíz cuadrada el número de intentos de un ataque por fuerza bruta. En la práctica no invalida AES: NIST mantiene AES-128, AES-192 y AES-256 y no prevé abandonarlos ([Moody et al., 2026](https://doi.org/10.6028/NIST.IR.8547)). |
| **Guardar ahora, descifrar después (HNDL)** | *Harvest now, decrypt later.* Ataque en el que se captura hoy tráfico cifrado para descifrarlo cuando exista un CRQC. Es la razón por la que la migración es urgente para datos que deben seguir siendo confidenciales durante años. |
| **Cúbit físico y cúbit lógico** | El cúbit físico es el elemento real del hardware, sujeto a ruido. El cúbit lógico se construye con muchos físicos mediante corrección de errores y se comporta como un cúbit fiable. Las estimaciones para romper RSA se expresan en cúbits lógicos o físicos. |
| **Código de superficie** | Código de corrección de errores cuánticos que organiza los cúbits en una malla. Con distancia *d* usa 2d² − 1 cúbits físicos por cúbit lógico, como vimos en clase. |
| **Desigualdad de Mosca** | Si el tiempo que los datos deben seguir siendo secretos más el tiempo que tarda la migración supera el tiempo hasta que exista un CRQC, ya vamos tarde. La usamos para priorizar activos en el OE2. |

### B. Fundamentos matemáticos

| Término | Definición |
|---|---|
| **Retículo** | Conjunto de puntos que se repite de forma regular en un espacio de muchas dimensiones. Algunos problemas sobre retículos, como encontrar un punto cercano en presencia de «ruido», son difíciles incluso para un ordenador cuántico. |
| **LWE / Module-LWE** | *Learning With Errors*: recuperar un secreto a partir de ecuaciones lineales a las que se han añadido pequeños errores. Module-LWE es su versión estructurada, más eficiente, y es la base de la seguridad de ML-KEM. |
| **SIS / Module-SIS** | *Short Integer Solution*: encontrar una combinación de vectores con coeficientes pequeños que sume cero. La seguridad de ML-DSA se apoya en Module-LWE y en problemas de la familia Module-SIS. |
| **Retículos estructurados** | Retículos con estructura algebraica adicional (anillos o módulos) que permite claves y firmas más pequeñas. Es la familia sobre la que Anthropic publicó avances teóricos en noviembre de 2026 ([Aumasson, Galicer, Patton y Westerbaan, 2026](https://blog.cloudflare.com/pq-is-still-safe/)). |
| **Función hash** | Función que convierte datos de cualquier tamaño en un resumen de tamaño fijo, de forma que es inviable encontrar dos entradas con el mismo resumen. Es la base de SLH-DSA. |
| **Códigos correctores de errores** | Técnicas para detectar y corregir errores en datos transmitidos. Algunos problemas sobre estos códigos son difíciles y sirven de base a HQC, una familia distinta de los retículos. |

### C. Algoritmos y estándares poscuánticos

| Término | Definición |
|---|---|
| **Criptografía poscuántica (PQC)** | Algoritmos que se ejecutan en ordenadores convencionales pero se basan en problemas que ni los ordenadores clásicos ni los cuánticos saben resolver de forma eficiente. Sustituyen a RSA y a la criptografía de curva elíptica. |
| **KEM** | *Key Encapsulation Mechanism.* Mecanismo para que dos partes acuerden una clave secreta: una «encapsula» una clave aleatoria con la clave pública de la otra, y esta la «desencapsula» con su clave privada. |
| **ML-KEM (FIPS 203)** | *Module-Lattice-based KEM*, antes llamado Kyber. Estándar del NIST para el establecimiento de claves, basado en Module-LWE. Tiene tres niveles: ML-KEM-512, ML-KEM-768 y ML-KEM-1024. Especificación: [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203). |
| **ML-DSA (FIPS 204)** | *Module-Lattice-based Digital Signature Algorithm*, antes llamado Dilithium. Estándar del NIST de firma digital basado en retículos. Tiene tres niveles: ML-DSA-44, ML-DSA-65 y ML-DSA-87. Una firma ML-DSA-65 ocupa 3.309 B. Especificación: [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204). |
| **SLH-DSA (FIPS 205)** | *Stateless Hash-based Digital Signature Algorithm*, antes llamado SPHINCS+. Firma basada solo en funciones hash, sin retículos. Sus firmas son más grandes y lentas, pero se apoya en supuestos de seguridad muy conservadores. Especificación: [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205). |
| **HQC** | *Hamming Quasi-Cyclic.* KEM basado en códigos correctores de errores, en proceso de estandarización. En QBank lo usamos de forma experimental en el TLS interno para el OE5. |
| **NIST IR 8547** | Informe del NIST que fija el calendario de transición: desaprueba los algoritmos vulnerables a la computación cuántica después de 2030 y los excluye después de 2035 ([Moody et al., 2026](https://doi.org/10.6028/NIST.IR.8547)). |
| **Esquema híbrido** | Combinación de un algoritmo clásico y uno poscuántico, de forma que la protección se mantiene mientras al menos uno de los dos siga siendo seguro. |
| **X25519MLKEM768** | Grupo híbrido de intercambio de claves para TLS 1.3 que combina X25519 (clásico) con ML-KEM-768 (poscuántico). Es el que usamos en la oleada 1. |
| **Cripto-agilidad** | Capacidad de un sistema para cambiar de algoritmo criptográfico mediante configuración, sin rediseñar ni reprogramar las aplicaciones. Incluye generar y distribuir claves nuevas, actualizar políticas de verificación y mantener válidos los datos y mensajes anteriores. |

### D. Criptografía clásica

| Término | Definición |
|---|---|
| **RSA-2048** | Algoritmo de clave pública basado en la dificultad de factorizar enteros grandes, con claves de 2048 bits. Su firma ocupa 256 B. Vulnerable a Shor. |
| **Criptografía de curva elíptica (ECC)** | Familia de algoritmos basados en el logaritmo discreto sobre curvas elípticas. Ofrece claves más cortas que RSA. Vulnerable a Shor. |
| **ECDSA P-256** | Algoritmo de firma digital sobre la curva elíptica P-256. Es el algoritmo de firma clásico de partida en QBank. |
| **X25519** | Intercambio de claves Diffie-Hellman sobre la curva Curve25519. Su clave pública ocupa 32 B. Es el intercambio clásico de partida en QBank. |
| **AES / AES-GCM** | *Advanced Encryption Standard*, cifrado simétrico estándar. GCM es un modo de operación que cifra y autentica a la vez, de modo que detecta cualquier manipulación de los datos. |
| **HKDF** | Función de derivación de claves basada en HMAC. Convierte un secreto compartido (por ejemplo, el que produce ML-KEM) en una o varias claves aptas para cifrar. La usamos en la práctica S11. |

### E. Protocolos, formatos y PKI

| Término | Definición |
|---|---|
| **TLS 1.3** | Protocolo que cifra y autentica las conexiones de red. Es la versión actual y la que admite los grupos híbridos poscuánticos. |
| ***Handshake*** | Fase inicial de una conexión TLS en la que cliente y servidor negocian algoritmos, intercambian claves y se autentican. Verificamos con Wireshark qué grupo se negocia realmente. |
| **mTLS** | *Mutual TLS.* Variante de TLS en la que cliente y servidor se autentican mutuamente con certificados. La usamos entre los servicios internos de QBank. |
| **PKI** | Infraestructura de clave pública: autoridades de certificación, certificados y políticas que vinculan claves públicas con identidades. |
| **Autoridad de certificación (CA)** | Entidad que emite y firma certificados. QBank tiene una CA raíz y CA intermedias propias. |
| **Certificado X.509** | Formato estándar de certificado digital. El uso de ML-DSA en certificados X.509 está definido en el [RFC 9881](https://www.rfc-editor.org/info/rfc9881). |
| **CMS** | *Cryptographic Message Syntax.* Formato estándar para firmar o cifrar ficheros y mensajes. Lo usamos para los lotes de liquidación. ML-DSA en CMS: [RFC 9882](https://www.rfc-editor.org/info/rfc9882/); SLH-DSA en CMS: [RFC 9814](https://www.rfc-editor.org/info/rfc9814). |
| **JOSE / COSE** | Familias de estándares para firmar y cifrar datos en JSON (JOSE) y en CBOR (COSE). El uso de ML-DSA en ambas está definido en el [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/). |
| **JWS / JWT** | *JSON Web Signature* es un mensaje JSON firmado; *JSON Web Token* es un token de sesión con ese formato. Los emite el servicio de identidad de QBank. |
| **OAuth2** | Protocolo de autorización que permite a una aplicación obtener tokens de acceso en nombre de un usuario. Es la base del servicio de identidad. |
| **ISO 20022 / pacs.008** | Estándar internacional de mensajería financiera. pacs.008 es el mensaje de transferencia de crédito entre entidades que intercambian los servicios de pagos de QBank. |

### F. Sistema bancario

| Término | Definición |
|---|---|
| **Núcleo bancario (*core banking*)** | Sistema central que gestiona clientes, cuentas, saldos y movimientos. En QBank es [Apache Fineract](https://github.com/apache/fineract). |
| **Multientidad (*multi-tenant*)** | Capacidad de una misma instalación de software para dar servicio a varias entidades con datos separados. Fineract la ofrece, y la usamos para tener dos bancos. |
| **Cámara de compensación** | Entidad que recibe las órdenes de pago entre bancos, calcula los saldos netos y organiza su liquidación. |
| **Liquidación por lotes** | Liquidación de muchas operaciones agrupadas en un único fichero o mensaje, en lugar de una a una. En QBank los lotes se firman en CMS. |
| **T2 / TARGET2** | Sistema de pagos de gran importe del Eurosistema. Project Leap probó en él firmas poscuánticas ([Bank for International Settlements Innovation Hub, 2025](https://www.bis.org/publ/othp107.htm)). |
| **Project Leap** | Proyecto del BIS Innovation Hub, con bancos centrales europeos, que probó criptografía poscuántica en un sistema de pagos real. |
| **KMS** | *Key Management Service.* Servicio que genera, guarda, rota y protege las claves criptográficas. En QBank lo desarrollamos nosotros. |
| **HSM** | *Hardware Security Module.* Dispositivo físico certificado que custodia claves privadas. Queda fuera del alcance. |
| **Protección de claves de datos (cifrado en sobre)** | Los datos se cifran con una clave simétrica (AES) y esa clave se protege con un algoritmo de clave pública. Con ML-KEM se establece un secreto compartido del que se deriva la clave que envuelve a la de datos: ML-KEM nunca cifra los datos directamente. |
| **Cliente heredado** | Cliente que solo admite criptografía clásica. Lo usamos para comprobar que la migración no deja fuera a quien todavía no ha migrado. |
| **EMV** | Estándar de las tarjetas de pago con chip y de sus terminales. Queda fuera del alcance. |

### G. Ingeniería de la migración

| Término | Definición |
|---|---|
| **CBOM** | *Cryptography Bill of Materials.* Inventario legible por máquina de toda la criptografía de un sistema: algoritmos, claves, certificados y protocolos, y dónde se usan. Seguimos el formato [CycloneDX](https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf). |
| **Activo criptográfico** | Cada elemento del inventario: un certificado, una clave, un grupo TLS, un algoritmo de firma o de cifrado. |
| **Matriz riesgo–tiempo** | Herramienta de Europol (2026) que cruza el riesgo cuántico de cada activo con el tiempo necesario para migrarlo, y asigna prioridad alta, media o baja. |
| **Precisión y exhaustividad** | Métricas para evaluar el inventario automático. La precisión indica qué parte de lo detectado es correcto; la exhaustividad, qué parte de los activos reales se ha detectado. |
| **Oleada** | Cada una de las cuatro fases en las que migramos QBank. Solo se pasa a la siguiente tras superar las pruebas funcionales y de continuidad. |
| **Despliegue canario** | Aplicar un cambio primero a una parte del sistema y observarlo antes de extenderlo al resto. |
| **Puerta de verificación** | Conjunto de pruebas que un cambio debe superar para darse por bueno. |
| **Vuelta atrás (*rollback*)** | Revertir el sistema al último estado validado cuando un cambio no supera su puerta de verificación. |
| **Excepción registrada** | Activo que mantiene criptografía clásica por compatibilidad, documentado en el inventario con su justificación. |
| **Frontera de confianza** | Límite que separa la parte del sistema que protegemos con criptografía poscuántica del segmento interno que, de forma declarada, conserva criptografía clásica. |
| **Línea base** | Medición del sistema antes de migrar, que sirve de referencia para calcular el coste de la migración. |
| ***Runbook*** | Procedimiento operativo paso a paso, validado sobre QBank, con el orden de oleadas, las dependencias y los criterios de aceptación y de vuelta atrás. |

### H. Herramientas y entorno

| Término | Definición |
|---|---|
| **Docker / Docker Compose** | Docker empaqueta cada servicio en un contenedor reproducible; Docker Compose orquesta varios contenedores como un solo sistema. |
| **Pasarela *sidecar*** | Componente desplegado junto a un servicio que gestiona su criptografía de red. Permite migrar a poscuántico sin modificar el servicio que protege. En QBank usamos nginx. |
| **nginx** | Servidor web y proxy inverso. En QBank hace de pasarela TLS delante de cada banco y debe estar compilado contra la versión de OpenSSL fijada. |
| **OpenSSL** | Librería criptográfica de referencia. Desde la versión 3.5 incluye ML-KEM, ML-DSA, SLH-DSA y TLS híbrido de forma nativa ([OpenSSL Project, 2025](https://openssl-library.org/post/2025-04-08-openssl-35-final-release)). Fijamos la rama 3.6.x. |
| **pyca/cryptography** | Librería criptográfica de Python. Desde la versión 48 incluye ML-KEM y ML-DSA ([Challande, 2026](https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/)). |
| **liboqs / oqs-provider** | Librería del proyecto [Open Quantum Safe](https://openquantumsafe.org/) con algoritmos poscuánticos, y su módulo para OpenSSL. La usamos solo para HQC. |
| **CBOMkit** | Herramienta de IBM para generar inventarios CBOM a partir de código ([repositorio](https://github.com/IBM/cbomkit)). |
| **PennyLane** | Librería de Python para programar y simular circuitos cuánticos. La usamos en S10 y en la demostración de Shor. |
| **FastAPI** | *Framework* de Python para construir API web. Con él desarrollamos los servicios de pagos, identidad y KMS. |
| **Wireshark** | Analizador de tráfico de red. Lo usamos para comprobar en el tráfico real qué grupo TLS se negocia. |
| **k6 / Locust** | Herramientas de pruebas de carga. Generan el tráfico controlado con el que medimos la continuidad y las transferencias por segundo. |
| **p95** | Percentil 95: el valor por debajo del cual queda el 95 % de las mediciones. Complementa a la mediana para ver los casos más lentos. |
| **WAN** | *Wide Area Network.* Red de área extensa, como la que conecta sedes y entidades distintas. Nuestras mediciones no la incluyen. |