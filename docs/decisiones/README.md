# Registro de decisiones de arquitectura

Conservamos aquí las elecciones que condicionan el diseño, el alcance o la interpretación de las pruebas. Indicamos qué problema resolvemos, qué alternativas consideramos, por qué elegimos una de ellas y qué consecuencia tendremos que verificar. El estado **adoptada para el diseño** expresa un acuerdo del proyecto. Documentaremos su ejecución en la ficha de fase correspondiente.

| Decisión | Estado | Efecto sobre el proyecto |
|---|---|---|
| [0001 · Frontera del núcleo bancario](0001-frontera-fineract.md) | Adoptada para el diseño | Delimitamos los tramos migrables y las excepciones de Fineract que aparecerán en el CBOM. |
| [0002 · Secuencia de las oleadas](0002-secuencia-oleadas.md) | Adoptada para el diseño | Conservamos una línea base y exigimos evidencias de continuidad al pasar de un perfil al siguiente. |

Cuando necesitemos revisar una elección, enlazaremos la issue donde se discute, las fuentes que influyeron y la PR que recoge el acuerdo. Si la sustituimos, enlazaremos la nueva decisión desde la anterior para conservar el motivo del cambio.
