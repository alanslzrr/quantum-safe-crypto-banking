# Entorno aislado para la demostración docente del algoritmo de Shor (Fase 0 · Issue #2)
# Separado del contenedor bancario de referencia según docs/fases/00-prevalidacion.md.

FROM python:3.12-slim-bookworm

ARG PENNYLANE_VERSION=0.45.1

RUN pip install --no-cache-dir "pennylane==${PENNYLANE_VERSION}"

WORKDIR /workspace
COPY experimentos/shor/shor_rsa.py /workspace/shor_rsa.py

CMD ["python3", "/workspace/shor_rsa.py"]
