# Imagen base de los servicios propios de QBank (Identidad, Pagos, Compensación, KMS).
# Extiende qbank-referencia:0.1 (OpenSSL 3.6.5 + nginx 1.30.8 + pyca/cryptography 51.0.1).

FROM qbank-referencia:0.1

RUN pip install --no-cache-dir \
    "fastapi==0.115.6" \
    "uvicorn==0.34.0" \
    "httpx==0.28.1" \
    "pydantic==2.10.4"

WORKDIR /app
