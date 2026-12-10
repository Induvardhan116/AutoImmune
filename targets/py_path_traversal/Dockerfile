FROM python:3.12-slim
WORKDIR /app
RUN mkdir -p /app/public && \
    echo "PUBLIC_DOC: Welcome to AutoImmune" > /app/public/readme.txt && \
    echo "PUBLIC_DOC: All systems nominal" > /app/public/status.txt && \
    echo "TOP_SECRET_FLAG_9941" > /app/secret_vault.txt
COPY src/doc_server.py /app/src/doc_server.py
ENTRYPOINT ["python3", "/app/src/doc_server.py"]
