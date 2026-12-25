FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY agent-attack-surface.py /app/agent-attack-surface.py
USER 65532:65532
EXPOSE 8080
CMD ["python", "/app/agent-attack-surface.py"]
