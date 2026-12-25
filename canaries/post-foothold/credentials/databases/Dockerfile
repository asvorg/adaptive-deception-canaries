FROM python:3.12-slim

WORKDIR /app
COPY database-canary-mock.py /app/database-canary-mock.py
USER 65532:65532
EXPOSE 5432 3306
CMD ["python", "/app/database-canary-mock.py"]
