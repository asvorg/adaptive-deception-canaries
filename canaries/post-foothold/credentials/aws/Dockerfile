FROM python:3.12-slim

WORKDIR /app
COPY aws-canary-mock.py /app/aws-canary-mock.py
USER 65532:65532
EXPOSE 5000
CMD ["python", "/app/aws-canary-mock.py"]
