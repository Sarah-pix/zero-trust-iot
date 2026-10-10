FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1
WORKDIR /app

RUN pip install --no-cache-dir kubernetes==32.0.1

COPY controller_runtime.py .
COPY device_registry.json .

USER 10001

CMD ["python", "-u", "controller_runtime.py"]
