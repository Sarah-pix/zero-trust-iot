FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1
WORKDIR /app

RUN pip install --no-cache-dir kubernetes==32.0.1

COPY event_receiver.py .
COPY identity_verifier.py .
COPY device_registry.json .

EXPOSE 8083

USER 10001

CMD ["python", "-u", "event_receiver.py"]
