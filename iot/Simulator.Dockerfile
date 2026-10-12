FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1
ENV DEVICE_SECRETS_DIR=/run/device-secrets

WORKDIR /app

COPY iot/sensor_simulator.py /app/sensor_simulator.py
COPY security/device_identity.py /app/device_identity.py

USER 10001:10001

CMD ["python", "-u", "sensor_simulator.py"]
