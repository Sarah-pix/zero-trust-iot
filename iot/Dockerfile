FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1
ENV DEVICE_SECRETS_DIR=/run/device-secrets
ENV DEVICE_REGISTRY_PATH=/app/security/device_registry.json

WORKDIR /app

COPY iot/telemetry_receiver.py /app/iot/telemetry_receiver.py
COPY security/device_auth_service.py /app/security/device_auth_service.py
COPY security/device_identity.py /app/security/device_identity.py
COPY --chmod=644 security/certificate_identity.py /app/security/certificate_identity.py
COPY security/device_registry.json /app/security/device_registry.json

EXPOSE 8080

USER 10001:10001

CMD ["python", "/app/iot/telemetry_receiver.py"]
