FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY telemetry_receiver.py .

EXPOSE 8080

USER 10001

CMD ["python", "telemetry_receiver.py"]
