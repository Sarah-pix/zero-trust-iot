FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1
WORKDIR /app

COPY sensor_simulator.py .

USER 10001:10001

CMD ["python", "-u", "sensor_simulator.py"]
