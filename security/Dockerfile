FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /app
COPY monitor.py .
EXPOSE 8082
USER 10001
CMD ["python", "monitor.py"]
